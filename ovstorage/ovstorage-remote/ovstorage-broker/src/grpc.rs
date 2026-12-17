// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::write_body::{
    AccumulateWriteChunk, WRITE_STREAM_THRESHOLD, WRITE_STREAM_WINDOW_BYTES, WriteBodyAccumulator,
    compact_write_chunk,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::Instrument;

mod auth;
mod tcp;

use auth::{GrpcAuthStream, bridge_auth_stream, register_credential_payload_from_proto};

/// Max body bytes per `ReadResponse` frame when emitting a whole-object
/// `Bytes` read (cache hit or bounded read). tonic bounds per-frame size
/// (default 4 MiB decode limit), so a large cache cap could otherwise
/// pack a single `Bytes` body into one over-limit frame; chunking keeps
/// every frame well under that ceiling.
const READ_BODY_CHUNK_BYTES: usize = 1024 * 1024;

/// HTTP/2 PING interval for the TCP server. Symmetric with the
/// broker and `provider_omnistorage/StorageProvider.cpp:1089-1091`.
const BROKER_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time the server waits for a PING ack before declaring a client dead.
const BROKER_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Frames the streamed-write bridge may queue, in addition to the byte window.
const WRITE_STREAM_QUEUE_FRAMES: usize = 16;

/// Window permits per streamed chunk. A frame larger than the whole window
/// takes the whole window, so it waits for every earlier chunk and still runs.
fn write_window_permits(len: usize) -> u32 {
    const _: () = assert!(WRITE_STREAM_WINDOW_BYTES <= u32::MAX as usize);
    len.min(WRITE_STREAM_WINDOW_BYTES) as u32
}

/// One streamed-write chunk and the share of the byte window it occupies.
type WindowedChunk = (ovstorage::Result<Vec<u8>>, Option<OwnedSemaphorePermit>);

fn blocking_recv_body_chunk(rx: &async_channel::Receiver<WindowedChunk>) -> Option<WindowedChunk> {
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        )
    {
        return tokio::task::block_in_place(|| rx.recv_blocking().ok());
    }
    rx.recv_blocking().ok()
}

/// Validated reader for the Chunk tail of one gRPC write request.
///
/// Every listener-auth mode uses this reader, keeping protocol validation,
/// cancellation mapping, and empty-frame handling at one chokepoint.
/// Small-vs-streaming selection happens once beneath auth. The reader puts no
/// cap on the cumulative body length: tonic bounds each frame, and the
/// streaming bridge bounds how many bytes are held at once.
struct WriteFrameReader {
    stream: tonic::Streaming<pb::WriteRequest>,
}

impl WriteFrameReader {
    fn new(stream: tonic::Streaming<pb::WriteRequest>) -> Self {
        Self { stream }
    }

    async fn next_chunk(&mut self) -> ovstorage::Result<Option<Vec<u8>>> {
        loop {
            let message = match self.stream.message().await {
                Ok(Some(message)) => message,
                Ok(None) => return Ok(None),
                Err(status) if status.code() == tonic::Code::Cancelled => {
                    return Err(ovstorage::Error::new(
                        ovstorage::ErrorCode::Cancelled,
                        "client cancelled write",
                    ));
                }
                Err(status) => return Err(protocol::status_to_error(status)),
            };
            let step = message.step.ok_or_else(|| {
                ovstorage::Error::new(
                    ovstorage::ErrorCode::InvalidArgument,
                    "broker write request is missing a step",
                )
            })?;
            let chunk = match step {
                pb::write_request::Step::Open(_) => {
                    return Err(ovstorage::Error::new(
                        ovstorage::ErrorCode::InvalidArgument,
                        "write Open frame must appear exactly once",
                    ));
                }
                pb::write_request::Step::Chunk(chunk) => chunk,
                pb::write_request::Step::RedirectResults(_) => {
                    return Err(ovstorage::Error::new(
                        ovstorage::ErrorCode::InvalidArgument,
                        "redirect results must be sent with ContinueWrite",
                    ));
                }
            };
            if chunk.is_empty() {
                continue;
            }
            return Ok(Some(chunk));
        }
    }
}

/// Plugin side of the streamed-write bridge.
///
/// Each chunk keeps its window permits until the plugin pulls the next one, so
/// the window covers the chunk the plugin is handling as well as the queue.
/// Dropping the body closes the window, which stops a producer waiting for
/// admission even while queued chunks still hold every permit, and drops the
/// only receiver, which closes the channel and stops a producer waiting on the
/// client for its next frame.
struct WindowedBodyReceiver {
    rx: async_channel::Receiver<WindowedChunk>,
    window: Arc<Semaphore>,
    start: Option<oneshot::Sender<()>>,
    held: Option<OwnedSemaphorePermit>,
}

impl Iterator for WindowedBodyReceiver {
    type Item = ovstorage::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(start) = self.start.take()
            && start.send(()).is_err()
        {
            return None;
        }
        self.held = None;
        let (chunk, permit) = blocking_recv_body_chunk(&self.rx)?;
        self.held = permit;
        Some(chunk)
    }
}

impl Drop for WindowedBodyReceiver {
    fn drop(&mut self) {
        self.window.close();
    }
}

/// Wait for a chunk's share of the window. `None` means the plugin dropped
/// the body, so the producer stops reading the client's stream.
async fn admit_to_window(window: &Arc<Semaphore>, chunk: Vec<u8>) -> Option<WindowedChunk> {
    let chunk = compact_write_chunk(chunk);
    let permit = window
        .clone()
        .acquire_many_owned(write_window_permits(chunk.len()))
        .await
        .ok()?;
    Some((Ok(chunk), Some(permit)))
}

/// Present a validated frame reader as a chunk stream that ends after its
/// first error.
fn write_frame_chunks(
    reader: WriteFrameReader,
) -> impl futures::Stream<Item = ovstorage::Result<Vec<u8>>> + Send + 'static {
    futures::stream::unfold(Some(reader), |reader| async move {
        let mut reader = reader?;
        match reader.next_chunk().await {
            Ok(Some(chunk)) => Some((Ok(chunk), Some(reader))),
            Ok(None) => None,
            Err(error) => Some((Err(error), None)),
        }
    })
}

/// Run one validated frame reader behind the synchronous
/// [`ovstorage_plugin::BodyStream`] seam.
fn spawn_write_body_stream(
    reader: WriteFrameReader,
    initial_chunks: Vec<Vec<u8>>,
    wait_for_first_pull: bool,
) -> ovstorage_plugin::BodyStream {
    spawn_windowed_body_stream(
        write_frame_chunks(reader),
        initial_chunks,
        wait_for_first_pull,
    )
}

/// Bridge an async chunk source to the synchronous body a plugin pulls.
///
/// The body has no size cap. The producer admits each chunk against a window
/// of [`WRITE_STREAM_WINDOW_BYTES`] and stops reading the gRPC stream while
/// the window is full, so a plugin that reads slower than the client sends
/// holds the client back through HTTP/2 flow control. The bridge holds at most the
/// window plus one frame awaiting admission. On plugin-auth listeners, body
/// selection can retain another `WRITE_STREAM_THRESHOLD` of prefix bytes.
/// The body is read once: a failure after the plugin starts reading fails the
/// write rather than replaying it.
fn spawn_windowed_body_stream<S>(
    source: S,
    initial_chunks: Vec<Vec<u8>>,
    wait_for_first_pull: bool,
) -> ovstorage_plugin::BodyStream
where
    S: futures::Stream<Item = ovstorage::Result<Vec<u8>>> + Send + 'static,
{
    use futures::StreamExt as _;

    let (tx, rx) = async_channel::bounded::<WindowedChunk>(WRITE_STREAM_QUEUE_FRAMES);
    let window = Arc::new(Semaphore::new(WRITE_STREAM_WINDOW_BYTES));
    let (start, started) = if wait_for_first_pull {
        let (start, started) = oneshot::channel::<()>();
        (Some(start), Some(started))
    } else {
        (None, None)
    };
    let producer_window = window.clone();
    tokio::spawn(async move {
        if let Some(started) = started
            && started.await.is_err()
        {
            return;
        }
        let mut source = std::pin::pin!(source);
        for chunk in initial_chunks {
            let Some(item) = admit_to_window(&producer_window, chunk).await else {
                return;
            };
            if tx.send(item).await.is_err() {
                return;
            }
        }
        loop {
            // A plugin that drops the body while the client is idle closes the
            // channel; stop waiting on the client then rather than holding the
            // request stream until its next frame.
            let next = tokio::select! {
                next = source.next() => next,
                () = tx.closed() => return,
            };
            let Some(next) = next else {
                return;
            };
            match next {
                Ok(chunk) => {
                    let Some(item) = admit_to_window(&producer_window, chunk).await else {
                        return;
                    };
                    if tx.send(item).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = tx.send((Err(error), None)).await;
                    return;
                }
            }
        }
    });

    ovstorage_plugin::BodyStream::from_iter(WindowedBodyReceiver {
        rx,
        window,
        start,
        held: None,
    })
}

/// Bridge an unread gRPC tail into a body that remains untouched until an
/// in-Stack auth wrapper delegates it.
fn lazy_write_body(stream: tonic::Streaming<pb::WriteRequest>) -> ovstorage_plugin::BodyStream {
    spawn_write_body_stream(WriteFrameReader::new(stream), Vec::new(), true)
}

/// Select replayable bytes versus a windowed stream after host preflight.
/// Threshold transitions and byte assembly live in [`WriteBodyAccumulator`],
/// shared with the beneath-plugin-auth normalizer.
async fn select_write_body(stream: tonic::Streaming<pb::WriteRequest>) -> ovstorage::Result<Body> {
    let mut reader = WriteFrameReader::new(stream);
    let mut accumulator = WriteBodyAccumulator::new(WRITE_STREAM_THRESHOLD);
    loop {
        let Some(chunk) = reader.next_chunk().await? else {
            return Ok(Body::Bytes(accumulator.finish()));
        };
        match accumulator.push(chunk) {
            AccumulateWriteChunk::Continue => {}
            AccumulateWriteChunk::Stream(prefix) => {
                return Ok(Body::Stream(spawn_write_body_stream(reader, prefix, false)));
            }
        }
    }
}

fn write_response_from_outcome(outcome: BrokerWriteOutcome) -> pb::WriteResponse {
    match outcome {
        BrokerWriteOutcome::Done(result) => pb::WriteResponse {
            step: Some(pb::write_response::Step::Done(
                protocol::write_result_to_proto(&result),
            )),
        },
        BrokerWriteOutcome::Redirects(batch) => pb::WriteResponse {
            step: Some(pb::write_response::Step::Redirects(
                protocol::write_redirect_batch_to_proto(&batch),
            )),
        },
    }
}

pub struct BrokerGrpcServer {
    local_addr: Option<SocketAddr>,
    endpoint_url: String,
    shutdown: Option<oneshot::Sender<()>>,
    drained: Option<oneshot::Receiver<()>>,
    broker_handle: BrokerHandle,
}

impl BrokerGrpcServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
            .expect("broker gRPC server does not have a TCP socket address")
    }

    pub fn endpoint_url(&self) -> String {
        self.endpoint_url.clone()
    }

    /// Idempotent shutdown. Cancels every live watch fanout before
    /// signalling tonic so its `graceful_shutdown` can drain in-flight
    /// streaming watch RPCs — without this, tonic waits forever (or up
    /// to the lifecycle drain timeout in production) on watch streams
    /// whose upstream keep-alive iterators have nothing else to signal
    /// them to stop.
    pub fn fire_shutdown(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            self.broker_handle.load().watch_directory_state.cancel_all();
            let _ = shutdown.send(());
        }
    }

    /// Resolves when the server task has fully exited (serve future
    /// returned). Lets the lifecycle controller wait for real drain
    /// completion rather than sleeping the whole drain_timeout.
    pub fn take_drained(&mut self) -> Option<oneshot::Receiver<()>> {
        self.drained.take()
    }
}

impl Drop for BrokerGrpcServer {
    fn drop(&mut self) {
        self.fire_shutdown();
    }
}

pub fn spawn_broker_grpc_tcp_listener(
    broker: Arc<Broker>,
    listen: SocketAddr,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_tcp_listener_inner(
        wrap_broker_in_handle(broker),
        listen,
        None,
        None,
        Vec::new(),
    )
}

/// SIGHUP-aware variant: shared `BrokerHandle` lets the lifecycle
/// controller atomically swap the live `Broker`; in-flight RPCs hold
/// their dispatch-time snapshot.
pub fn spawn_broker_grpc_tcp_listener_with_handle(
    broker_handle: BrokerHandle,
    listen: SocketAddr,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_tcp_listener_inner(broker_handle, listen, None, None, Vec::new())
}

pub fn spawn_broker_grpc_tcp_listener_with_tls(
    broker: Arc<Broker>,
    listen: SocketAddr,
    tls: Option<&BrokerListenerTlsConfig>,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_tcp_listener_inner(
        wrap_broker_in_handle(broker),
        listen,
        tls,
        None,
        Vec::new(),
    )
}

pub fn spawn_broker_grpc_tcp_listener_with_config(
    broker: Arc<Broker>,
    listen: SocketAddr,
    listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_tcp_listener_with_handle_and_config(
        wrap_broker_in_handle(broker),
        listen,
        listener_config,
    )
}

pub fn spawn_broker_grpc_tcp_listener_with_handle_and_config(
    broker_handle: BrokerHandle,
    listen: SocketAddr,
    listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    let forwarded = crate::broker_listener_forwarded_header_config(Some(listener_config))?;
    let server = spawn_broker_grpc_tcp_listener_inner(
        broker_handle,
        listen,
        listener_config.tls.as_ref(),
        forwarded,
        listener_config.trusted_peers.clone(),
    )?;
    warn_if_plaintext_beyond_loopback(listen, listener_config);
    Ok(server)
}

/// Say, once per bound listener, that it serves plaintext beyond loopback
/// because the operator set `allow_plaintext`. The validator accepts the
/// setting silently (it is a pure predicate that runs more than once per
/// startup), so the operator-facing statement is made here, where the listener
/// actually binds.
fn warn_if_plaintext_beyond_loopback(listen: SocketAddr, listener_config: &BrokerListenerConfig) {
    if listener_config.allow_plaintext
        && listener_config.tls.is_none()
        && !listen.ip().is_loopback()
    {
        tracing::warn!(
            target: "ovstorage.broker.lifecycle",
            event = "plaintext_listener",
            bind = %listen,
            trusted_peers = listener_config.trusted_peers.len(),
            "listener serves plaintext TCP beyond loopback (allow_plaintext = true): there is \
             no transport security, so credentials and data cross the network in clear; restrict \
             who can reach it with network policy and trusted_peers"
        );
    }
}

fn wrap_broker_in_handle(broker: Arc<Broker>) -> BrokerHandle {
    // Private handle; only the shared-handle spawn path sees SIGHUP swaps.
    Arc::new(arc_swap::ArcSwap::new(broker))
}

fn spawn_broker_grpc_tcp_listener_inner(
    broker_handle: BrokerHandle,
    listen: SocketAddr,
    tls: Option<&BrokerListenerTlsConfig>,
    forwarded: Option<BrokerForwardedHeaderConfig>,
    trusted_peers: Vec<String>,
) -> ovstorage::Result<BrokerGrpcServer> {
    let listener = std::net::TcpListener::bind(listen).map_err(map_io)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
    )]
    listener.set_nonblocking(true).map_err(map_io)?;
    let local_addr = listener.local_addr().map_err(map_io)?;
    let tls_config = match tls {
        Some(tls) => {
            let cert = fs::read(&tls.cert_path).map_err(map_io)?;
            let key = fs::read(&tls.key_path).map_err(map_io)?;
            let mut tls_config = tonic::transport::ServerTlsConfig::new()
                .identity(tonic::transport::Identity::from_pem(cert, key));
            if let Some(client_ca_path) = &tls.client_ca_path {
                let client_ca = fs::read(client_ca_path).map_err(map_io)?;
                validate_client_ca_pem(&client_ca, client_ca_path)?;
                tls_config =
                    tls_config.client_ca_root(tonic::transport::Certificate::from_pem(client_ca));
            }
            Some(tls_config)
        }
        None => None,
    };
    let tls_enabled = tls_config.is_some();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let (drained_tx, drained_rx) = oneshot::channel();
    let stashed_broker_handle = broker_handle.clone();
    std::thread::Builder::new()
        .name("ovs-grpc-tcp".into())
        .spawn(move || {
            let _drained_tx = drained_tx;
            let Ok(runtime) = tokio::runtime::Runtime::new() else {
                return;
            };
            runtime.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    return;
                };
                let incoming = tcp::incoming(listener);
                let health_handle = broker_handle.clone();
                let service = crate::rpc_metrics::RpcMetrics::new(
                    pb::broker_service_server::BrokerServiceServer::new(GrpcBrokerService {
                        broker_handle,
                        transport: ListenerTransport::Tcp,
                        forwarded,
                        trusted_peers,
                    })
                    .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
                    "tcp",
                );
                let health = health_pb::health_server::HealthServer::new(GrpcHealthService {
                    broker_handle: health_handle,
                });
                // HTTP/2 keepalive on the TCP listener. Server-side PINGs
                // detect dead clients (e.g. process killed behind an idle
                // proxy) so per-connection state — auth gates, watcher
                // subscriptions — reclaims promptly. Symmetric with the
                // broker and omnistorage-plugin keepalive policies and
                // matches `provider_omnistorage/StorageProvider.cpp:1089-1091`.
                let mut builder = tonic::transport::Server::builder()
                    // Declarative only: tcp::incoming configures the accepted sockets.
                    .tcp_nodelay(true)
                    .http2_keepalive_interval(Some(BROKER_KEEPALIVE_INTERVAL))
                    .http2_keepalive_timeout(Some(BROKER_KEEPALIVE_TIMEOUT));
                if let Some(tls_config) = tls_config {
                    let Ok(tls_builder) = builder.tls_config(tls_config) else {
                        return;
                    };
                    builder = tls_builder;
                }
                let _ = builder
                    .add_service(service)
                    .add_service(health)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        })
        .expect("failed to spawn thread");
    let scheme = if tls_enabled { "grpc+tls" } else { "grpc+tcp" };
    Ok(BrokerGrpcServer {
        local_addr: Some(local_addr),
        endpoint_url: format!("{scheme}://{local_addr}"),
        shutdown: Some(shutdown),
        drained: Some(drained_rx),
        broker_handle: stashed_broker_handle,
    })
}

pub(crate) fn validate_client_ca_pem(pem: &[u8], path: &Path) -> ovstorage::Result<()> {
    use rustls_pki_types::pem::PemObject as _;

    let certificates = rustls_pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "listener TLS client CA '{}' is not valid PEM: {error}",
                    path.display()
                ),
            )
        })?;
    if certificates.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "listener TLS client CA '{}' contains no certificates",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub fn spawn_broker_grpc_unix_socket_listener(
    broker: Arc<Broker>,
    path: impl AsRef<Path>,
    listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_unix_socket_listener_with_handle(
        wrap_broker_in_handle(broker),
        path,
        listener_config,
    )
}

#[cfg(unix)]
pub fn spawn_broker_grpc_unix_socket_listener_with_handle(
    broker_handle: BrokerHandle,
    path: impl AsRef<Path>,
    // Retained for API stability; the listener's authn lives in the broker's
    // per-listener auth layer, so the UDS spawn needs no authn config here.
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    use std::os::unix::fs::FileTypeExt;

    let path = path.as_ref().to_path_buf();
    if !path.is_absolute() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "unix_socket listener bind must be an absolute socket path",
        ));
    }
    if let Ok(metadata) = fs::metadata(&path) {
        if metadata.file_type().is_socket() {
            fs::remove_file(&path).map_err(map_io)?;
        } else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "unix_socket listener bind '{}' already exists and is not a socket",
                    path.display()
                ),
            ));
        }
    }
    let listener = std::os::unix::net::UnixListener::bind(&path).map_err(map_io)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
    )]
    listener.set_nonblocking(true).map_err(map_io)?;
    let endpoint_url = format!("unix://{}", path.display());
    let (shutdown, shutdown_rx) = oneshot::channel();
    let (drained_tx, drained_rx) = oneshot::channel();
    let thread_path = path;
    let stashed_broker_handle = broker_handle.clone();
    std::thread::Builder::new()
        .name("ovs-grpc-uds".into())
        .spawn(move || {
            let _drained_tx = drained_tx;
            let Ok(runtime) = tokio::runtime::Runtime::new() else {
                return;
            };
            runtime.block_on(async move {
                let Ok(listener) = tokio::net::UnixListener::from_std(listener) else {
                    return;
                };
                let incoming = UnixListenerStream::new(listener);
                let health_handle = broker_handle.clone();
                let service = crate::rpc_metrics::RpcMetrics::new(
                    pb::broker_service_server::BrokerServiceServer::new(GrpcBrokerService {
                        broker_handle,
                        transport: ListenerTransport::Uds,
                        forwarded: None,
                        trusted_peers: Vec::new(),
                    })
                    .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
                    "uds",
                );
                let health = health_pb::health_server::HealthServer::new(GrpcHealthService {
                    broker_handle: health_handle,
                });
                let _ = tonic::transport::Server::builder()
                    .add_service(service)
                    .add_service(health)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
                let _ = fs::remove_file(thread_path);
            });
        })
        .expect("failed to spawn thread");
    Ok(BrokerGrpcServer {
        local_addr: None,
        endpoint_url,
        shutdown: Some(shutdown),
        drained: Some(drained_rx),
        broker_handle: stashed_broker_handle,
    })
}

#[cfg(not(unix))]
pub fn spawn_broker_grpc_unix_socket_listener(
    _broker: Arc<Broker>,
    _path: impl AsRef<Path>,
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    Err(Error::new(
        ErrorCode::Unsupported,
        "unix_socket listener serving is not available on this platform",
    ))
}

#[cfg(not(unix))]
pub fn spawn_broker_grpc_unix_socket_listener_with_handle(
    _broker_handle: BrokerHandle,
    _path: impl AsRef<Path>,
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    Err(Error::new(
        ErrorCode::Unsupported,
        "unix_socket listener serving is not available on this platform",
    ))
}

#[cfg(windows)]
#[derive(Clone, Debug)]
pub(crate) struct NamedPipeConnectInfo {
    client_process_id: Option<u32>,
}

#[cfg(windows)]
impl NamedPipeConnectInfo {
    pub(crate) fn client_process_id(&self) -> Option<u32> {
        self.client_process_id
    }
}

#[cfg(windows)]
pub(crate) struct BrokerNamedPipeServer {
    inner: tokio::net::windows::named_pipe::NamedPipeServer,
    connect_info: NamedPipeConnectInfo,
}

#[cfg(windows)]
pub(crate) struct LocalSecurityDescriptor {
    ptr: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = windows_sys::Win32::Foundation::LocalFree(self.ptr as _);
            }
        }
    }
}

#[cfg(windows)]
impl AsyncRead for BrokerNamedPipeServer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[cfg(windows)]
impl AsyncWrite for BrokerNamedPipeServer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(windows)]
impl tonic::transport::server::Connected for BrokerNamedPipeServer {
    type ConnectInfo = NamedPipeConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

#[cfg(windows)]
pub fn spawn_broker_grpc_named_pipe_listener(
    broker: Arc<Broker>,
    name: impl AsRef<str>,
    listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    spawn_broker_grpc_named_pipe_listener_with_handle(
        wrap_broker_in_handle(broker),
        name,
        listener_config,
    )
}

#[cfg(windows)]
pub fn spawn_broker_grpc_named_pipe_listener_with_handle(
    broker_handle: BrokerHandle,
    name: impl AsRef<str>,
    // Retained for API stability; the listener's authn lives in the broker's
    // per-listener auth layer, so the named-pipe spawn needs no authn config
    // here. Mirrors the `#[cfg(unix)]` UDS spawn above.
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    let name = normalize_named_pipe_name(name.as_ref())?;
    let pipe_path = named_pipe_path(&name);
    let endpoint_url = format!("npipe:///{name}");
    let (shutdown, shutdown_rx) = oneshot::channel();
    let (drained_tx, drained_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let stashed_broker_handle = broker_handle.clone();
    std::thread::Builder::new()
        .name("ovs-grpc-np".into())
        .spawn(move || {
            let _drained_tx = drained_tx;
            let Ok(runtime) = tokio::runtime::Runtime::new() else {
                let _ = ready_tx.send(Err("failed to create named-pipe runtime".to_string()));
                return;
            };
            runtime.block_on(async move {
                let first = match create_named_pipe_server(&pipe_path) {
                    Ok(first) => first,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                let (incoming_tx, incoming_rx) = tokio::sync::mpsc::channel(16);
                let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    let _ = shutdown_rx.await;
                    let _ = stop_tx.send(true);
                });
                let mut accept_stop = stop_rx.clone();
                let accept_path = pipe_path.clone();
                tokio::spawn(async move {
                    let mut server = first;
                    loop {
                        tokio::select! {
                            _ = accept_stop.changed() => break,
                            result = server.connect() => {
                                if let Err(error) = result {
                                    let _ = incoming_tx.send(Err(error)).await;
                                    break;
                                }
                                let next = match create_named_pipe_server(&accept_path) {
                                    Ok(next) => next,
                                    Err(error) => {
                                        let _ = incoming_tx.send(Err(error)).await;
                                        break;
                                    }
                                };
                                let connect_info = NamedPipeConnectInfo {
                                    client_process_id: named_pipe_client_process_id(&server),
                                };
                                if incoming_tx
                                    .send(Ok(BrokerNamedPipeServer {
                                        inner: server,
                                        connect_info,
                                    }))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                server = next;
                            }
                        }
                    }
                });
                let _ = ready_tx.send(Ok(()));
                let health_handle = broker_handle.clone();
                let service = crate::rpc_metrics::RpcMetrics::new(
                    pb::broker_service_server::BrokerServiceServer::new(GrpcBrokerService {
                        broker_handle,
                        transport: ListenerTransport::NamedPipe,
                        forwarded: None,
                        trusted_peers: Vec::new(),
                    })
                    .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
                    "named_pipe",
                );
                let health = health_pb::health_server::HealthServer::new(GrpcHealthService {
                    broker_handle: health_handle,
                });
                let _ = tonic::transport::Server::builder()
                    .add_service(service)
                    .add_service(health)
                    .serve_with_incoming_shutdown(ReceiverStream::new(incoming_rx), async move {
                        while !*stop_rx.borrow() {
                            if stop_rx.changed().await.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
            });
        })
        .expect("failed to spawn thread");
    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(Error::new(ErrorCode::BrokerUnavailable, error)),
        Err(error) => {
            return Err(Error::new(
                ErrorCode::BrokerUnavailable,
                format!("timed out starting named_pipe listener: {error}"),
            ));
        }
    }
    Ok(BrokerGrpcServer {
        local_addr: None,
        endpoint_url,
        shutdown: Some(shutdown),
        drained: Some(drained_rx),
        broker_handle: stashed_broker_handle,
    })
}

#[cfg(not(windows))]
pub fn spawn_broker_grpc_named_pipe_listener(
    _broker: Arc<Broker>,
    _name: impl AsRef<str>,
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    Err(Error::new(
        ErrorCode::Unsupported,
        "named_pipe listener serving is not available on this platform",
    ))
}

#[cfg(not(windows))]
pub fn spawn_broker_grpc_named_pipe_listener_with_handle(
    _broker_handle: BrokerHandle,
    _name: impl AsRef<str>,
    _listener_config: &BrokerListenerConfig,
) -> ovstorage::Result<BrokerGrpcServer> {
    Err(Error::new(
        ErrorCode::Unsupported,
        "named_pipe listener serving is not available on this platform",
    ))
}

#[cfg(windows)]
fn create_named_pipe_server(
    path: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let (descriptor, mut attrs) = named_pipe_security_attributes()?;
    let server = unsafe {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, &mut attrs as *mut _ as *mut _)
    };
    drop(descriptor);
    server
}

#[cfg(windows)]
fn named_pipe_security_attributes() -> std::io::Result<(
    LocalSecurityDescriptor,
    windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
)> {
    // PIPE_REJECT_REMOTE_CLIENTS keeps this local-only; explicit DACL
    // avoids restricted-token shells inheriting a descriptor that
    // blocks same-host clients.
    let sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)(A;;GA;;;WD)";
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = std::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            windows_sys::Win32::Security::Authorization::SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let descriptor = LocalSecurityDescriptor { ptr: descriptor };
    let attrs = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.ptr,
        bInheritHandle: 0,
    };
    Ok((descriptor, attrs))
}

#[cfg(windows)]
fn normalize_named_pipe_name(name: &str) -> ovstorage::Result<String> {
    let trimmed = name
        .trim()
        .trim_start_matches("\\\\.\\pipe\\")
        .trim_matches(['/', '\\']);
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "named_pipe listener bind must include a pipe name",
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(windows)]
fn named_pipe_path(name: &str) -> String {
    if name.starts_with("\\\\.\\pipe\\") {
        name.to_string()
    } else {
        format!("\\\\.\\pipe\\{name}")
    }
}

#[cfg(windows)]
fn named_pipe_client_process_id(
    server: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Option<u32> {
    let mut pid = 0;
    let ok = unsafe {
        windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
            server.as_raw_handle(),
            &mut pid,
        )
    };
    (ok != 0).then_some(pid)
}

/// Atomic-swappable broker handle; each RPC snapshots via `load_full()`
/// at dispatch and holds it for the duration.
pub type BrokerHandle = Arc<arc_swap::ArcSwap<Broker>>;

pub fn broker_handle(broker: Broker) -> BrokerHandle {
    Arc::new(arc_swap::ArcSwap::from(Arc::new(broker)))
}

/// The transport a listener serves. It selects which peer-credential shape the
/// credential-gathering seam builds; the built-in auth layer resolves identity
/// from the transport tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListenerTransport {
    Tcp,
    #[cfg_attr(not(unix), allow(dead_code))]
    Uds,
    #[cfg_attr(not(windows), allow(dead_code))]
    NamedPipe,
}

#[derive(Clone)]
pub(crate) struct GrpcBrokerService {
    pub(crate) broker_handle: BrokerHandle,
    pub(crate) transport: ListenerTransport,
    pub(crate) forwarded: Option<BrokerForwardedHeaderConfig>,
    /// The listener's `trusted_peers` access list. Empty means unrestricted;
    /// non-empty admits only TCP peers inside one of the listed networks,
    /// whichever auth the listener runs. Built-in auth re-checks the same list
    /// inside its layer; plugin auth never sees it, so this gate is what makes
    /// the setting an access list for every auth kind.
    pub(crate) trusted_peers: Vec<String>,
}

impl GrpcBrokerService {
    fn broker(&self) -> Arc<Broker> {
        self.broker_handle.load_full()
    }

    /// Refuse a TCP caller outside the listener's `trusted_peers`.
    ///
    /// A non-empty list restricts every auth kind. A listener that captures
    /// forwarded identity headers is always gated, so an empty list admits no
    /// one there: honouring those headers for an unvetted peer would let a
    /// direct client spoof an identity. Fails closed when the connection peer
    /// was not captured.
    fn enforce_trusted_peers<T>(&self, request: &Request<T>) -> Result<(), Status> {
        if self.forwarded.is_none() && self.trusted_peers.is_empty() {
            return Ok(());
        }
        let peer_addr = request.remote_addr().ok_or_else(|| {
            Status::unauthenticated(
                "listener restricts its TCP peers with trusted_peers and could not capture the \
                 connection peer",
            )
        })?;
        let trusted =
            ovstorage_authz_layer::is_trusted_peer(&peer_addr.to_string(), &self.trusted_peers)
                .unwrap_or(false);
        if trusted {
            Ok(())
        } else {
            Err(Status::unauthenticated(format!(
                "connection peer {peer_addr} is not in this listener's trusted_peers allowlist"
            )))
        }
    }

    /// Gather the caller's transport peer credentials + bearer token into a
    /// [`RequestContext`]. The broker performs **no** authentication here: it
    /// only collects the material (only the socket owner can) and stamps it
    /// UNDECODED for the per-listener auth layer.
    fn request_context<T>(&self, request: &Request<T>) -> Result<RequestContext, Status> {
        self.enforce_trusted_peers(request)?;
        Ok(RequestContext {
            credential: Some(gather_credential(
                self.transport,
                request,
                self.forwarded.as_ref(),
            )),
            audit_id: audit_id(request),
        })
    }
}

/// gRPC metadata carrying the caller's opaque audit-correlation id. It grants
/// no authority; the value is only threaded through spans and response error
/// context so one logical operation can be correlated across service hops.
pub(crate) const X_OV_AUDIT_ID: &str = "x-ov-audit-id";

fn audit_id<T>(request: &Request<T>) -> Option<String> {
    request
        .metadata()
        .get(X_OV_AUDIT_ID)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// The raw bearer token from the gRPC `authorization` metadata (scheme prefix
/// stripped, UNDECODED), or `None` when absent/blank. The auth layer validates
/// it; the host never decodes it.
fn bearer_token<T>(request: &Request<T>) -> Option<Vec<u8>> {
    let value = request.metadata().get("authorization")?;
    let value = value.to_str().ok()?;
    ovstorage_authz_context::bearer_from_authorization_value(value)
}

/// Build the caller's [`AuthCredential`] from the listener transport + request:
/// UDS `SO_PEERCRED` (`uid`/`gid`/`pid`), named-pipe client pid, or TCP peer
/// address, plus any bearer token. The auth layer resolves identity from it.
pub(crate) fn gather_credential<T>(
    transport: ListenerTransport,
    request: &Request<T>,
    forwarded: Option<&BrokerForwardedHeaderConfig>,
) -> AuthCredential {
    let bearer = bearer_token(request);
    let transport = match transport {
        ListenerTransport::Tcp => {
            let peer_addr = request
                .remote_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_default();
            Transport::Tcp {
                peer_addr,
                tls_client_cert: request
                    .peer_certs()
                    .and_then(|certs| certs.first().map(|cert| cert.as_ref().to_vec())),
            }
        }
        ListenerTransport::Uds => uds_transport(request),
        ListenerTransport::NamedPipe => named_pipe_transport(request),
    };
    AuthCredential {
        bearer,
        transport,
        forwarded: forwarded.and_then(|config| forwarded_headers(request, config.headers())),
    }
}

fn forwarded_headers<T>(
    request: &Request<T>,
    config: &ovstorage_authz_layer::ForwardedHeaderConfig,
) -> Option<ForwardedHeaders> {
    let values = request
        .metadata()
        .iter()
        .filter_map(|item| match item {
            tonic::metadata::KeyAndValueRef::Ascii(key, value)
                if key.as_str() == config.identity_header
                    || config
                        .claim_headers
                        .values()
                        .any(|header| header == key.as_str()) =>
            {
                value
                    .to_str()
                    .ok()
                    .map(|value| (key.as_str().to_string(), value.to_string()))
            }
            tonic::metadata::KeyAndValueRef::Ascii(_, _)
            | tonic::metadata::KeyAndValueRef::Binary(_, _) => None,
        })
        .collect::<Vec<_>>();
    (!values.is_empty()).then_some(ForwardedHeaders { values })
}

#[cfg(unix)]
fn uds_transport<T>(request: &Request<T>) -> Transport {
    match request
        .extensions()
        .get::<tonic::transport::server::UdsConnectInfo>()
        .and_then(|info| info.peer_cred)
    {
        Some(cred) => Transport::Uds {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid().unwrap_or(0),
        },
        // No peer credentials available: a `uid == u32::MAX` sentinel that the
        // auth layer's peer resolver maps to anonymous (a credential-less caller
        // carries no identity and must not match a `uid:*` policy glob).
        None => Transport::Uds {
            uid: u32::MAX,
            gid: u32::MAX,
            pid: 0,
        },
    }
}

#[cfg(not(unix))]
fn uds_transport<T>(_request: &Request<T>) -> Transport {
    Transport::Uds {
        uid: u32::MAX,
        gid: u32::MAX,
        pid: 0,
    }
}

#[cfg(windows)]
fn named_pipe_transport<T>(request: &Request<T>) -> Transport {
    // tonic's named-pipe connect info exposes only the client pid today; the
    // real client SID must be gathered producer-side (a follow-up gap noted in
    // task 3.3). Client-SID gathering is deferred, so the SID is empty; the auth
    // layer's peer resolver maps the empty SID to anonymous, so an anonymous
    // named-pipe listener functions until real SID gathering lands.
    let pid = request
        .extensions()
        .get::<NamedPipeConnectInfo>()
        .and_then(|info| info.client_process_id())
        .unwrap_or(0);
    Transport::NamedPipe {
        sid: String::new(),
        pid,
    }
}

#[cfg(not(windows))]
fn named_pipe_transport<T>(_request: &Request<T>) -> Transport {
    Transport::NamedPipe {
        sid: String::new(),
        pid: 0,
    }
}

#[derive(Clone)]
pub(crate) struct GrpcHealthService {
    broker_handle: BrokerHandle,
}

impl GrpcHealthService {
    fn broker(&self) -> Arc<Broker> {
        self.broker_handle.load_full()
    }
}

/// Build a `tonic::Status` folding `audit_id` into `pb::ErrorDetail`;
/// preferred over `protocol::error_to_status` when a `RequestContext` is in scope.
fn ctx_status(error: ovstorage::Error, context: &RequestContext) -> Status {
    protocol::error_to_status_with_context(error, None, context.audit_id.as_deref(), None)
}

/// Like [`ctx_status`] but also threads the parsed `address`.
fn ctx_status_addr(
    error: ovstorage::Error,
    context: &RequestContext,
    address: &ovstorage_plugin::Url,
) -> Status {
    protocol::error_to_status_with_context(error, Some(address), context.audit_id.as_deref(), None)
}

type GrpcReadStream =
    Pin<Box<dyn Stream<Item = Result<pb::ReadResponse, Status>> + Send + 'static>>;

/// Frame a whole-object `Bytes` read body the way the streaming arm
/// frames a backend-yielded stream: an info frame first, then the body
/// split into `READ_BODY_CHUNK_BYTES`-bounded body frames, with gRPC
/// stream close as the terminator (no explicit EOF frame). An empty
/// body yields the info frame alone, matching a zero-chunk stream.
///
/// Chunks slice the owned `bytes` in place and copy one chunk at a time
/// into each frame; the iterator is polled lazily by tonic, so no path
/// buffers a second whole copy of the object.
fn bytes_read_frames(
    info: &ObjectInfo,
    bytes: Vec<u8>,
) -> impl Iterator<Item = Result<pb::ReadResponse, Status>> + Send + 'static {
    let info_frame = pb::ReadResponse {
        result: Some(pb::read_response::Result::Info(
            protocol::object_info_to_proto(info),
        )),
    };
    let mut offset = 0usize;
    let body_frames = std::iter::from_fn(move || {
        if offset >= bytes.len() {
            return None;
        }
        let end = offset
            .saturating_add(READ_BODY_CHUNK_BYTES)
            .min(bytes.len());
        let frame = pb::ReadResponse {
            result: Some(pb::read_response::Result::Body(bytes[offset..end].to_vec())),
        };
        offset = end;
        Some(Ok(frame))
    });
    std::iter::once(Ok(info_frame)).chain(body_frames)
}
type GrpcWriteStream =
    Pin<Box<dyn Stream<Item = Result<pb::WriteResponse, Status>> + Send + 'static>>;

struct CancelOnDropWatchDirectoryStream {
    inner: ReceiverStream<Result<pb::WatchDirectoryResponse, Status>>,
    cancel: ovstorage::CancellationToken,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Stream for CancelOnDropWatchDirectoryStream {
    type Item = Result<pb::WatchDirectoryResponse, Status>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

impl Drop for CancelOnDropWatchDirectoryStream {
    fn drop(&mut self) {
        self.cancel.cancel();
        // Closing the receiver is distinct from cancelling the backend: it
        // wakes a worker blocked in `blocking_send` on a full response queue.
        self.inner.close();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

type GrpcWatchDirectoryStream =
    Pin<Box<dyn Stream<Item = Result<pb::WatchDirectoryResponse, Status>> + Send + 'static>>;
type GrpcListStream =
    Pin<Box<dyn Stream<Item = Result<pb::ListResponse, Status>> + Send + 'static>>;
type GrpcListVersionsStream =
    Pin<Box<dyn Stream<Item = Result<pb::ListVersionsResponse, Status>> + Send + 'static>>;

/// Forward a stack listing onto a gRPC server stream in bounded frames.
///
/// Entries are batched into frames of at most `LIST_FRAME_ENTRIES`; the next
/// entry is pulled from the stack only after the previous frame was accepted
/// by the channel, so a slow client holds the upstream listing at its current
/// position instead of buffering the directory. A mid-stream error becomes
/// the terminal gRPC status, and the client closing the RPC cancels the stack
/// stream.
fn forward_list_stream<F, R>(
    mut stream: ovstorage::ListStream,
    cancel: ovstorage::CancellationToken,
    context: RequestContext,
    frame: F,
) -> tokio_stream::wrappers::ReceiverStream<Result<R, Status>>
where
    F: Fn(Vec<pb::ObjectInfo>) -> R + Send + 'static,
    R: Send + 'static,
{
    use futures::StreamExt as _;

    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<R, Status>>(4);
    let closed_sender = sender.clone();
    let closed_cancel = cancel.clone();
    let worker_done = cancel.clone();
    drop(tokio::spawn(async move {
        tokio::select! {
            _ = closed_sender.closed() => closed_cancel.cancel(),
            _ = worker_done.cancelled() => {}
        }
    }));
    let worker_cancel = cancel.clone();
    drop(tokio::spawn(async move {
        let _cancel_guard = worker_cancel.drop_guard();
        let mut batch = Vec::with_capacity(protocol::LIST_FRAME_ENTRIES);
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                next = stream.next() => next,
            };
            match next {
                Some(Ok(item)) => {
                    batch.push(protocol::object_info_to_proto(&item));
                    if batch.len() < protocol::LIST_FRAME_ENTRIES {
                        continue;
                    }
                    if sender
                        .send(Ok(frame(std::mem::take(&mut batch))))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Some(Err(error)) => {
                    if !batch.is_empty()
                        && sender
                            .send(Ok(frame(std::mem::take(&mut batch))))
                            .await
                            .is_err()
                    {
                        break;
                    }
                    let _ = sender.send(Err(ctx_status(error, &context))).await;
                    break;
                }
                None => {
                    if !batch.is_empty() {
                        let _ = sender.send(Ok(frame(batch))).await;
                    }
                    break;
                }
            }
        }
    }));
    tokio_stream::wrappers::ReceiverStream::new(receiver)
}
type GrpcWatchAddressRootsStream =
    Pin<Box<dyn Stream<Item = Result<pb::AddressRootsChange, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl pb::broker_service_server::BrokerService for GrpcBrokerService {
    type ReadStream = GrpcReadStream;
    type WriteStream = GrpcWriteStream;
    type WatchDirectoryStream = GrpcWatchDirectoryStream;
    type ListStream = GrpcListStream;
    type ListVersionsStream = GrpcListVersionsStream;
    type WatchAddressRootsStream = GrpcWatchAddressRootsStream;
    type AuthStream = GrpcAuthStream;

    async fn list_address_roots(
        &self,
        request: Request<pb::ListAddressRootsRequest>,
    ) -> Result<GrpcResponse<pb::ListAddressRootsResponse>, Status> {
        let context = self.request_context(&request)?;
        let span = tracing::info_span!(
            "broker.list_address_roots",
            op = "list_address_roots",
            audit_id = context.audit_id.as_deref(),
        );
        async move {
            let broker = self.broker();
            let roots = broker
                .list_address_roots(&context)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::ListAddressRootsResponse {
                roots: roots.iter().map(protocol::address_root_to_proto).collect(),
            }))
        }
        .instrument(span)
        .await
    }

    async fn watch_address_roots(
        &self,
        request: Request<pb::WatchAddressRootsRequest>,
    ) -> Result<GrpcResponse<Self::WatchAddressRootsStream>, Status> {
        let context = self.request_context(&request)?;
        let _span = tracing::info_span!(
            "broker.watch_address_roots",
            op = "watch_address_roots",
            audit_id = context.audit_id.as_deref(),
        );
        let _guard = _span.enter();
        // Snapshot-once today; deltas land when the route table can
        // mutate at runtime.
        let broker = self.broker();
        let roots = broker
            .list_address_roots(&context)
            .await
            .map_err(|e| ctx_status(e, &context))?;
        let snapshot = ovstorage_broker_protocol::AddressRootsChange::Snapshot(roots);
        let snapshot_proto = protocol::address_roots_change_to_proto(&snapshot);
        let stream = tokio_stream::once(Ok(snapshot_proto));
        Ok(GrpcResponse::new(Box::pin(stream)))
    }

    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> Result<GrpcResponse<pb::StatResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.stat",
            op = "stat",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let info = self
                .broker()
                .stat(
                    &context,
                    address.clone(),
                    protocol::stat_options_from_proto(request.options),
                )
                .await
                .map_err(|e| ctx_status_addr(e, &context, &address))?;
            Ok(GrpcResponse::new(pb::StatResponse {
                info: Some(protocol::object_info_to_proto(&info)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn read(
        &self,
        request: Request<pb::ReadRequest>,
    ) -> Result<GrpcResponse<Self::ReadStream>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let _span = tracing::info_span!(
            "broker.read",
            op = "read",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        let _guard = _span.enter();
        let outcome = self
            .broker()
            .read(
                &context,
                address.clone(),
                protocol::read_options_from_proto(request.options),
            )
            .await
            .map_err(|e| ctx_status_addr(e, &context, &address))?;
        match outcome {
            BrokerReadOutcome::Bytes { info, bytes } => {
                // Info frame then body split into bounded frames, same
                // shape the streaming arm emits; gRPC stream close is the
                // terminator. Chunking keeps a large cache-hit / bounded
                // body under gRPC's per-frame message-size limit.
                Ok(GrpcResponse::new(Box::pin(tokio_stream::iter(
                    bytes_read_frames(&info, bytes),
                ))))
            }
            BrokerReadOutcome::Redirect(redirect) => {
                // Standalone redirect; no preceding info frame.
                let response = pb::ReadResponse {
                    result: Some(pb::read_response::Result::Redirect(
                        protocol::read_redirect_to_proto(&redirect),
                    )),
                };
                Ok(GrpcResponse::new(Box::pin(tokio_stream::iter(vec![Ok(
                    response,
                )]))))
            }
            BrokerReadOutcome::Stream { info, stream } => {
                // Server-streaming: info then 0+ body chunks; peak
                // broker memory bounded by chunk size × channel cap (16).
                let info_frame = pb::ReadResponse {
                    result: Some(pb::read_response::Result::Info(
                        protocol::object_info_to_proto(&info),
                    )),
                };
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<pb::ReadResponse, Status>>(16);
                if tx.send(Ok(info_frame)).await.is_err() {
                    return Ok(GrpcResponse::new(Box::pin(
                        tokio_stream::wrappers::ReceiverStream::new(rx),
                    )));
                }
                tokio::spawn(async move {
                    use futures::StreamExt;
                    let mut s = stream;
                    loop {
                        match s.next().await {
                            None => return,
                            Some(Ok(chunk)) => {
                                let chunk_vec: Vec<u8> = chunk.to_vec();
                                if tx
                                    .send(Ok(pb::ReadResponse {
                                        result: Some(pb::read_response::Result::Body(chunk_vec)),
                                    }))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Some(Err(error)) => {
                                let _ = tx.send(Err(protocol::error_to_status(error))).await;
                                return;
                            }
                        }
                    }
                });
                Ok(GrpcResponse::new(Box::pin(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                )))
            }
        }
    }

    async fn write(
        &self,
        request: Request<tonic::Streaming<pb::WriteRequest>>,
    ) -> Result<GrpcResponse<Self::WriteStream>, Status> {
        let context = self.request_context(&request)?;
        let broker = self.broker();
        let mut stream = request.into_inner();
        // First frame must be Open so authz runs before any chunk is
        // buffered; otherwise an unauthorized caller could push
        // arbitrary bytes before being rejected.
        let first = stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("write missing open step"))?;
        let open = match first
            .step
            .ok_or_else(|| Status::invalid_argument("broker write request is missing a step"))?
        {
            pb::write_request::Step::Open(open) => open,
            pb::write_request::Step::Chunk(_) => {
                return Err(Status::invalid_argument(
                    "write must begin with Open before any Chunk",
                ));
            }
            pb::write_request::Step::RedirectResults(_) => {
                return Err(Status::invalid_argument(
                    "redirect results must be sent with ContinueWrite",
                ));
            }
        };
        let address = protocol::object_address_from_proto(open.address)
            .map_err(|e| ctx_status(e, &context))?;
        let _span = tracing::info_span!(
            "broker.write",
            op = "write",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        let _guard = _span.enter();
        let options = protocol::write_options_from_proto(open.options)
            .map_err(|e| ctx_status_addr(e, &context, &address))?;
        // Built-in auth can reject from its typed preflight before any Chunk is
        // consumed. Plugin auth has no preflight slot and receives the unpulled
        // body as its authoritative in-Stack request. Both routes feed the same
        // accumulator: here after built-in preflight, or beneath plugin auth
        // after delegation. It coalesces empty/small uploads to replayable Bytes
        // and passes over-threshold uploads on as a windowed stream.
        let body = if broker.write_admission() == ListenerWriteAdmission::HostPreflight {
            broker
                .authorize_write(&context, &address)
                .await
                .map_err(|e| ctx_status_addr(e, &context, &address))?;
            select_write_body(stream)
                .await
                .map_err(|e| ctx_status_addr(e, &context, &address))?
        } else {
            Body::Stream(lazy_write_body(stream))
        };
        let outcome = broker
            .write(&context, address, body, options)
            .await
            .map_err(|e| ctx_status(e, &context))?;
        let response = write_response_from_outcome(outcome);
        Ok(GrpcResponse::new(Box::pin(tokio_stream::iter(vec![Ok(
            response,
        )]))))
    }

    async fn write_redirect(
        &self,
        request: Request<pb::WriteRedirectRequest>,
    ) -> Result<GrpcResponse<pb::WriteRedirectResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.write_redirect",
            op = "write_redirect",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let options = protocol::write_options_from_proto(request.options)
                .map_err(|e| ctx_status(e, &context))?;
            let batch = self
                .broker()
                .write_redirect(&context, address, options)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::WriteRedirectResponse {
                redirects: Some(protocol::write_redirect_batch_to_proto(&batch)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn continue_write(
        &self,
        request: Request<pb::ContinueWriteRequest>,
    ) -> Result<GrpcResponse<pb::ContinueWriteResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.continue_write",
            op = "continue_write",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let step = self
                .broker()
                .continue_write(
                    &context,
                    address,
                    protocol::write_redirect_batch_from_proto(request.redirects)
                        .map_err(|e| ctx_status(e, &context))?,
                    protocol::redirect_result_batch_from_proto(request.results)
                        .map_err(|e| ctx_status(e, &context))?,
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            let proto_step = match step {
                ovstorage_plugin::WriteStep::Redirects(batch) => {
                    pb::continue_write_response::Step::Redirects(
                        protocol::write_redirect_batch_to_proto(&batch),
                    )
                }
                ovstorage_plugin::WriteStep::Done(result) => {
                    pb::continue_write_response::Step::Done(protocol::write_result_to_proto(
                        &result,
                    ))
                }
            };
            Ok(GrpcResponse::new(pb::ContinueWriteResponse {
                step: Some(proto_step),
            }))
        }
        .instrument(span)
        .await
    }

    async fn delete(
        &self,
        request: Request<pb::DeleteRequest>,
    ) -> Result<GrpcResponse<pb::DeleteResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.delete",
            op = "delete",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            self.broker()
                .delete(
                    &context,
                    address,
                    protocol::delete_options_from_proto(request.options),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::DeleteResponse {}))
        }
        .instrument(span)
        .await
    }

    async fn list(
        &self,
        request: Request<pb::ListRequest>,
    ) -> Result<GrpcResponse<Self::ListStream>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let prefix = protocol::object_address_from_proto(request.prefix)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.list",
            op = "list",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&prefix),
        );
        async move {
            let cancel = ovstorage::CancellationToken::new();
            let stream = self
                .broker()
                .list(
                    &context,
                    prefix,
                    protocol::list_options_from_proto(request.options),
                    Some(cancel.clone()),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            let frames =
                forward_list_stream(stream, cancel, context, |items| pb::ListResponse { items });
            Ok(GrpcResponse::new(Box::pin(frames) as Self::ListStream))
        }
        .instrument(span)
        .await
    }

    async fn list_versions(
        &self,
        request: Request<pb::ListVersionsRequest>,
    ) -> Result<GrpcResponse<Self::ListVersionsStream>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.list_versions",
            op = "list_versions",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let cancel = ovstorage::CancellationToken::new();
            let stream = self
                .broker()
                .list_versions(
                    &context,
                    address,
                    protocol::list_versions_options_from_proto(request.options),
                    Some(cancel.clone()),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            let frames = forward_list_stream(stream, cancel, context, |items| {
                pb::ListVersionsResponse { items }
            });
            Ok(GrpcResponse::new(
                Box::pin(frames) as Self::ListVersionsStream
            ))
        }
        .instrument(span)
        .await
    }

    async fn get_latest_version(
        &self,
        request: Request<pb::GetLatestVersionRequest>,
    ) -> Result<GrpcResponse<pb::GetLatestVersionResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.get_latest_version",
            op = "get_latest_version",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let item = self
                .broker()
                .get_latest_version(&context, address)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::GetLatestVersionResponse {
                version: Some(protocol::object_info_to_proto(&item)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn watch_directory(
        &self,
        request: Request<pb::WatchDirectoryRequest>,
    ) -> Result<GrpcResponse<Self::WatchDirectoryStream>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let prefix = request.prefix.clone();
        let prefix_addr = protocol::object_address_from_proto(prefix.clone())
            .map_err(|e| ctx_status(e, &context))?;
        let _span = tracing::info_span!(
            "broker.watch_directory",
            op = "watch_directory",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&prefix_addr),
        );
        let _guard = _span.enter();
        let (stream, rpc_cancel) = self
            .broker()
            .watch_directory_with_cancel(
                &context,
                prefix_addr,
                protocol::watch_directory_options_from_proto(&request),
                None,
            )
            .await
            .map_err(|e| ctx_status(e, &context))?;
        let (sender, receiver) = tokio::sync::mpsc::channel(16);
        let closed_sender = sender.clone();
        let closed_cancel = rpc_cancel.clone();
        let worker_done = rpc_cancel.clone();
        drop(tokio::spawn(async move {
            tokio::select! {
                _ = closed_sender.closed() => closed_cancel.cancel(),
                _ = worker_done.cancelled() => {}
            }
        }));
        let worker_cancel = rpc_cancel.clone();
        let join = std::thread::Builder::new()
            .name("ovs-grpc-watch".into())
            .spawn(move || {
                let _cancel_guard = worker_cancel.drop_guard();
                for event in stream {
                    let response = event
                        .map(|event| pb::WatchDirectoryResponse {
                            event: Some(protocol::change_event_to_proto(&event)),
                        })
                        .map_err(|e| ctx_status(e, &context));
                    if sender.blocking_send(response).is_err() {
                        break;
                    }
                }
            })
            .map_err(|error| {
                rpc_cancel.cancel();
                Status::resource_exhausted(format!(
                    "failed to allocate watch stream worker: {error}"
                ))
            })?;
        Ok(GrpcResponse::new(Box::pin(
            CancelOnDropWatchDirectoryStream {
                inner: ReceiverStream::new(receiver),
                cancel: rpc_cancel,
                join: Some(join),
            },
        )))
    }

    async fn create_directory(
        &self,
        request: Request<pb::CreateDirectoryRequest>,
    ) -> Result<GrpcResponse<pb::CreateDirectoryResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.create_directory",
            op = "create_directory",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let info = self
                .broker()
                .create_directory(
                    &context,
                    address,
                    protocol::create_directory_options_from_proto(request.options),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::CreateDirectoryResponse {
                info: Some(protocol::object_info_to_proto(&info)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn delete_directory(
        &self,
        request: Request<pb::DeleteDirectoryRequest>,
    ) -> Result<GrpcResponse<pb::DeleteDirectoryResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.delete_directory",
            op = "delete_directory",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            self.broker()
                .delete_directory(
                    &context,
                    address,
                    protocol::delete_directory_options_from_proto(request.options),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::DeleteDirectoryResponse {}))
        }
        .instrument(span)
        .await
    }

    async fn copy(
        &self,
        request: Request<pb::CopyRequest>,
    ) -> Result<GrpcResponse<pb::CopyResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let source = protocol::object_address_from_proto(request.source)
            .map_err(|e| ctx_status(e, &context))?;
        let destination = protocol::object_address_from_proto(request.destination)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.copy",
            op = "copy",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&source),
        );
        async move {
            let options = protocol::copy_options_from_proto(request.options)
                .map_err(|e| ctx_status(e, &context))?;
            let result = self
                .broker()
                .copy(&context, source, destination, options)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::CopyResponse {
                result: Some(protocol::write_result_to_proto(&result)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn rename(
        &self,
        request: Request<pb::RenameRequest>,
    ) -> Result<GrpcResponse<pb::RenameResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let source = protocol::object_address_from_proto(request.source)
            .map_err(|e| ctx_status(e, &context))?;
        let destination = protocol::object_address_from_proto(request.destination)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.rename",
            op = "rename",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&source),
        );
        async move {
            let options = protocol::rename_options_from_proto(request.options)
                .map_err(|e| ctx_status(e, &context))?;
            self.broker()
                .rename(&context, source, destination, options)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::RenameResponse {}))
        }
        .instrument(span)
        .await
    }

    async fn update_metadata(
        &self,
        request: Request<pb::UpdateMetadataRequest>,
    ) -> Result<GrpcResponse<pb::UpdateMetadataResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address.clone())
            .map_err(|e| ctx_status(e, &context))?;
        let options = protocol::update_metadata_options_from_proto(&request);
        let span = tracing::info_span!(
            "broker.update_metadata",
            op = "update_metadata",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let info = self
                .broker()
                .update_metadata(&context, address, options)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::UpdateMetadataResponse {
                info: Some(protocol::object_info_to_proto(&info)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn check_access(
        &self,
        request: Request<pb::CheckAccessRequest>,
    ) -> Result<GrpcResponse<pb::CheckAccessResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.check_access",
            op = "check_access",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let decision = self
                .broker()
                .check_access(
                    &context,
                    address,
                    protocol::access_ops_from_proto(request.operations),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::CheckAccessResponse {
                decision: Some(protocol::access_decision_to_proto(&decision)),
            }))
        }
        .instrument(span)
        .await
    }

    async fn auth(
        &self,
        request: Request<pb::AuthRequest>,
    ) -> Result<GrpcResponse<Self::AuthStream>, Status> {
        let context = self.request_context(&request)?;
        let capability = protocol::capability_from_metadata(request.metadata());
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address)
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.auth",
            op = "auth",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let cancel = ovstorage::CancellationToken::new();
            let broker = self.broker();
            let failure_diagnostic = broker.upstream_auth_failure_diagnostic(&address);
            let stream = broker
                .open_upstream_auth_stream(
                    &context,
                    capability,
                    address.clone(),
                    Some(cancel.clone()),
                )
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(bridge_auth_stream(
                stream,
                address,
                context,
                cancel,
                failure_diagnostic,
            )?))
        }
        .instrument(span)
        .await
    }

    async fn register_credential(
        &self,
        request: Request<pb::RegisterCredentialRequest>,
    ) -> Result<GrpcResponse<pb::RegisterCredentialResponse>, Status> {
        let context = self.request_context(&request)?;
        let request = request.into_inner();
        let address = protocol::object_address_from_proto(request.address.clone())
            .map_err(|e| ctx_status(e, &context))?;
        let span = tracing::info_span!(
            "broker.register_credential",
            op = "register_credential",
            audit_id = context.audit_id.as_deref(),
            object.address = %crate::trace::RedactedUrl(&address),
        );
        async move {
            let payload = register_credential_payload_from_proto(request)
                .map_err(|e| ctx_status(e, &context))?;
            self.broker()
                .register_upstream_credential(&context, address, payload)
                .await
                .map_err(|e| ctx_status(e, &context))?;
            Ok(GrpcResponse::new(pb::RegisterCredentialResponse {}))
        }
        .instrument(span)
        .await
    }
}

#[tonic::async_trait]
impl health_pb::health_server::Health for GrpcHealthService {
    async fn check(
        &self,
        _request: Request<health_pb::HealthCheckRequest>,
    ) -> Result<GrpcResponse<health_pb::HealthCheckResponse>, Status> {
        let status = if self.broker().health().is_ok() {
            health_pb::health_check_response::ServingStatus::Serving
        } else {
            health_pb::health_check_response::ServingStatus::NotServing
        };
        Ok(GrpcResponse::new(health_pb::HealthCheckResponse {
            status: status as i32,
        }))
    }
}

#[cfg(test)]
mod watch_stream_drop_tests {
    use super::*;

    fn response() -> Result<pb::WatchDirectoryResponse, Status> {
        Ok(pb::WatchDirectoryResponse { event: None })
    }

    #[test]
    fn drop_unblocks_worker_when_response_channel_is_full() {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        sender
            .blocking_send(response())
            .expect("first response fills the channel");

        let (attempting_tx, attempting_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            attempting_tx.send(()).unwrap();
            assert!(
                sender.blocking_send(response()).is_err(),
                "closing the receiver wakes the blocked sender"
            );
        });
        attempting_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker reaches the blocking send");

        let stream = CancelOnDropWatchDirectoryStream {
            inner: ReceiverStream::new(receiver),
            cancel: ovstorage::CancellationToken::new(),
            join: Some(worker),
        };
        let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(stream);
            dropped_tx.send(()).unwrap();
        });

        dropped_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("dropping the stream must not wait on a full channel");
        dropper.join().unwrap();
    }
}

#[cfg(test)]
mod plaintext_listener_warn_tests {
    use super::*;

    fn listener(allow_plaintext: bool, tls: bool) -> BrokerListenerConfig {
        BrokerListenerConfig {
            bind: "0.0.0.0:8787".into(),
            tls: tls.then(|| BrokerListenerTlsConfig {
                cert_path: "server.crt".into(),
                key_path: "server.key".into(),
                client_ca_path: None,
            }),
            trusted_proxy: false,
            allow_plaintext,
            trusted_peers: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            auth: Some(toml::Value::String("anonymous".into())),
        }
    }

    fn warns_for(
        listen: &str,
        config: &BrokerListenerConfig,
    ) -> Vec<ovstorage_test_log::CapturedEvent> {
        let ((), events) = ovstorage_test_log::capture(|| {
            warn_if_plaintext_beyond_loopback(listen.parse().unwrap(), config);
        });
        events
            .into_iter()
            .filter(|event| {
                event.target() == "ovstorage.broker.lifecycle"
                    && event.level() == tracing::Level::WARN
            })
            .collect()
    }

    /// A plaintext listener that is reachable beyond loopback says so once, at
    /// bind, naming the opt-in, the bind and the size of the access list. The
    /// validator accepts the setting silently, so this is the operator's only
    /// reminder that the listener carries no transport security.
    #[test]
    fn plaintext_beyond_loopback_warns_once_naming_the_risk() {
        for listen in ["0.0.0.0:8787", "10.1.2.3:8787", "[::]:8787"] {
            let warns = warns_for(listen, &listener(true, false));
            assert_eq!(warns.len(), 1, "{listen}: {warns:?}");
            let warn = &warns[0];
            assert_eq!(warn.field_text("event"), Some("plaintext_listener"));
            assert_eq!(warn.field_text("bind"), Some(listen));
            assert_eq!(warn.field_text("trusted_peers"), Some("2"));
            let message = warn.message().unwrap();
            assert!(message.contains("allow_plaintext"), "{message}");
            assert!(message.contains("no transport security"), "{message}");
        }
    }

    /// Nothing to warn about: loopback needs no opt-in, TLS is transport
    /// security, and a listener that did not opt in could not have been
    /// validated onto a public bind in the first place.
    #[test]
    fn no_warning_where_the_listener_is_not_plaintext_beyond_loopback() {
        for (listen, config) in [
            ("127.0.0.1:8787", listener(true, false)),
            ("[::1]:8787", listener(true, false)),
            ("0.0.0.0:8787", listener(true, true)),
            ("0.0.0.0:8787", listener(false, false)),
        ] {
            let warns = warns_for(listen, &config);
            assert!(warns.is_empty(), "{listen}: {warns:?}");
        }
    }
}

#[cfg(test)]
mod write_chunk_classify_tests {
    use crate::write_body::{ChunkDisposition, classify_write_chunk};

    const THRESHOLD: usize = 1024;

    /// OOM guard: an unbounded run of empty chunk frames is always discarded
    /// and never advances the buffered length, so `buffered`/`buffered_len` stay
    /// pinned regardless of frame count. Simulate the drain loop's accounting.
    #[test]
    fn empty_chunks_are_discarded_and_never_buffered() {
        // Mirror the drain loop's accounting: it only pushes a frame / advances
        // `buffered_len` on `ChunkDisposition::Buffer`. Feed a run of empty chunks
        // well beyond any plausible frame count and confirm the buffer state never
        // moves — the unbounded-empty-frame heap growth cannot occur.
        let mut buffered_frames = 0usize;
        let mut buffered_len = 0usize;
        for _ in 0..1_000_000 {
            match classify_write_chunk(0, buffered_len, THRESHOLD) {
                ChunkDisposition::Discard => {}
                ChunkDisposition::Buffer => {
                    buffered_frames += 1;
                    buffered_len += 1;
                }
                other => panic!("empty chunk must be discarded, got {other:?}"),
            }
        }
        assert_eq!(buffered_frames, 0, "no empty frame is ever retained");
        assert_eq!(
            buffered_len, 0,
            "empty frames never advance buffered length"
        );
    }

    #[test]
    fn non_empty_chunk_dispositions() {
        // Under threshold → buffered.
        assert_eq!(
            classify_write_chunk(512, 0, THRESHOLD),
            ChunkDisposition::Buffer
        );
        // Crossing the threshold → overflow to the streaming path.
        assert_eq!(
            classify_write_chunk(600, 512, THRESHOLD),
            ChunkDisposition::Overflow
        );
        // No cumulative cap: a body far past the threshold still streams.
        assert_eq!(
            classify_write_chunk(1, usize::MAX, THRESHOLD),
            ChunkDisposition::Overflow
        );
        // A zero-length frame is discarded even when buffered_len is already high.
        assert_eq!(
            classify_write_chunk(0, usize::MAX, THRESHOLD),
            ChunkDisposition::Discard
        );
    }
}

#[cfg(test)]
mod windowed_body_stream_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    const FRAME: usize = 1024 * 1024;
    const FRAMES: usize = 64;
    const TOTAL: usize = FRAME * FRAMES;
    /// The most a write may have read from its source and not yet handed past
    /// the plugin: the window plus the one frame waiting to enter it.
    const HELD_BOUND: usize = WRITE_STREAM_WINDOW_BYTES + FRAME;

    #[tokio::test]
    async fn admitted_allocation_matches_its_window_charge() {
        let window = Arc::new(Semaphore::new(64));
        let mut frame = Vec::with_capacity(4096);
        frame.push(7);
        let (chunk, _permit) = admit_to_window(&window, frame).await.unwrap();
        let chunk = chunk.unwrap();
        assert_eq!(chunk, [7]);
        assert_eq!(chunk.capacity(), 64 - window.available_permits());
    }

    /// A fast source of `FRAMES` patterned frames that counts what the bridge
    /// has pulled from it, standing in for a client sending at full speed.
    fn counting_source(
        pulled: Arc<AtomicUsize>,
    ) -> impl futures::Stream<Item = ovstorage::Result<Vec<u8>>> + Send + 'static {
        futures::stream::iter((0..FRAMES).map(move |frame| {
            pulled.fetch_add(FRAME, Ordering::SeqCst);
            Ok(vec![frame as u8; FRAME])
        }))
    }

    /// Sets its flag when dropped; a source carrying one reports when the
    /// bridge has let go of it.
    struct SetOnDrop(Arc<AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// `source`, flagging `dropped` once the bridge drops it.
    fn guarded<S>(
        source: S,
        dropped: Arc<AtomicBool>,
    ) -> impl futures::Stream<Item = ovstorage::Result<Vec<u8>>> + Send + 'static
    where
        S: futures::Stream<Item = ovstorage::Result<Vec<u8>>> + Send + 'static,
    {
        use futures::StreamExt as _;
        let guard = SetOnDrop(dropped);
        source.map(move |item| {
            let _ = &guard;
            item
        })
    }

    /// Wait for `flag` to be set, failing with `what` after a deadline.
    async fn eventually(flag: &AtomicBool, what: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !flag.load(Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Wait until `counter` has moved and then stops moving, and return its
    /// value. A counter still at zero has not started, so it never settles.
    async fn settled(counter: &AtomicUsize) -> usize {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut last = counter.load(Ordering::SeqCst);
        let mut stable_since = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let now = counter.load(Ordering::SeqCst);
            if now != last {
                last = now;
                stable_since = tokio::time::Instant::now();
            } else if now > 0 && stable_since.elapsed() >= Duration::from_millis(200) {
                return now;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "source pull count never settled"
            );
        }
    }

    /// A plugin that has not started reading holds the source back once the
    /// window is full: the bridge pulls a window's worth, not the object.
    #[tokio::test(flavor = "multi_thread")]
    async fn unread_body_holds_at_most_the_window() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let body = spawn_windowed_body_stream(counting_source(pulled.clone()), Vec::new(), false);

        let held = settled(&pulled).await;
        assert!(
            held >= WRITE_STREAM_WINDOW_BYTES,
            "the bridge should fill its window ahead of the plugin, pulled {held}"
        );
        assert!(
            held <= HELD_BOUND,
            "an unread body must hold at most {HELD_BOUND} bytes, pulled {held} of {TOTAL}"
        );

        let received = tokio::task::spawn_blocking(move || {
            let mut received = 0usize;
            for (frame, chunk) in body.enumerate() {
                let chunk = chunk.unwrap();
                assert!(chunk.iter().all(|byte| *byte == frame as u8));
                received += chunk.len();
            }
            received
        })
        .await
        .unwrap();
        assert_eq!(received, TOTAL, "the windowed body must carry every byte");
    }

    /// A plugin that reads slower than the source sends never lets the bridge
    /// run further ahead than the window, at any point of the write.
    #[tokio::test(flavor = "multi_thread")]
    async fn slow_plugin_keeps_the_body_within_the_window() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let body = spawn_windowed_body_stream(counting_source(pulled.clone()), Vec::new(), false);

        let (max_ahead, received) = tokio::task::spawn_blocking(move || {
            let mut released = 0usize;
            let mut max_ahead = 0usize;
            for chunk in body {
                let chunk = chunk.unwrap();
                std::thread::sleep(Duration::from_millis(2));
                max_ahead = max_ahead.max(pulled.load(Ordering::SeqCst) - released);
                released += chunk.len();
            }
            (max_ahead, released)
        })
        .await
        .unwrap();
        assert_eq!(received, TOTAL);
        assert!(
            max_ahead <= HELD_BOUND,
            "the bridge ran {max_ahead} bytes ahead of the plugin; bound is {HELD_BOUND}"
        );
    }

    /// A frame larger than the window takes the whole window instead of
    /// waiting forever for permits that do not exist.
    #[tokio::test(flavor = "multi_thread")]
    async fn frame_larger_than_the_window_still_streams() {
        let large = vec![7u8; WRITE_STREAM_WINDOW_BYTES * 2];
        let source = futures::stream::iter(vec![Ok(vec![1u8; FRAME]), Ok(large.clone())]);
        let body = spawn_windowed_body_stream(source, vec![vec![0u8; FRAME]], false);
        let chunks = tokio::task::spawn_blocking(move || {
            body.map(|chunk| chunk.unwrap().len()).collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert_eq!(chunks, vec![FRAME, FRAME, large.len()]);
    }

    /// A source failure reaches the plugin as the body's last item; a streamed
    /// body is not replayable, so the write fails instead of retrying.
    #[tokio::test(flavor = "multi_thread")]
    async fn source_failure_ends_the_body_with_its_error() {
        let source = futures::stream::iter(vec![
            Ok(vec![1u8; FRAME]),
            Err(ovstorage::Error::new(
                ovstorage::ErrorCode::Cancelled,
                "client cancelled write",
            )),
            Ok(vec![2u8; FRAME]),
        ]);
        let body = spawn_windowed_body_stream(source, Vec::new(), false);
        let items = tokio::task::spawn_blocking(move || {
            body.map(|chunk| chunk.map(|chunk| chunk.len()).map_err(|e| e.code()))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert_eq!(items, vec![Ok(FRAME), Err(ovstorage::ErrorCode::Cancelled)]);
    }

    /// Dropping the body, as a plugin that fails mid-write does, closes the
    /// window and stops the bridge reading the source.
    #[tokio::test(flavor = "multi_thread")]
    async fn dropped_body_stops_reading_the_source() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let body = spawn_windowed_body_stream(counting_source(pulled.clone()), Vec::new(), false);
        tokio::task::spawn_blocking(move || {
            let mut body = body;
            body.next_chunk().unwrap().unwrap();
        })
        .await
        .unwrap();
        let stopped = settled(&pulled).await;
        assert!(
            stopped <= HELD_BOUND + FRAME,
            "a dropped body must stop the source, pulled {stopped} of {TOTAL}"
        );
    }

    /// A body dropped unread while its queued chunks hold the whole window
    /// still releases the source: closing the window wakes the producer that
    /// waits for permits no queued chunk will give back.
    #[tokio::test(flavor = "multi_thread")]
    async fn dropped_body_with_a_full_window_releases_the_source() {
        const LARGE: usize = WRITE_STREAM_WINDOW_BYTES / 2;
        let pulled = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let counted = pulled.clone();
        let source = futures::stream::iter((0..FRAMES).map(move |_| {
            counted.fetch_add(LARGE, Ordering::SeqCst);
            Ok(vec![0u8; LARGE])
        }));
        let body = spawn_windowed_body_stream(guarded(source, dropped.clone()), Vec::new(), false);

        let held = settled(&pulled).await;
        assert_eq!(
            held,
            WRITE_STREAM_WINDOW_BYTES + LARGE,
            "two queued frames fill the window and a third waits for it"
        );
        drop(body);
        eventually(
            &dropped,
            "a body dropped with a full window must release the source",
        )
        .await;
    }

    /// A body dropped while the client sends nothing releases the source at
    /// once instead of holding the request stream until the client's next
    /// frame.
    #[tokio::test(flavor = "multi_thread")]
    async fn dropped_body_releases_an_idle_source() {
        use futures::StreamExt as _;

        let dropped = Arc::new(AtomicBool::new(false));
        let source =
            futures::stream::once(async { Ok(vec![1u8; FRAME]) }).chain(futures::stream::pending());
        let body = spawn_windowed_body_stream(guarded(source, dropped.clone()), Vec::new(), false);
        tokio::task::spawn_blocking(move || {
            let mut body = body;
            assert_eq!(body.next_chunk().unwrap().unwrap().len(), FRAME);
        })
        .await
        .unwrap();
        eventually(
            &dropped,
            "a body dropped while the source is idle must release the source",
        )
        .await;
    }
}

#[cfg(test)]
mod bytes_frame_tests {
    use super::*;

    /// Reassemble the `Body` frames and return `(body_frame_count,
    /// info_frame_count, reassembled)`, asserting the info frame is
    /// first and every body frame stays within the chunk bound.
    fn collect(frames: Vec<Result<pb::ReadResponse, Status>>) -> (usize, usize, Vec<u8>) {
        let mut body_frames = 0usize;
        let mut info_frames = 0usize;
        let mut seen_body = false;
        let mut reassembled = Vec::new();
        for (idx, frame) in frames.into_iter().enumerate() {
            match frame.expect("frame ok").result.expect("result set") {
                pb::read_response::Result::Info(_) => {
                    assert_eq!(idx, 0, "info frame must be first");
                    assert!(!seen_body, "info must precede any body");
                    info_frames += 1;
                }
                pb::read_response::Result::Body(body) => {
                    assert!(
                        body.len() <= READ_BODY_CHUNK_BYTES,
                        "body frame {} exceeds chunk bound",
                        body.len()
                    );
                    seen_body = true;
                    body_frames += 1;
                    reassembled.extend_from_slice(&body);
                }
                pb::read_response::Result::Redirect(_) => panic!("no redirect expected"),
            }
        }
        (body_frames, info_frames, reassembled)
    }

    fn test_info() -> ObjectInfo {
        ObjectInfo::from((
            address::parse("test://demo/big.bin").unwrap(),
            ovstorage_plugin::BackendItemInfo::default(),
        ))
    }

    #[test]
    fn oversize_body_splits_into_multiple_frames_and_reassembles() {
        // 2 full chunks + a partial third: proves a body past the chunk
        // bound arrives as several frames that reassemble byte-identical.
        let len = READ_BODY_CHUNK_BYTES * 2 + 500;
        let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let info = test_info();
        let frames: Vec<_> = bytes_read_frames(&info, body.clone()).collect();
        let (body_frames, info_frames, reassembled) = collect(frames);
        assert_eq!(info_frames, 1);
        assert_eq!(body_frames, 3);
        assert_eq!(reassembled, body);
    }

    #[test]
    fn exact_chunk_body_is_a_single_body_frame() {
        let body: Vec<u8> = (0..READ_BODY_CHUNK_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        let info = test_info();
        let frames: Vec<_> = bytes_read_frames(&info, body.clone()).collect();
        let (body_frames, info_frames, reassembled) = collect(frames);
        assert_eq!(info_frames, 1);
        assert_eq!(body_frames, 1);
        assert_eq!(reassembled, body);
    }

    #[test]
    fn small_body_is_a_single_body_frame() {
        let body = b"small cached body".to_vec();
        let info = test_info();
        let frames: Vec<_> = bytes_read_frames(&info, body.clone()).collect();
        let (body_frames, info_frames, reassembled) = collect(frames);
        assert_eq!(info_frames, 1);
        assert_eq!(body_frames, 1);
        assert_eq!(reassembled, body);
    }

    #[test]
    fn empty_body_yields_info_frame_only() {
        // Mirrors a zero-chunk stream: the streaming arm emits no body
        // frame for an empty object, so neither does the Bytes arm.
        let info = test_info();
        let frames: Vec<_> = bytes_read_frames(&info, Vec::new()).collect();
        let (body_frames, info_frames, reassembled) = collect(frames);
        assert_eq!(info_frames, 1);
        assert_eq!(body_frames, 0);
        assert!(reassembled.is_empty());
    }
}
