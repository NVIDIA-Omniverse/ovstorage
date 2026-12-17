// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `CopyRenameFallbackWrapper` behavior: emulation of copy/rename whenever
//! the layer below declines, delegation when it does not, propagation of
//! every non-`Unsupported` error, and server-side-copy rename routing.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures::StreamExt as _;

use ovstorage::layers::{BYTE_CACHE_KIND, COPY_RENAME_FALLBACK_KIND, METADATA_CACHE_KIND};
use ovstorage::{
    ATTRIBUTION_KEY_MODIFIED_BY, AccessOps, BackendFactory, Body, CancellationToken, Capabilities,
    ConfigValue, CopyOptions, CopyRequest, DeleteRequest, Error, ErrorCode, ErrorContext,
    EtagStrength, HttpRequest, IfDestExists, InfoFields, Layer, LayerConfig, LayerKindDescriptor,
    LayerSpec, LocalDelegate, MESSAGE_METADATA_KEY, ObjectInfo, ReadRedirect, ReadRequest,
    ReadResult, ReadStream, RedirectBodySource, RedirectCredential, RedirectScope, RenameOptions,
    RenameRequest, Request, ResponseParsing, Result, ResultCapture, RootInfo, Stack,
    TransferOutcome, TransferPath, Url, UserMetadata, WriteRedirect, WriteRedirectBatch,
    WriteRequest, WriteResult, WriteStep,
};
use ovstorage_plugin_cache::{ByteCacheWrapperFactory, MetadataCacheWrapperFactory};
use ovstorage_plugin_core::MAX_BUFFERED_TRANSFER_BYTES;
use ovstorage_plugin_core::{CopyRenameFallbackWrapperFactory, ROUTER_KIND, RouterFactoryImpl};
use ovstorage_plugin_test::streaming::{RecordingStreamLayerFactory, StreamingRecorder};

use crate::common::*;

// ---------------------------------------------------------------------------
// AliasWrapper / CopyRenameFallbackWrapper + Stack canonicalization
// ---------------------------------------------------------------------------

/// What the probe's `read` returns — the source shapes the fallback's
/// streaming path must handle.
enum SourceBody {
    /// `ReadResult::Bytes` with this content.
    Bytes(Vec<u8>),
    /// `ReadResult::Redirect` with this delegable redirect.
    Redirect(Box<ReadRedirect>),
    /// `ReadResult::Stream` yielding `chunks`, then optionally failing with
    /// `trailing_error`, then optionally never terminating (`pend`, for the
    /// cancellation test).
    Stream {
        chunks: Vec<Vec<u8>>,
        trailing_error: Option<ErrorCode>,
        pend: bool,
    },
    /// `ReadResult::LocalDelegate` pointing at this file.
    LocalFile(PathBuf),
    /// `ReadResult::LocalDelegate` pointing at this file with an UNKNOWN size
    /// (`ObjectInfo.size == None`) — exercises the buffered cap's `stat`
    /// fallback.
    LocalFileUnsized(PathBuf),
    /// `ReadResult::Stream` yielding `chunks` with an UNKNOWN size
    /// (`ObjectInfo.size == None`) — exercises the buffered cap's running-total
    /// enforcement when the source size can't be known up front.
    UnsizedStream(Vec<Vec<u8>>),
    /// `ReadResult::Stream` that panics on first poll — kills the bridge's
    /// drain task without a terminal item (the producer-death test).
    PanickingStream,
    /// `ReadResult::Stream` that pends forever, holding a [`DropFlag`] so a
    /// test can observe the bridge producer releasing the source when the
    /// consumer is dropped (early-consumer-drop test).
    PendingWithDrop(Arc<AtomicBool>),
}

/// The etag the probe reports on an injected `ObjectModified` read failure.
const INJECTED_READ_ETAG: &str = "etag-observed";

/// The recovery hint the probe attaches to an injected `ObjectModified` read
/// failure.
const INJECTED_READ_NEXT_ACTION: &str = "re-read the object and retry with the new etag";

/// Flips its flag on drop — lets a test observe that the bridge producer
/// released the (pending) source stream instead of leaking it.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

type BufferedWriteRecord = (Url, Vec<u8>, Option<UserMetadata>);
type StreamWriteRecord = (
    Url,
    Vec<Vec<u8>>,
    IfDestExists,
    Option<u64>,
    Option<UserMetadata>,
);

/// A backend whose `copy`/`rename` either succeed or refuse with
/// [`Self::refusal_code`]; `read` returns a configurable [`SourceBody`] and
/// `write`/`write_stream` record what they received, so the fallback's
/// read+write is observable.
struct FallbackProbe {
    cache_eligible: AtomicBool,
    root_error: Mutex<Option<ErrorCode>>,
    copy_validators: Mutex<Vec<Option<String>>>,
    source: SourceBody,
    inner_refuses: bool,
    /// Advertised via `root_info_for` (longest-prefix match, `NoRoute`
    /// otherwise) — the Router contract the wrapper's server-side gates and
    /// destination-slot selection resolve against.
    roots: Vec<RootInfo>,
    copy_calls: AtomicUsize,
    rename_calls: AtomicUsize,
    continue_write_calls: AtomicUsize,
    stat_calls: AtomicUsize,
    copy_redirect: Mutex<Option<WriteRedirectBatch>>,
    continue_redirects: Mutex<Vec<WriteRedirectBatch>>,
    write_calls: AtomicUsize,
    write_stream_calls: AtomicUsize,
    written: Mutex<Vec<BufferedWriteRecord>>,
    /// `(address, received chunks, if_dest, size_hint, user_metadata)` of each successful
    /// `write_stream` — chunks are kept separate so tests can assert the
    /// delivery was chunked, not one mega-chunk.
    stream_written: Mutex<Vec<StreamWriteRecord>>,
    /// Cancelled after each streamed chunk `write_stream` drains — the
    /// cancellation test's mid-stream trigger.
    cancel_on_chunk: Mutex<Option<CancellationToken>>,
    /// When set, `write_stream` rejects immediately WITHOUT draining the body —
    /// dropping the consumer while the source is still pending.
    reject_write_stream: AtomicBool,
    /// `(address, if_match)` of each `delete` the backend received — lets the
    /// rename-fallback test assert the source was deleted with its precondition.
    deleted: Mutex<Vec<(Url, Option<String>)>>,
    /// Error code `copy`/`rename` refuse with when `inner_refuses` is
    /// set. `Unsupported` is the trigger the wrapper emulates on; any other
    /// code must propagate untouched.
    refusal_code: Mutex<ErrorCode>,
    /// When set, `delete` fails with this code regardless of preconditions.
    delete_error: Mutex<Option<ErrorCode>>,
    /// `(address, if_match)` of each `read` — lets a test assert the fallback
    /// carried the caller's `if_source` onto the read half.
    reads: Mutex<Vec<(Url, Option<String>)>>,
    /// `(address, fields, fresh_stat)` of each stat.
    stats: Mutex<Vec<(Url, InfoFields, bool)>>,
    stat_etag: Mutex<Option<(String, EtagStrength)>>,
    /// When set, `stat` fails with this code.
    stat_error: Mutex<Option<ErrorCode>>,
    /// When set, `read` fails with this code.
    read_error: Mutex<Option<ErrorCode>>,
    /// When set, read ObjectInfo omits user metadata even when the source has it.
    read_omits_user_metadata: AtomicBool,
    source_user_metadata: Mutex<Option<UserMetadata>>,
    supports_user_metadata: AtomicBool,
    continue_write_error: Mutex<Option<ErrorCode>>,
    continue_result_counts: Mutex<Vec<usize>>,
    events: Mutex<Vec<&'static str>>,
}

/// A [`test_root`] with the transfer-relevant capability bits set, so the
/// wrapper's server-side gates attempt the native ops.
fn transfer_root(prefix: &str) -> RootInfo {
    let mut root = test_root(prefix);
    root.capabilities.supports_server_side_copy = true;
    root.capabilities.supports_server_side_rename = true;
    root.capabilities.supports_copy = true;
    root.capabilities.supports_rename = true;
    root.capabilities.supports_write = true;
    root.capabilities.supports_write_stream = true;
    // The rename fallback ends in a source delete, so a root that advertises
    // rename must advertise delete too.
    root.capabilities.supports_delete = true;
    root.capabilities.supports_if_match_delete = true;
    root
}

/// A fresh request-scoped read redirect that a host may safely delegate.
fn delegable_read_redirect(url: impl Into<String>) -> ReadRedirect {
    let url = url.into();
    let expires_at = SystemTime::now() + Duration::from_secs(60);
    ReadRedirect {
        request: HttpRequest {
            method: "GET".into(),
            url: url.clone(),
            headers: Vec::new(),
        },
        response_parsing: ResponseParsing::default(),
        expires_at,
        scope: RedirectScope {
            physical_url_prefix: url,
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
            expires_at,
            credential: RedirectCredential::None,
        },
        audit_id: String::new(),
        policy_epoch: 0,
    }
}

fn delegable_write_redirect(url: impl Into<String>) -> WriteRedirect {
    let url = url.into();
    let expires_at = SystemTime::now() + Duration::from_secs(60);
    WriteRedirect {
        request: HttpRequest {
            method: "PUT".into(),
            url: url.clone(),
            headers: Vec::new(),
        },
        body_source: RedirectBodySource::Empty,
        result_capture: ResultCapture::default(),
        expires_at,
        scope: RedirectScope {
            physical_url_prefix: url,
            operations: AccessOps {
                write: true,
                ..Default::default()
            },
            expires_at,
            credential: RedirectCredential::None,
        },
        audit_id: String::new(),
        policy_epoch: 0,
    }
}

impl FallbackProbe {
    /// The standard layout: `file:///src/` and `file:///dst/` are distinct
    /// roots (a genuine cross-root pair) and `file:///d/` is a third root for
    /// same-root scenarios.
    fn new(content: &[u8], inner_refuses: bool) -> Arc<Self> {
        Self::with_roots(
            content,
            inner_refuses,
            vec![
                transfer_root("file:///src/"),
                transfer_root("file:///dst/"),
                transfer_root("file:///d/"),
            ],
        )
    }

    fn with_roots(content: &[u8], inner_refuses: bool, roots: Vec<RootInfo>) -> Arc<Self> {
        Self::with_source(SourceBody::Bytes(content.to_vec()), inner_refuses, roots)
    }

    fn with_source(source: SourceBody, inner_refuses: bool, roots: Vec<RootInfo>) -> Arc<Self> {
        Arc::new(Self {
            source,
            inner_refuses,
            roots,
            cache_eligible: AtomicBool::new(false),
            root_error: Mutex::new(None),
            copy_validators: Mutex::new(Vec::new()),
            copy_calls: AtomicUsize::new(0),
            rename_calls: AtomicUsize::new(0),
            continue_write_calls: AtomicUsize::new(0),
            stat_calls: AtomicUsize::new(0),
            copy_redirect: Mutex::new(None),
            continue_redirects: Mutex::new(Vec::new()),
            write_calls: AtomicUsize::new(0),
            write_stream_calls: AtomicUsize::new(0),
            written: Mutex::new(Vec::new()),
            stream_written: Mutex::new(Vec::new()),
            cancel_on_chunk: Mutex::new(None),
            reject_write_stream: AtomicBool::new(false),
            deleted: Mutex::new(Vec::new()),
            refusal_code: Mutex::new(ErrorCode::Unsupported),
            delete_error: Mutex::new(None),
            reads: Mutex::new(Vec::new()),
            stats: Mutex::new(Vec::new()),
            stat_etag: Mutex::new(None),
            stat_error: Mutex::new(None),
            read_error: Mutex::new(None),
            read_omits_user_metadata: AtomicBool::new(false),
            source_user_metadata: Mutex::new(None),
            supports_user_metadata: AtomicBool::new(true),
            continue_write_error: Mutex::new(None),
            continue_result_counts: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    fn with_source_user_metadata(self: &Arc<Self>, user_metadata: UserMetadata) {
        *self.source_user_metadata.lock().unwrap() = Some(user_metadata);
    }

    fn reject_user_metadata(self: &Arc<Self>) {
        self.supports_user_metadata.store(false, Ordering::SeqCst);
    }

    fn source_info(&self, address: Url, size: u64, include_user_metadata: bool) -> ObjectInfo {
        let mut info = object_info(address, size);
        if include_user_metadata {
            info.user_metadata = self.source_user_metadata.lock().unwrap().clone();
        }
        info
    }

    fn source_size(&self) -> u64 {
        match &self.source {
            SourceBody::Bytes(bytes) => bytes.len() as u64,
            SourceBody::Stream { chunks, .. } | SourceBody::UnsizedStream(chunks) => {
                chunks.iter().map(|chunk| chunk.len() as u64).sum()
            }
            SourceBody::LocalFile(path) | SourceBody::LocalFileUnsized(path) => {
                std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
            }
            SourceBody::Redirect(_)
            | SourceBody::PanickingStream
            | SourceBody::PendingWithDrop(_) => 0,
        }
    }

    fn read_includes_user_metadata(&self) -> bool {
        !self.read_omits_user_metadata.load(Ordering::SeqCst)
    }

    fn omit_read_user_metadata(self: &Arc<Self>) {
        self.read_omits_user_metadata.store(true, Ordering::SeqCst);
    }

    /// Make the inner `copy`/`rename` refuse with `code` instead of
    /// `Unsupported`.
    fn refuse_with(self: &Arc<Self>, code: ErrorCode) {
        *self.refusal_code.lock().unwrap() = code;
    }

    /// Make `read` fail with `code`, carrying the typed payload and recovery
    /// hint a real backend attaches (see [`Self::read`]).
    fn fail_read_with(self: &Arc<Self>, code: ErrorCode) {
        *self.read_error.lock().unwrap() = Some(code);
    }

    fn fail_stat_with(self: &Arc<Self>, code: ErrorCode) {
        *self.stat_error.lock().unwrap() = Some(code);
    }

    /// Make `delete` fail with `code`, regardless of preconditions.
    fn fail_delete_with(self: &Arc<Self>, code: ErrorCode) {
        *self.delete_error.lock().unwrap() = Some(code);
    }

    fn fail_continue_write_with(self: &Arc<Self>, code: ErrorCode) {
        *self.continue_write_error.lock().unwrap() = Some(code);
    }

    fn redirect_copy(self: &Arc<Self>, batch: WriteRedirectBatch) {
        *self.copy_redirect.lock().unwrap() = Some(batch);
    }

    fn continue_redirects(self: &Arc<Self>, batches: Vec<WriteRedirectBatch>) {
        *self.continue_redirects.lock().unwrap() = batches;
    }

    /// Like [`Self::new`], advertising one all-covering root with
    /// `capabilities`, so the wrapper's server-side gates are observable.
    fn with_capabilities(
        content: &[u8],
        inner_refuses: bool,
        capabilities: Capabilities,
    ) -> Arc<Self> {
        Self::with_roots(
            content,
            inner_refuses,
            vec![RootInfo {
                case_insensitive: false,
                capabilities,
                ..test_root("file:///")
            }],
        )
    }
}

#[async_trait]
impl Layer for FallbackProbe {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = backend_descriptor(PROBE_KIND);
        if self.cache_eligible.load(Ordering::SeqCst) {
            descriptor
                .config_schema
                .extend(ovstorage_plugin::content_cache::config_fields());
        }
        descriptor.supports_user_metadata = self.supports_user_metadata.load(Ordering::SeqCst);
        descriptor
    }

    async fn stat(
        &self,
        request: Request<ovstorage::StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.stat_calls.fetch_add(1, Ordering::SeqCst);
        self.stats.lock().unwrap().push((
            request.input.address.clone(),
            request.input.options.fields,
            request
                .extensions
                .get(ovstorage_layer::ext::FRESH_STAT)
                .is_some(),
        ));
        if let Some(code) = self.stat_error.lock().unwrap().take() {
            return Err(Error::new(code, "injected stat failure"));
        }
        let mut info = self.source_info(request.input.address, self.source_size(), true);
        if let Some((etag, strength)) = self.stat_etag.lock().unwrap().clone() {
            info.etag = Some(etag);
            info.etag_strength = strength;
        }
        Ok(info)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        if let Some(code) = *self.read_error.lock().unwrap() {
            // Mirror what a real backend attaches to an etag mismatch: the
            // observed etag as `ErrorContext::Identity`, plus a recovery hint.
            // Both must survive the wrapper's pre-write precondition remap —
            // `new_etag` is what a caller retries a conditional copy with.
            let error = Error::new(code, "injected read failure");
            return Err(if code == ErrorCode::ObjectModified {
                error
                    .with_context(ErrorContext::Identity {
                        new_etag: Some(INJECTED_READ_ETAG.to_string()),
                    })
                    .with_next_action(INJECTED_READ_NEXT_ACTION)
            } else {
                error
            });
        }
        let address = request.input.address;
        self.reads
            .lock()
            .unwrap()
            .push((address.clone(), request.input.options.if_match));
        match &self.source {
            SourceBody::Bytes(bytes) => Ok(ReadResult::Bytes {
                bytes: bytes.clone(),
                info: self.source_info(
                    address,
                    bytes.len() as u64,
                    self.read_includes_user_metadata(),
                ),
            }),
            SourceBody::Redirect(redirect) => Ok(ReadResult::Redirect(redirect.as_ref().clone())),
            SourceBody::Stream {
                chunks,
                trailing_error,
                pend,
            } => {
                let total: u64 = chunks.iter().map(|chunk| chunk.len() as u64).sum();
                let mut items: Vec<Result<bytes::Bytes>> = chunks
                    .iter()
                    .cloned()
                    .map(|chunk| Ok(bytes::Bytes::from(chunk)))
                    .collect();
                if let Some(code) = trailing_error {
                    items.push(Err(Error::new(*code, "injected mid-stream read failure")));
                }
                let items = futures::stream::iter(items);
                let stream: ReadStream = if *pend {
                    Box::pin(items.chain(futures::stream::pending()))
                } else {
                    Box::pin(items)
                };
                Ok(ReadResult::Stream {
                    stream,
                    info: self.source_info(address, total, self.read_includes_user_metadata()),
                })
            }
            SourceBody::LocalFile(path) => {
                let size = std::fs::metadata(path).unwrap().len();
                Ok(ReadResult::LocalDelegate(LocalDelegate {
                    path: path.clone(),
                    info: self.source_info(address, size, self.read_includes_user_metadata()),
                    guard: None,
                }))
            }
            SourceBody::LocalFileUnsized(path) => {
                // A `LocalDelegate` whose `ObjectInfo.size` is unknown —
                // exercises the buffered cap's `stat` fallback.
                let mut info = self.source_info(address, 0, self.read_includes_user_metadata());
                info.size = None;
                Ok(ReadResult::LocalDelegate(LocalDelegate {
                    path: path.clone(),
                    info,
                    guard: None,
                }))
            }
            SourceBody::PanickingStream => {
                let stream: ReadStream = Box::pin(futures::stream::poll_fn(|_| {
                    panic!("injected source-stream panic")
                }));
                Ok(ReadResult::Stream {
                    stream,
                    info: self.source_info(address, 0, self.read_includes_user_metadata()),
                })
            }
            SourceBody::UnsizedStream(chunks) => {
                // Own the chunks so the mapped iterator is `'static` for the
                // boxed `ReadStream`.
                let owned = chunks.clone();
                let items = futures::stream::iter(
                    owned
                        .into_iter()
                        .map(|chunk| Ok::<_, Error>(bytes::Bytes::from(chunk))),
                );
                let mut info = self.source_info(address, 0, self.read_includes_user_metadata());
                info.size = None;
                Ok(ReadResult::Stream {
                    stream: Box::pin(items),
                    info,
                })
            }
            SourceBody::PendingWithDrop(dropped) => {
                // Pend forever, keeping a `DropFlag` alive with the stream so
                // dropping the stream (producer released it) flips the flag.
                let flag = DropFlag(dropped.clone());
                let stream: ReadStream = Box::pin(futures::stream::poll_fn(move |_| {
                    let _ = &flag;
                    std::task::Poll::Pending
                }));
                Ok(ReadResult::Stream {
                    stream,
                    info: self.source_info(address, 0, self.read_includes_user_metadata()),
                })
            }
        }
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        self.copy_calls.fetch_add(1, Ordering::SeqCst);
        self.copy_validators
            .lock()
            .unwrap()
            .push(request.input.options.if_source.clone());
        if let Some(batch) = self.copy_redirect.lock().unwrap().clone() {
            return Ok(WriteStep::Redirects(batch));
        }
        if self.inner_refuses {
            Err(Error::new(
                *self.refusal_code.lock().unwrap(),
                "inner copy refused",
            ))
        } else {
            Ok(WriteStep::Done(WriteResult {
                info: object_info(request.input.destination, 0),
            }))
        }
    }

    async fn continue_write(
        &self,
        request: Request<ovstorage::ContinueWriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        self.continue_write_calls.fetch_add(1, Ordering::SeqCst);
        self.events.lock().unwrap().push("continue_write");
        self.continue_result_counts
            .lock()
            .unwrap()
            .push(request.input.results.results.len());
        if let Some(code) = *self.continue_write_error.lock().unwrap() {
            return Err(Error::new(code, "injected continue_write failure"));
        }
        if !self.continue_redirects.lock().unwrap().is_empty() {
            return Ok(WriteStep::Redirects(
                self.continue_redirects.lock().unwrap().remove(0),
            ));
        }
        Ok(WriteStep::Done(WriteResult {
            info: object_info(request.input.address, 0),
        }))
    }

    async fn list_address_roots(
        &self,
        _cx: &ovstorage::Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(
        ovstorage::RootInfoSnapshot,
        Option<ovstorage::RootInfoUpdateStream>,
    )> {
        Ok((
            ovstorage::RootInfoSnapshot {
                roots: self.roots.clone(),
                updates: false,
            },
            None,
        ))
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &ovstorage::Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        if let Some(code) = *self.root_error.lock().unwrap() {
            return Err(Error::new(code, "root probe failed"));
        }
        self.roots
            .iter()
            .filter(|root| ovstorage::address::is_ancestor_or_self(&root.root, url))
            .max_by_key(|root| root.root.as_str().len())
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))
    }

    async fn rename(
        &self,
        _request: Request<RenameRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        self.rename_calls.fetch_add(1, Ordering::SeqCst);
        if self.inner_refuses {
            Err(Error::new(
                *self.refusal_code.lock().unwrap(),
                "inner rename refused",
            ))
        } else {
            Ok(())
        }
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        let WriteRequest {
            address,
            body,
            options,
        } = request.input;
        if let Body::Bytes(bytes) = body {
            self.written
                .lock()
                .unwrap()
                .push((address.clone(), bytes, options.user_metadata));
        }
        Ok(WriteResult {
            info: object_info(address, 0),
        })
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.write_stream_calls.fetch_add(1, Ordering::SeqCst);
        let WriteRequest {
            address,
            body,
            options,
        } = request.input;
        // Reject before draining: `body` (and its bridge receiver) drops here,
        // closing the channel while the source is still pending.
        if self.reject_write_stream.load(Ordering::SeqCst) {
            drop(body);
            return Err(Error::new(
                ErrorCode::Transient,
                "injected write_stream rejection before draining",
            ));
        }
        let cancel_on_chunk = self.cancel_on_chunk.lock().unwrap().clone();
        // Drain on the blocking pool — the `BodyStream` consumer contract
        // (the wrapper's async→sync bridge parks the pulling thread, so a
        // runtime thread must never block on `next_chunk`).
        let chunks = match body {
            Body::Stream(mut stream) => tokio::task::spawn_blocking(move || {
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                while let Some(chunk) = stream.next_chunk() {
                    chunks.push(chunk?);
                    if let Some(token) = &cancel_on_chunk {
                        token.cancel();
                    }
                }
                Ok::<_, Error>(chunks)
            })
            .await
            .expect("drain task panicked")?,
            _ => Vec::new(),
        };
        self.stream_written.lock().unwrap().push((
            address.clone(),
            chunks,
            options.if_dest,
            options.size_hint,
            options.user_metadata,
        ));
        Ok(WriteResult {
            info: object_info(address, 0),
        })
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if let Some(code) = *self.delete_error.lock().unwrap() {
            return Err(Error::new(code, "injected delete failure"));
        }
        self.events.lock().unwrap().push("delete");
        self.deleted
            .lock()
            .unwrap()
            .push((request.input.address, request.input.options.if_match));
        Ok(())
    }
}

/// On http(s) `a%2Bb` and `a+b` are two canonical addresses, but a backend
/// serving the root may decode both onto the key `a+b`. Emulating the rename
/// would copy that key onto itself and then delete it, so the wrapper refuses.
#[tokio::test]
async fn an_emulated_rename_between_two_spellings_of_one_key_is_refused() {
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("https://h/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("https://h/a%2Bb").unwrap(),
                destination: Url::parse("https://h/a+b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error:?}");
    assert!(
        backend.deleted.lock().unwrap().is_empty(),
        "nothing deleted"
    );
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "nothing written"
    );
}

#[tokio::test]
async fn copy_rename_fallback_falls_back_to_read_write() {
    // A `write`-only destination takes the buffered path, because
    // `Body::Bytes` needs the whole object.
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let destination = Url::parse("file:///dst/obj").unwrap();
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: destination.clone(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    // inner.copy reported cross-root → wrapper read source + wrote destination.
    assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 0);
    let written = backend.written.lock().unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].0, destination);
    assert_eq!(written[0].1, b"payload");
}

#[tokio::test]
async fn emulated_buffered_copy_carries_source_user_metadata() {
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    let mut metadata = UserMetadata::new();
    metadata.insert("author".into(), "ada".into());
    let attribution_upper = ATTRIBUTION_KEY_MODIFIED_BY.to_ascii_uppercase();
    let message_upper = MESSAGE_METADATA_KEY.to_ascii_uppercase();
    metadata.insert(ATTRIBUTION_KEY_MODIFIED_BY.into(), "alice".into());
    metadata.insert(attribution_upper.clone(), "mallory".into());
    metadata.insert(MESSAGE_METADATA_KEY.into(), "prior operation".into());
    metadata.insert(message_upper.clone(), "case".into());
    metadata.insert("portable_key".into(), "portable".into());
    metadata.insert("content-sha256".into(), "digest".into());
    metadata.insert("ovstorage-writer".into(), "caller hyphen".into());
    metadata.insert("x-ov-message".into(), "caller hyphen".into());
    backend.with_source_user_metadata(metadata);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let written = backend.written.lock().unwrap();
    let carried = written[0].2.as_ref().expect("source metadata is carried");
    assert_eq!(carried.get("author").map(String::as_str), Some("ada"));
    assert!(!carried.contains_key(ATTRIBUTION_KEY_MODIFIED_BY));
    assert!(!carried.contains_key(&attribution_upper));
    assert!(!carried.contains_key(MESSAGE_METADATA_KEY));
    assert!(!carried.contains_key(&message_upper));
    assert_eq!(
        carried.get("portable_key").map(String::as_str),
        Some("portable")
    );
    assert!(!carried.contains_key("ovstorage-writer"));
    assert!(!carried.contains_key("x-ov-message"));
    assert!(!carried.contains_key("content-sha256"));
}

#[tokio::test]
async fn emulated_copy_fetches_source_metadata_when_read_omits_it() {
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    let mut metadata = UserMetadata::new();
    metadata.insert("author".into(), "ada".into());
    backend.with_source_user_metadata(metadata);
    backend.omit_read_user_metadata();
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let written = backend.written.lock().unwrap();
    let carried = written[0].2.as_ref().expect("source metadata is carried");
    assert_eq!(carried.get("author").map(String::as_str), Some("ada"));
    assert_eq!(backend.stat_calls.load(Ordering::SeqCst), 1);
    let stats = backend.stats.lock().unwrap();
    assert_eq!(
        stats[0],
        (
            Url::parse("file:///src/obj").unwrap(),
            InfoFields::USER_METADATA | InfoFields::ETAG | InfoFields::VERSION,
            false
        )
    );
}

#[tokio::test]
async fn emulated_copy_treats_source_metadata_stat_as_best_effort() {
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    let mut metadata = UserMetadata::new();
    metadata.insert("author".into(), "ada".into());
    backend.with_source_user_metadata(metadata);
    backend.omit_read_user_metadata();
    backend.fail_stat_with(ErrorCode::PermissionDenied);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let written = backend.written.lock().unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].1, b"payload");
    assert!(written[0].2.is_none());
    assert_eq!(backend.stat_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn emulated_copy_drops_source_metadata_when_destination_kind_rejects_it() {
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    backend.reject_user_metadata();
    let mut metadata = UserMetadata::new();
    metadata.insert("author".into(), "ada".into());
    backend.with_source_user_metadata(metadata);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let written = backend.written.lock().unwrap();
    assert_eq!(written[0].1, b"payload");
    assert_eq!(written[0].2, None);
}

#[tokio::test]
async fn emulated_streamed_copy_carries_source_user_metadata() {
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![b"pay".to_vec(), b"load".to_vec()],
            trailing_error: None,
            pend: false,
        },
        true,
        streaming_roots(),
    );
    let mut metadata = UserMetadata::new();
    metadata.insert("author".into(), "ada".into());
    backend.with_source_user_metadata(metadata);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let streamed = backend.stream_written.lock().unwrap();
    let carried = streamed[0].4.as_ref().expect("source metadata is carried");
    assert_eq!(streamed[0].1.concat(), b"payload");
    assert_eq!(carried.get("author").map(String::as_str), Some("ada"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffered_fallback_follows_read_redirect_and_carries_metadata() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/obj"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("x-amz-meta-author", "ada")
                .set_body_bytes(b"payload".to_vec()),
        )
        .mount(&server)
        .await;

    let mut redirect = delegable_read_redirect(format!("{}/obj", server.uri()));
    redirect.response_parsing.user_metadata_header_prefixes = vec!["x-amz-meta-".into()];
    let backend = FallbackProbe::with_source(
        SourceBody::Redirect(Box::new(redirect)),
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 1);
    let written = backend.written.lock().unwrap();
    assert_eq!(written[0].1, b"payload");
    let metadata = written[0].2.as_ref().expect("redirect metadata carried");
    assert_eq!(metadata.get("author").map(String::as_str), Some("ada"));
}

/// A source read the fallback follows itself splits under the layer's own
/// `parallel_read_*` settings, and a part size of zero keeps it on one stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn followed_source_reads_split_under_the_layers_settings() {
    use ovstorage_plugin_test::{RangeOrigin, RangeOriginConfig};

    let object: Vec<u8> = (0..40u8).collect();
    for (part_bytes, ranged) in [(4, true), (0, false)] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: Arc::new(object.clone()),
            etag: Some("v1".into()),
            ..Default::default()
        })
        .await;
        let mut dst = transfer_root("file:///dst/");
        dst.capabilities.supports_write_stream = true;
        let backend = FallbackProbe::with_source(
            SourceBody::Redirect(Box::new(delegable_read_redirect(origin.url("obj")))),
            true,
            vec![transfer_root("file:///src/"), dst],
        );
        let config = LayerConfig::from([
            (
                "parallel_read_part_bytes".into(),
                ConfigValue::Int(part_bytes),
            ),
            ("parallel_read_max_in_flight".into(), ConfigValue::Int(2)),
        ]);
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            config,
        )
        .await
        .unwrap();
        stack
            .copy(
                Request::new(CopyRequest {
                    source: Url::parse("file:///src/obj").unwrap(),
                    destination: Url::parse("file:///dst/obj").unwrap(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(backend.stream_written.lock().unwrap()[0].1.concat(), object);
        assert_eq!(
            origin.ranged_request_count() > 0,
            ranged,
            "part size {part_bytes}"
        );
        assert!(origin.max_in_flight_ranged() <= 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_fallback_follows_read_redirect() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/obj"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"payload".to_vec()))
        .mount(&server)
        .await;

    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = true;
    let backend = FallbackProbe::with_source(
        SourceBody::Redirect(Box::new(delegable_read_redirect(format!(
            "{}/obj",
            server.uri()
        )))),
        true,
        vec![transfer_root("file:///src/"), dst],
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 1);
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed[0].1.concat(), b"payload");
}

#[tokio::test]
async fn redirected_source_observes_cancellation_before_download() {
    let backend = FallbackProbe::with_source(
        SourceBody::Redirect(Box::new(delegable_read_redirect(
            "https://example.invalid/obj",
        ))),
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            Some(cancel),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_cap_read_redirect_is_refused_before_destination_write() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/obj"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 4096]))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_source(
        SourceBody::Redirect(Box::new(delegable_read_redirect(format!(
            "{}/obj",
            server.uri()
        )))),
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(16),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::ResourceExhausted, "{error}");
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the fallback inspects redirect headers before applying the cap"
    );
}

#[tokio::test]
async fn copy_rename_fallback_delegates_same_root() {
    let backend = FallbackProbe::new(b"payload", false);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let outcome = TransferOutcome::new();
    let mut request = Request::new(CopyRequest {
        source: Url::parse("file:///d/a").unwrap(),
        destination: Url::parse("file:///d/b").unwrap(),
        options: CopyOptions::default(),
    });
    request.extensions.insert_local(outcome.clone());
    stack.copy(request, None).await.unwrap();
    assert_eq!(outcome.path(), Some(TransferPath::Native));
    // Same-root copy delegated to inner.copy — no read+write fallback.
    assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);

    let outcome = TransferOutcome::new();
    let mut request = Request::new(RenameRequest {
        source: Url::parse("file:///d/a").unwrap(),
        destination: Url::parse("file:///d/c").unwrap(),
        options: RenameOptions::default(),
    });
    request.extensions.insert_local(outcome.clone());
    stack.rename(request, None).await.unwrap();
    assert_eq!(outcome.path(), Some(TransferPath::Native));
    // Same-root rename delegated to inner.rename — no fallback copy/delete.
    assert_eq!(backend.rename_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 0);
    assert!(backend.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn same_root_unsupported_copy_emulates() {
    // The reported case: source and destination in ONE root, inner answering
    // `Unsupported`. The fallback must serve it — a stack that copies
    // across roots but refuses the same-root copy is the asymmetry this
    // wrapper exists to remove.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let outcome = TransferOutcome::new();
    let mut request = Request::new(CopyRequest {
        source: Url::parse("file:///d/a").unwrap(),
        destination: Url::parse("file:///d/b").unwrap(),
        options: CopyOptions::default(),
    });
    request.extensions.insert_local(outcome.clone());
    stack.copy(request, None).await.unwrap();
    assert_eq!(outcome.path(), Some(TransferPath::Emulated));
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed.len(), 1, "the fallback must write the destination");
    assert_eq!(streamed[0].0, Url::parse("file:///d/b").unwrap());
}

#[tokio::test]
async fn same_root_unsupported_rename_emulates_with_source_delete() {
    // Same-root rename emulates too: copy, then delete the source. Treating
    // rename differently from copy would just relocate the asymmetry.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let outcome = TransferOutcome::new();
    let mut request = Request::new(RenameRequest {
        source: Url::parse("file:///d/a").unwrap(),
        destination: Url::parse("file:///d/b").unwrap(),
        options: RenameOptions::default(),
    });
    request.extensions.insert_local(outcome.clone());
    stack.rename(request, None).await.unwrap();
    assert_eq!(outcome.path(), Some(TransferPath::Emulated));
    let deleted = backend.deleted.lock().unwrap();
    assert_eq!(
        deleted.len(),
        1,
        "the emulated rename must delete the source"
    );
    assert_eq!(deleted[0].0, Url::parse("file:///d/a").unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_drives_redirected_copy_before_deleting_source() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/copy"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let mut redirect = delegable_write_redirect(format!("{}/copy", server.uri()));
    redirect.body_source = RedirectBodySource::UserBytes { offset: 0, len: 7 };
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"copy-token".to_vec(),
        redirects: vec![redirect],
    });
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(backend.continue_write_calls.load(Ordering::SeqCst), 1);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, b"payload");
    let deleted = backend.deleted.lock().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].0, Url::parse("file:///d/a").unwrap());
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [1]
    );
    let events = backend.events.lock().unwrap();
    assert_eq!(events.as_slice(), ["continue_write", "delete"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_drives_empty_redirected_copy_without_reading_source() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/copy"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let redirect = delegable_write_redirect(format!("{}/copy", server.uri()));
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"copy-token".to_vec(),
        redirects: vec![redirect],
    });
    let mut config = LayerConfig::new();
    config.insert(MAX_BUFFERED_TRANSFER_BYTES.into(), ConfigValue::Int(0));
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        config,
    )
    .await
    .unwrap();

    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert!(
        backend.reads.lock().unwrap().is_empty(),
        "an Empty redirect body must not force a source read"
    );
    assert_eq!(backend.continue_write_calls.load(Ordering::SeqCst), 1);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].body.is_empty());
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [1]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write", "delete"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_fetches_source_when_later_redirect_round_needs_user_bytes() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/init"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/part"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"init-token".to_vec(),
        redirects: vec![delegable_write_redirect(format!("{}/init", server.uri()))],
    });
    let mut part = delegable_write_redirect(format!("{}/part", server.uri()));
    part.body_source = RedirectBodySource::UserBytes { offset: 0, len: 7 };
    backend.continue_redirects(vec![WriteRedirectBatch {
        continuation: b"part-token".to_vec(),
        redirects: vec![part],
    }]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(backend.reads.lock().unwrap().len(), 1);
    assert_eq!(backend.continue_write_calls.load(Ordering::SeqCst), 2);
    let requests = server.received_requests().await.unwrap();
    let init = requests
        .iter()
        .find(|request| request.url.path() == "/init");
    let part = requests
        .iter()
        .find(|request| request.url.path() == "/part");
    assert!(init.expect("init request sent").body.is_empty());
    assert_eq!(part.expect("part request sent").body, b"payload");
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [1, 1]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write", "continue_write", "delete"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_abandons_initialized_redirect_when_lazy_source_fetch_fails() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/init"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"init-token".to_vec(),
        redirects: vec![delegable_write_redirect(format!("{}/init", server.uri()))],
    });
    let mut part = delegable_write_redirect(format!("{}/part", server.uri()));
    part.body_source = RedirectBodySource::UserBytes { offset: 0, len: 7 };
    backend.continue_redirects(vec![WriteRedirectBatch {
        continuation: b"part-token".to_vec(),
        redirects: vec![part],
    }]);
    // The init round needs no source bytes, so the read is first attempted
    // in the continuation round, after the backend has initialized state.
    backend.fail_read_with(ErrorCode::Transient);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(backend.deleted.lock().unwrap().is_empty());
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(|request| request.url.path() == "/init"));
    // Round one committed its result; the failed round is abandoned with an
    // empty result set so the backend can release the initialized state.
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [1, 0]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write", "continue_write"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_keeps_source_when_redirect_continue_fails() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/copy"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.fail_continue_write_with(ErrorCode::Transient);
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"copy-token".to_vec(),
        redirects: vec![delegable_write_redirect(format!("{}/copy", server.uri()))],
    });
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(backend.deleted.lock().unwrap().is_empty());
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [1]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emulated_rename_abandons_redirected_copy_when_put_fails_before_delete() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/copy"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"copy-token".to_vec(),
        redirects: vec![delegable_write_redirect(format!("{}/copy", server.uri()))],
    });
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(backend.deleted.lock().unwrap().is_empty());
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [0]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write"]
    );
}

#[tokio::test]
async fn emulated_rename_abandons_redirected_copy_when_cancelled_before_upload() {
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.redirect_copy(WriteRedirectBatch {
        continuation: b"copy-token".to_vec(),
        redirects: vec![delegable_write_redirect("https://example.invalid/copy")],
    });
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            Some(cancel),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert!(backend.deleted.lock().unwrap().is_empty());
    assert_eq!(
        backend.continue_result_counts.lock().unwrap().as_slice(),
        [0]
    );
    assert_eq!(
        backend.events.lock().unwrap().as_slice(),
        ["continue_write"]
    );
}

#[tokio::test]
async fn unresolvable_endpoints_still_emulate() {
    // Root resolution is not part of the trigger, so endpoints that resolve
    // to no root at all are served like any other refusal — via the
    // streaming slot, because an unresolvable destination probe must not be
    // what decides to buffer the whole object in host memory.
    let backend = FallbackProbe::with_roots(b"payload", true, Vec::new());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "an unresolvable probe must not select the unbounded buffered slot"
    );
    assert_eq!(backend.stream_written.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn non_unsupported_copy_error_propagates_without_writing() {
    // The safety property the narrowed trigger protected: only `Unsupported`
    // means "the layer below declines to perform this". A refusal — policy,
    // precondition,
    // anything else — must reach the caller with nothing written, never be
    // re-attempted as an emulated transfer that performs the very operation
    // that was denied.
    for code in [
        ErrorCode::PermissionDenied,
        ErrorCode::PreconditionFailed,
        ErrorCode::NotFound,
        ErrorCode::IncompatibleType,
    ] {
        let backend =
            FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
        backend.refuse_with(code);
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();

        let error = stack
            .copy(
                Request::new(CopyRequest {
                    source: Url::parse("file:///d/a").unwrap(),
                    destination: Url::parse("file:///d/b").unwrap(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
        assert!(backend.written.lock().unwrap().is_empty());
        assert!(backend.stream_written.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn non_unsupported_rename_error_propagates_without_source_delete() {
    // The rename-shaped hazard, preserved: a denied rename must never reach
    // the fallback, which would copy and then DELETE THE SOURCE.
    for code in [ErrorCode::PermissionDenied, ErrorCode::PreconditionFailed] {
        let backend =
            FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
        backend.refuse_with(code);
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();

        let error = stack
            .rename(
                Request::new(RenameRequest {
                    source: Url::parse("file:///d/a").unwrap(),
                    destination: Url::parse("file:///d/b").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert!(
            backend.deleted.lock().unwrap().is_empty(),
            "a propagated rename error must never delete the source"
        );
        // The probe refuses `copy` with the same code, so the delete assertion
        // alone would also pass had the wrapper wrongly entered the fallback.
        // Pin the write half too.
        assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
        assert!(backend.written.lock().unwrap().is_empty());
        assert!(backend.stream_written.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn copy_rename_fallback_rename_falls_back_with_source_delete() {
    let backend = FallbackProbe::new(b"payload", true);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let source = Url::parse("file:///src/obj").unwrap();
    let destination = Url::parse("file:///dst/obj").unwrap();
    stack
        .rename(
            Request::new(RenameRequest {
                source: source.clone(),
                destination: destination.clone(),
                options: RenameOptions {
                    if_source: Some("etag-1".to_string()),
                    ..RenameOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap();

    // Cross-root rename = read source → write destination → delete source.
    // The destination root advertises `write_stream`, so the fallback
    // streams.
    {
        let streamed = backend.stream_written.lock().unwrap();
        assert_eq!(streamed.len(), 1);
        assert_eq!(streamed[0].0, destination);
        assert_eq!(streamed[0].1.concat(), b"payload");
    }
    // The source is deleted after the write, carrying the `if_source`
    // precondition into the delete's `if_match`.
    let deleted = backend.deleted.lock().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].0, source);
    assert_eq!(deleted[0].1, Some("etag-1".to_string()));
}

#[tokio::test]
async fn copy_rename_fallback_fallback_promotes_to_write_stream_only_destination() {
    // Promote buffered bytes to a one-chunk stream for
    // destinations that support write_stream but not write; nothing below
    // this wrapper performs that promotion, so the wrapper must select
    // the destination root's advertised slot — carrying the body, the
    // if_dest precondition, and the request extensions intact.
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write = false;
    dst.capabilities.supports_write_stream = true;
    let backend =
        FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///src/"), dst]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let destination = Url::parse("file:///dst/obj").unwrap();
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: destination.clone(),
                options: CopyOptions {
                    if_dest: IfDestExists::MatchEtag("dst-etag".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "a write-stream-only destination must not see the buffered write slot"
    );
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 1);
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed.len(), 1);
    assert_eq!(streamed[0].0, destination);
    // A `ReadResult::Bytes` source is already materialized — it arrives as
    // one chunk.
    assert_eq!(streamed[0].1, vec![b"payload".to_vec()]);
    assert_eq!(
        streamed[0].2,
        IfDestExists::MatchEtag("dst-etag".to_string())
    );
}

#[tokio::test]
async fn rename_without_server_side_rename_uses_server_side_copy() {
    // The classic S3 shape: no server-side rename, but server-side copy. The
    // wrapper must route its rename fallback through `copy` — the backend's
    // native copy, never buffering the object through host memory.
    let mut caps = Capabilities::empty();
    caps.supports_server_side_copy = true;
    caps.supports_server_side_rename = false;
    caps.supports_copy = true;
    // No native rename at all, so the wrapper emulates — and must route the
    // emulation through the backend's server-side copy rather than buffering.
    caps.supports_rename = false;
    // S3 deletes, which the rename fallback's final step needs.
    caps.supports_delete = true;
    caps.supports_if_match_delete = true;
    let backend = FallbackProbe::with_capabilities(b"payload", false, caps);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let source = Url::parse("file:///src/obj").unwrap();
    let destination = Url::parse("file:///dst/obj").unwrap();
    let outcome = TransferOutcome::new();
    let mut request = Request::new(RenameRequest {
        source: source.clone(),
        destination,
        options: RenameOptions {
            if_source: Some("etag-1".to_string()),
            ..RenameOptions::default()
        },
    });
    request.extensions.insert_local(outcome.clone());
    stack.rename(request, None).await.unwrap();

    assert_eq!(outcome.path(), Some(TransferPath::Emulated));
    assert_eq!(
        backend.rename_calls.load(Ordering::SeqCst),
        0,
        "root advertises no server-side rename; the backend must not see rename"
    );
    assert_eq!(
        backend.copy_calls.load(Ordering::SeqCst),
        1,
        "the fallback must use the backend's server-side copy"
    );
    assert_eq!(
        *backend.copy_validators.lock().unwrap(),
        [Some("etag-1".to_string())],
        "native copy receives the caller's precondition"
    );
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "a server-side copy must not degrade to buffered read+write"
    );
    let deleted = backend.deleted.lock().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].0, source);
    assert_eq!(deleted[0].1, Some("etag-1".to_string()));
}

/// A cross-root pair whose destination advertises only the buffered `write`
/// slot (no `write_stream`) — the memory-scaling path the cap guards.
fn write_only_roots() -> Vec<RootInfo> {
    let mut dst = transfer_root("file:///dst/");
    dst.capabilities.supports_write_stream = false;
    vec![transfer_root("file:///src/"), dst]
}

#[tokio::test]
async fn an_empty_first_chunk_is_not_movement() {
    // `ReadStream` carries no non-empty-chunk invariant, so a backend may
    // yield `Bytes::new()` and only then report its lazily-checked
    // precondition. Zero bytes have moved, so that is still a failure to open
    // and must report like an eager backend's — otherwise, on this slot, the
    // code depends on whether a backend happens to emit an empty leading
    // chunk. The streaming slot drains inside the destination write, past any
    // normalization, so it passes through the probe's injected `ObjectModified`.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![vec![]],
            trailing_error: Some(ErrorCode::ObjectModified),
            pend: false,
        },
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        ErrorCode::PreconditionFailed,
        "an empty chunk moved nothing: {error}"
    );
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_lazily_checked_precondition_reports_like_an_eager_one() {
    // A backend may defer its `if_match` check to the first poll of a
    // `ReadResult::Stream` rather than performing it at read-open. A mismatch
    // reported there has still moved no bytes and written nothing, so it is the
    // pre-write precondition failure the native path reports — the caller must
    // not get a different code because of where inside the backend the check
    // happens to sit.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![],
            trailing_error: Some(ErrorCode::ObjectModified),
            pend: false,
        },
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        ErrorCode::PreconditionFailed,
        "a mismatch on the first poll moved nothing: {error}"
    );
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// Buffered-transfer memory cap (write-only destinations)
// ---------------------------------------------------------------------------

/// A `LayerConfig` setting the buffered-transfer cap to `bytes`.
fn cap_config(bytes: i64) -> LayerConfig {
    let mut config = LayerConfig::new();
    config.insert(MAX_BUFFERED_TRANSFER_BYTES.into(), ConfigValue::Int(bytes));
    config
}

#[tokio::test]
async fn buffered_transfer_over_cap_is_refused() {
    // A copy of an object larger than the cap to a write-only
    // destination fails with `ResourceExhausted` — refused up front from the
    // known `ObjectInfo.size`, never buffering or writing.
    let backend = FallbackProbe::with_roots(&[7u8; 100], true, write_only_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(50),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert!(
        error
            .message()
            .contains("cap for this write-only destination"),
        "{error}"
    );
    assert!(
        error
            .next_action()
            .is_some_and(|action| action.contains("supports write_stream")),
        "{error:?}"
    );
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "an over-cap transfer must not reach the destination write"
    );
    assert!(backend.written.lock().unwrap().is_empty());
}

#[tokio::test]
async fn buffered_transfer_under_cap_succeeds() {
    // A transfer under the cap to a write-only destination is unaffected.
    let backend = FallbackProbe::with_roots(b"payload", true, write_only_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(1024),
    )
    .await
    .unwrap();

    let destination = Url::parse("file:///dst/obj").unwrap();
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: destination.clone(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    let written = backend.written.lock().unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].1, b"payload");
}

#[tokio::test]
async fn unsized_over_cap_stream_is_refused_by_running_total() {
    // When the source size is unknown (`ObjectInfo.size == None`), the cap
    // is enforced on the running total as the object buffers, so an over-cap
    // object still fails with `ResourceExhausted`.
    let backend = FallbackProbe::with_source(
        SourceBody::UnsizedStream(vec![vec![1u8; 40], vec![2u8; 40]]),
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(50),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unsized_local_delegate_over_cap_is_refused_via_stat() {
    // A `LocalDelegate` source with an unknown size to a write-only
    // destination is `stat`-ed and refused when over cap — the buffered path
    // never slurps the whole file unbounded.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("src-object");
    std::fs::write(&path, vec![9u8; 200]).unwrap();
    let backend =
        FallbackProbe::with_source(SourceBody::LocalFileUnsized(path), true, write_only_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(50),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn write_stream_destination_ignores_buffered_cap() {
    // The cap gates only the buffered slot. A `write_stream`-capable
    // destination streams (bounded by chunk × channel capacity) regardless of
    // a tiny cap, so a large object transfers unaffected.
    let chunks = vec![vec![1u8; 40], vec![2u8; 40], vec![3u8; 40]];
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: chunks.clone(),
            trailing_error: None,
            pend: false,
        },
        true,
        streaming_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(10),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "a write_stream-capable destination must not take the capped buffered slot"
    );
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 1);
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed[0].1.concat(), chunks.concat());
}

#[tokio::test]
async fn prebuffered_source_to_write_stream_destination_reports_source_cap_guidance() {
    // A `ReadResult::Bytes` source is already resident even when the
    // destination can stream, so the cap error points at the source shape
    // rather than claiming the destination is write-only.
    let backend =
        FallbackProbe::with_source(SourceBody::Bytes(vec![3u8; 100]), true, streaming_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(50),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert!(
        error.message().contains("source read materialized it"),
        "{error}"
    );
    assert!(
        error
            .next_action()
            .is_some_and(|action| action.contains("source backend that returns a stream")),
        "{error:?}"
    );
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// Streamed cross-root transfers (bounded host memory)
// ---------------------------------------------------------------------------

/// The standard cross-root pair with a `write_stream`-capable destination.
fn streaming_roots() -> Vec<RootInfo> {
    vec![transfer_root("file:///src/"), transfer_root("file:///dst/")]
}

#[tokio::test]
async fn streamed_source_delivers_chunked_to_write_stream_destination() {
    // A `ReadResult::Stream` source reaches a `write_stream`-capable
    // destination chunk by chunk — never assembled into one mega-chunk, even
    // when the destination also advertises the buffered `write` slot.
    let chunks = vec![b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()];
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: chunks.clone(),
            trailing_error: None,
            pend: false,
        },
        true,
        streaming_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let destination = Url::parse("file:///dst/obj").unwrap();
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: destination.clone(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "a write_stream-capable destination must stream, not buffer"
    );
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 1);
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed.len(), 1);
    assert_eq!(streamed[0].0, destination);
    assert_eq!(
        streamed[0].1, chunks,
        "source chunk boundaries must survive the async→sync bridge"
    );
    assert_eq!(
        streamed[0].3,
        Some(14),
        "the source's size must ride the write as size_hint"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_source_bridge_drains_through_real_write_stream_consumer() {
    let chunks = vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    let source = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: chunks.clone(),
            trailing_error: None,
            pend: false,
        },
        true,
        vec![transfer_root("file:///src/")],
    );
    let recorder = Arc::new(StreamingRecorder::new());
    let recorder_factory = Arc::new(RecordingStreamLayerFactory::new(recorder.clone()));
    let recorder_kind = recorder_factory.descriptor().kind.clone();
    let mut recorder_spec = LayerSpec::backend("recorder", &recorder_kind);
    recorder_spec
        .config
        .insert("prefix".into(), ConfigValue::String("rec:///dst/".into()));
    let stack = Stack::builder("fallback")
        .wrapper_factory(Arc::new(CopyRenameFallbackWrapperFactory))
        .router_factory(Arc::new(RouterFactoryImpl))
        .backend_factory(Arc::new(SharedBackendFactory {
            backend: source.clone(),
        }))
        .backend_factory(recorder_factory)
        .layer(LayerSpec::wrapper(
            "fallback",
            COPY_RENAME_FALLBACK_KIND,
            "router",
        ))
        .layer(LayerSpec::router(
            "router",
            ROUTER_KIND,
            vec!["source".into(), "recorder".into()],
        ))
        .layer(LayerSpec::backend("source", PROBE_KIND))
        .layer(recorder_spec)
        .build()
        .await
        .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("rec:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let observed = recorder.observations();
    assert_eq!(observed.len(), chunks.len());
    assert_eq!(
        observed.iter().map(|chunk| chunk.size).collect::<Vec<_>>(),
        chunks.iter().map(Vec::len).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn already_buffered_source_honors_cap_on_streaming_destination() {
    // A backend may return the whole source as `Bytes` even when the
    // destination can stream. That allocation is still bounded by the cap.
    let backend =
        FallbackProbe::with_source(SourceBody::Bytes(vec![7u8; 100]), true, streaming_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        cap_config(50),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn local_delegate_source_streams_from_file() {
    // A `LocalDelegate` source is streamed from its file in bounded
    // chunks instead of `tokio::fs::read`-ing it whole.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("src-object");
    let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &content).unwrap();
    let backend = FallbackProbe::with_source(SourceBody::LocalFile(path), true, streaming_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        // The object is much larger than the whole-object residency cap, but
        // a local delegate reaches this destination as bounded file chunks.
        cap_config(10),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed.len(), 1);
    assert!(
        streamed[0].1.len() > 1,
        "a 200 KB file must arrive in multiple bounded chunks, got {}",
        streamed[0].1.len()
    );
    assert_eq!(streamed[0].1.concat(), content);
    assert_eq!(streamed[0].3, Some(content.len() as u64));
}

#[tokio::test]
async fn mid_stream_read_error_fails_streaming_copy() {
    // A source-stream error surfaces through the bridge as the write
    // body's error — the copy fails instead of committing a truncated object.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![b"alpha".to_vec()],
            trailing_error: Some(ErrorCode::Transient),
            pend: false,
        },
        true,
        streaming_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        backend.stream_written.lock().unwrap().is_empty(),
        "a failed stream must not record a completed write"
    );
}

#[tokio::test]
async fn mid_stream_read_error_rename_does_not_delete_source() {
    // The rename-shaped hazard: a mid-stream failure aborts the destination
    // write, so the source must survive.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![b"alpha".to_vec()],
            trailing_error: Some(ErrorCode::Transient),
            pend: false,
        },
        true,
        streaming_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        backend.deleted.lock().unwrap().is_empty(),
        "a failed streaming rename must never delete the source"
    );
}

#[tokio::test]
async fn cancellation_mid_stream_fails_streaming_copy() {
    // Cancelling the operation mid-stream aborts the bridge's drain
    // task with `Cancelled` — the destination write fails rather than
    // seeing a clean (truncated) end-of-stream. The source stream never
    // terminates on its own, so only cancellation can end this copy.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![b"alpha".to_vec()],
            trailing_error: None,
            pend: true,
        },
        true,
        streaming_roots(),
    );
    let token = CancellationToken::new();
    backend
        .cancel_on_chunk
        .lock()
        .unwrap()
        .replace(token.clone());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            Some(token),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert!(
        backend.stream_written.lock().unwrap().is_empty(),
        "a cancelled stream must not record a completed write"
    );
}

#[tokio::test]
async fn bridge_producer_death_is_an_error_not_eof() {
    // Anti-truncation guarantee: when the bridge's drain task dies
    // without sending a terminal item (here: the source stream panics on
    // first poll, unwinding the spawned task with the sender still open),
    // the consumer must see an `Internal` error on its next pull — never a
    // clean EOF that would commit a truncated destination object.
    let backend = FallbackProbe::with_source(SourceBody::PanickingStream, true, streaming_roots());
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    assert!(
        error.to_string().contains("end-of-stream marker"),
        "producer death must surface the missing-marker error, got: {error}"
    );
    assert!(
        backend.stream_written.lock().unwrap().is_empty(),
        "a dead producer must not record a completed write"
    );
}

#[tokio::test]
async fn early_consumer_drop_releases_pending_source() {
    // The destination write rejects BEFORE draining while the source
    // stream is still pending and NO cancel token is supplied. The bridge
    // producer's only liveness fence is then consumer closure — it must
    // observe the dropped `BodyStream` via `tx.closed()` and terminate,
    // releasing the source stream/connection, instead of staying parked in
    // `stream.next()` on the stalled source and leaking the spawned task.
    let dropped = Arc::new(AtomicBool::new(false));
    let backend = FallbackProbe::with_source(
        SourceBody::PendingWithDrop(dropped.clone()),
        true,
        streaming_roots(),
    );
    backend.reject_write_stream.store(true, Ordering::SeqCst);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            // No cancel token: the producer must terminate on consumer drop
            // alone, with no cancellation to fall back on.
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);

    // The producer runs on a spawned task, so poll briefly for it to observe
    // the consumer drop and release the source. Without the `tx.closed()`
    // branch it stays parked forever and this never flips.
    for _ in 0..200 {
        if dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "the bridge producer must release the pending source once the consumer \
         is dropped, rather than leaking the source stream"
    );
}

#[tokio::test]
async fn rename_refuses_up_front_when_the_source_root_cannot_delete() {
    // Without delete on the source, the emulation can never complete. Refuse
    // before writing rather than after.
    let mut root = transfer_root("file:///d/");
    root.capabilities.supports_server_side_rename = false;
    root.capabilities.supports_delete = false;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(
        backend.write_calls.load(Ordering::SeqCst),
        0,
        "nothing may be written when the rename cannot complete"
    );
    assert!(backend.stream_written.lock().unwrap().is_empty());
}

#[tokio::test]
async fn root_info_raises_availability_without_touching_mechanism() {
    // The wrapper reports what it can actually serve, but must not claim the
    // backend does it natively: a caller optimizing on the server-side bits
    // has to keep seeing the truth.
    let mut root = test_root("file:///d/");
    root.capabilities.supports_write = true;
    root.capabilities.supports_delete = true;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack
        .root_info_for(
            &Url::parse("file:///d/a").unwrap(),
            &ovstorage::Extensions::new(),
            None,
        )
        .await
        .unwrap();
    assert!(info.capabilities.supports_copy, "copy is always servable");
    assert!(
        info.capabilities.supports_rename,
        "delete on the source makes an emulated rename servable"
    );
    assert!(!info.capabilities.supports_server_side_copy);
    assert!(!info.capabilities.supports_server_side_rename);
    assert!(!info.capabilities.supports_atomic_rename);
}

#[tokio::test]
async fn root_info_leaves_rename_unavailable_without_delete() {
    // No delete on the source means no emulated rename, so the availability
    // bit must stay false rather than promising something that cannot work.
    let mut root = test_root("file:///d/");
    root.capabilities.supports_write = true;
    root.capabilities.supports_delete = false;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack
        .root_info_for(
            &Url::parse("file:///d/a").unwrap(),
            &ovstorage::Extensions::new(),
            None,
        )
        .await
        .unwrap();
    assert!(info.capabilities.supports_copy);
    assert!(!info.capabilities.supports_rename);
}

#[tokio::test]
async fn emulated_rename_onto_the_same_address_never_deletes_the_object() {
    // copy-then-delete in place destroys the object: the copy writes it onto
    // itself and the delete then removes the only surviving copy. This layer
    // composes below alias rewriting, so the addresses compared here are the
    // rewritten ones and naming one object is the whole hazard.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let same = Url::parse("file:///d/a").unwrap();
    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: same.clone(),
                destination: same,
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    assert!(
        backend.deleted.lock().unwrap().is_empty(),
        "the object must survive"
    );
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert!(backend.stream_written.lock().unwrap().is_empty());
}

#[tokio::test]
async fn emulated_rename_treats_an_already_deleted_source_as_success() {
    // Another actor deleted the source between the copy and the delete. The
    // end state — destination present, source absent — is exactly what a
    // rename produces, so reporting ambiguity would send the caller hunting
    // for a duplicate that does not exist.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.fail_delete_with(ErrorCode::NotFound);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(backend.stream_written.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn emulated_rename_reports_ambiguity_for_other_delete_failures() {
    // Any other delete failure leaves the outcome genuinely unknown.
    for code in [ErrorCode::Transient, ErrorCode::PermissionDenied] {
        let backend =
            FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
        backend.fail_delete_with(code);
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();

        let error = stack
            .rename(
                Request::new(RenameRequest {
                    source: Url::parse("file:///d/a").unwrap(),
                    destination: Url::parse("file:///d/b").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::CommitAmbiguous, "{error}");
    }
}

#[tokio::test]
async fn emulated_copy_carries_both_preconditions() {
    // The case the fallback is justified on: a backend that declines a
    // *conditional* copy still yields one, because `if_source` rides the read
    // and `if_dest` rides the write. Without asserting the read half, dropping
    // `if_source` would silently turn a conditional copy into an unconditional
    // one and every other test here would stay green.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    if_dest: IfDestExists::MatchEtag("etag-2".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap();

    let reads = backend.reads.lock().unwrap();
    assert_eq!(
        reads.as_slice(),
        &[(
            Url::parse("file:///d/a").unwrap(),
            Some("etag-1".to_string())
        )],
        "the read must carry the caller's if_source"
    );
    let streamed = backend.stream_written.lock().unwrap();
    assert_eq!(streamed.len(), 1);
    assert_eq!(
        streamed[0].2,
        IfDestExists::MatchEtag("etag-2".to_string()),
        "the write must carry the caller's if_dest"
    );
}

#[tokio::test]
async fn emulated_copy_onto_the_same_address_is_refused() {
    // In place the emulation would read and write one object, racing its own
    // read against the destination write — and a non-atomic write slot can
    // commit a truncated object.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let same = Url::parse("file:///d/a").unwrap();
    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: same.clone(),
                destination: same,
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert!(backend.stream_written.lock().unwrap().is_empty());
}

#[tokio::test]
async fn availability_agrees_across_both_introspection_paths() {
    // A UI building a root picker from `list_address_roots` must not grey out
    // an operation that `root_info_for` on the same root reports as available.
    let mut root = test_root("file:///d/");
    root.capabilities.supports_write = true;
    root.capabilities.supports_delete = true;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let point = stack
        .root_info_for(
            &Url::parse("file:///d/a").unwrap(),
            &ovstorage::Extensions::new(),
            None,
        )
        .await
        .unwrap();
    let (snapshot, _updates) = stack
        .list_address_roots(&ovstorage::Extensions::new(), None)
        .await
        .unwrap();
    let listed = snapshot
        .roots
        .iter()
        .find(|r| r.root == point.root)
        .expect("the root appears in discovery");

    assert_eq!(
        (
            listed.capabilities.supports_copy,
            listed.capabilities.supports_rename
        ),
        (
            point.capabilities.supports_copy,
            point.capabilities.supports_rename
        ),
    );
    assert!(listed.capabilities.supports_copy);
}

#[tokio::test]
async fn emulated_copy_reports_a_pre_write_precondition_failure_like_the_native_path() {
    // `if_source` rides the fabricated read as `ReadOptions::if_match`.
    // In-tree readers report `PreconditionFailed` for a refusal at open.
    // The probe injects a layer's `ObjectModified` refusal before any byte
    // moves to verify normalization to the native copy's `PreconditionFailed`.
    let backend = FallbackProbe::with_roots(b"payload", true, vec![transfer_root("file:///d/")]);
    backend.fail_read_with(ErrorCode::ObjectModified);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert!(backend.stream_written.lock().unwrap().is_empty());

    // Only the code is rewritten. The native path reports `PreconditionFailed`
    // carrying the observed etag, so dropping the typed payload here would
    // reintroduce the very divergence the remap closes — and leave a caller
    // retrying a conditional copy with nothing to retry against.
    assert_eq!(
        error.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(INJECTED_READ_ETAG.to_string()),
        }),
        "the remap must carry the identity context across"
    );
    assert_eq!(error.next_action(), Some(INJECTED_READ_NEXT_ACTION));
}

#[tokio::test]
async fn the_buffered_slot_remaps_a_read_open_failure_too() {
    // The sibling test drives a `write_stream`-capable destination, so it only
    // covers `read_to_body`. The buffered slot opens its read in a different
    // helper and must report the same code for the same failure — otherwise a
    // conditional copy's error depends on which slot the destination happens to
    // advertise.
    let backend = FallbackProbe::with_roots(b"payload", true, write_only_roots());
    backend.fail_read_with(ErrorCode::ObjectModified);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
    assert_eq!(
        error.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(INJECTED_READ_ETAG.to_string()),
        })
    );
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_object_modified_read_without_if_source_is_not_remapped() {
    // Normalization applies only to the caller's own precondition. With no
    // `if_source`, the read carries no `if_match`, so the injected
    // `ObjectModified` must retain its meaning, such as a change detected
    // after the read started. Retagging it `PreconditionFailed` would report
    // failure of a caller precondition that was never supplied.
    let backend = FallbackProbe::with_roots(b"payload", true, streaming_roots());
    backend.fail_read_with(ErrorCode::ObjectModified);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ObjectModified, "{error}");
}

#[tokio::test]
async fn a_source_moving_mid_transfer_stays_object_modified() {
    // The remap covers opening the read and nothing after it. Once the
    // transfer is under way the caller's precondition has already been
    // satisfied, so a source that moves during the drain is `ObjectModified` —
    // exactly what `CopyOptions::if_source` documents, and the distinction a
    // caller needs to tell "your etag was stale" from "it went stale under
    // you".
    //
    // Drives the buffered slot, whose drain runs inside the wrapper; on the
    // streaming slot the drain happens inside the destination write, past any
    // remap at all.
    let backend = FallbackProbe::with_source(
        SourceBody::Stream {
            chunks: vec![vec![1u8; 8]],
            trailing_error: Some(ErrorCode::ObjectModified),
            pend: false,
        },
        true,
        write_only_roots(),
    );
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///src/obj").unwrap(),
                destination: Url::parse("file:///dst/obj").unwrap(),
                options: CopyOptions {
                    if_source: Some("etag-1".to_string()),
                    ..CopyOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        ErrorCode::ObjectModified,
        "a mid-transfer change must not be reported as a pre-write \
         precondition failure: {error}"
    );
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn certain_emulation_clears_the_atomicity_guarantee() {
    // A root that reports no rename of its own is never asked, so every rename
    // against it is emulated copy-then-delete. Advertising atomic rename there
    // is a promise the stack cannot keep for any call — distinct from the
    // per-request case, where the native path is usually taken.
    let mut root = test_root("file:///d/");
    root.capabilities.supports_write = true;
    root.capabilities.supports_delete = true;
    root.capabilities.supports_rename = false;
    root.capabilities.supports_server_side_rename = true;
    root.capabilities.supports_atomic_rename = true;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack
        .root_info_for(
            &Url::parse("file:///d/a").unwrap(),
            &ovstorage::Extensions::new(),
            None,
        )
        .await
        .unwrap();
    assert!(info.capabilities.supports_rename, "emulation serves it");
    assert!(
        !info.capabilities.supports_atomic_rename,
        "an always-emulated rename is never atomic"
    );
    assert!(
        !info.capabilities.supports_server_side_rename,
        "and the bytes never stay on the server"
    );
}

#[tokio::test]
async fn conditional_rename_refuses_before_copy_without_if_match_delete() {
    // Nucleus and OpenDAL accept a conditional read but cannot express a
    // conditional delete. The fallback must refuse before writing the
    // destination, rather than discovering that at the final delete and
    // reporting a partial rename.
    let mut root = transfer_root("file:///d/");
    root.capabilities.supports_if_match_delete = false;
    let backend = FallbackProbe::with_roots(b"payload", true, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions {
                    if_source: Some("etag-1".to_string()),
                    ..RenameOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
    assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        backend.write_stream_calls.load(Ordering::SeqCst),
        0,
        "the destination must not be committed"
    );
    assert_eq!(backend.continue_write_calls.load(Ordering::SeqCst), 0);
    assert!(
        backend.deleted.lock().unwrap().is_empty(),
        "no unconditional delete may be synthesized"
    );
}

#[tokio::test]
async fn conditional_rename_refuses_before_native_copy_without_if_match_delete() {
    let mut caps = Capabilities::empty();
    caps.supports_server_side_copy = true;
    caps.supports_server_side_rename = false;
    caps.supports_copy = true;
    caps.supports_rename = false;
    caps.supports_delete = true;
    caps.supports_if_match_delete = false;
    caps.supports_write = true;
    caps.supports_write_stream = true;
    let backend = FallbackProbe::with_capabilities(b"payload", false, caps);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions {
                    if_source: Some("etag-1".to_string()),
                    ..RenameOptions::default()
                },
            }),
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
    assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.write_stream_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.continue_write_calls.load(Ordering::SeqCst), 0);
    assert!(backend.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_root_that_publishes_no_copy_or_rename_refuses_them() {
    // The self-gate contract from the other side: a route advertising the
    // operations as unavailable must refuse them rather than quietly serving
    // them. Without this, a read-only profile can be mutated through `copy`
    // and the conformance harness would not notice.
    let mut root = test_root("file:///d/");
    root.capabilities.supports_write = true;
    root.capabilities.supports_copy = false;
    root.capabilities.supports_rename = false;
    root.capabilities.supports_delete = false;
    let backend = FallbackProbe::with_roots(b"payload", false, vec![root]);
    let stack = build_stack(
        COPY_RENAME_FALLBACK_KIND,
        Arc::new(CopyRenameFallbackWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // The wrapper raises availability because it can emulate, so the caller
    // sees `copy` offered — but `rename` needs a source delete this root does
    // not have, and the wrapper must say so before writing anything.
    let error = stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/a").unwrap(),
                destination: Url::parse("file:///d/b").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
    assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
    assert!(backend.stream_written.lock().unwrap().is_empty());
}

struct CachedRenameProbe {
    streamed: bool,
    stream_writes: AtomicUsize,
    origin: String,
    source_etag: Mutex<String>,
    destination: Mutex<Vec<u8>>,
    deleted_with: Mutex<Vec<Option<String>>>,
    conditional_delete: bool,
    overwrite_during_copy: bool,
}

#[async_trait]
impl Layer for CachedRenameProbe {
    fn name(&self) -> &str {
        "backend"
    }
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = backend_descriptor("third-party-cached-store");
        descriptor
            .config_schema
            .extend(ovstorage_plugin::content_cache::config_fields());
        descriptor
    }

    async fn root_info_for(
        &self,
        _: &Url,
        _: &ovstorage::Extensions,
        _: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let mut root = transfer_root("file:///");
        root.capabilities.supports_copy = false;
        root.capabilities.supports_rename = false;
        root.layer_kind = "third-party-cached-store".into();
        root.capabilities.supports_write_stream = self.streamed;
        root.capabilities.supports_if_match_delete = self.conditional_delete;
        Ok(root)
    }

    async fn stat(
        &self,
        request: Request<ovstorage::StatRequest>,
        _: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let mut info = object_info(request.input.address, 2);
        info.etag = Some(self.source_etag.lock().unwrap().clone());
        Ok(info)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let mut redirect = delegable_read_redirect(self.origin.clone());
        if let Some(etag) = request.input.options.if_match {
            redirect.request.headers.push(("If-Match".into(), etag));
        }
        Ok(ReadResult::Redirect(redirect))
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        _: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let bytes = match request.input.body {
            Body::Bytes(bytes) => bytes,
            Body::Stream(mut stream) => tokio::task::spawn_blocking(move || {
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.next_chunk() {
                    bytes.extend(chunk?);
                }
                Ok::<_, Error>(bytes)
            })
            .await
            .unwrap()?,
            _ => panic!("unexpected destination body"),
        };
        *self.destination.lock().unwrap() = bytes;
        if self.overwrite_during_copy {
            *self.source_etag.lock().unwrap() = "v3".into();
        }
        Ok(WriteResult {
            info: object_info(request.input.address, 2),
        })
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.stream_writes.fetch_add(1, Ordering::SeqCst);
        assert!(matches!(request.input.body, Body::Stream(_)));
        self.write(request, cancel).await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        _: Option<CancellationToken>,
    ) -> Result<()> {
        let mut current = self.source_etag.lock().unwrap();
        if let Some(expected) = request.input.options.if_match.as_deref()
            && expected != current.as_str()
        {
            return Err(Error::new(ErrorCode::PreconditionFailed, "source changed"));
        }
        self.deleted_with
            .lock()
            .unwrap()
            .push(request.input.options.if_match);
        current.clear();
        Ok(())
    }
}

#[tokio::test]
async fn cache_routed_rename_copies_the_current_source_and_preserves_a_concurrent_overwrite() {
    use ovstorage_plugin::content_cache::{ContentCache, URL_KEY};
    use ovstorage_plugin_http::{RedirectTransport, follow_read_redirect_streaming_with_transport};
    use ovstorage_plugin_test::{
        CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer,
        UpstreamCacheStatus,
    };

    for (streamed, conditional_delete, overwrite_during_copy) in [
        (false, true, false),
        (false, true, true),
        (false, false, false),
        (true, true, false),
        (true, true, true),
        (true, false, false),
    ] {
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("200 OK", "v1").with_header("ETag", "v1")),
            Some(CannedHttpResponse::new("200 OK", "v2").with_header("ETag", "v2")),
        ]);
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: origin.endpoint().into(),
        });
        let config =
            LayerConfig::from([(URL_KEY.into(), ConfigValue::String(proxy.endpoint().into()))]);
        let backend = Arc::new(CachedRenameProbe {
            streamed,
            stream_writes: AtomicUsize::new(0),
            // The https spelling: only an https origin takes the cache route,
            // and the relay serves it from `origin` whatever its scheme.
            origin: format!(
                "{}/object",
                origin.endpoint().replacen("http://", "https://", 1)
            ),
            source_etag: Mutex::new("v1".into()),
            destination: Mutex::new(Vec::new()),
            deleted_with: Mutex::new(Vec::new()),
            conditional_delete,
            overwrite_during_copy,
        });
        let source = Url::parse("file:///src/object").unwrap();
        let transport =
            RedirectTransport::new(ContentCache::from_config(&config).unwrap()).unwrap();
        // An earlier reader pinned to v1 leaves the v1 body in the cache: the
        // one read it stores, keyed with its `If-Match`.
        let mut warm_redirect = delegable_read_redirect(backend.origin.clone());
        warm_redirect
            .request
            .headers
            .push(("If-Match".into(), "v1".into()));
        let mut warm = follow_read_redirect_streaming_with_transport(
            &transport,
            source.clone(),
            &warm_redirect,
            None,
            None,
            &ovstorage_retry::RetryConfig::default(),
            None,
        )
        .await
        .unwrap();
        let mut cached = Vec::new();
        while let Some(chunk) = warm.stream.next().await {
            cached.extend(chunk.unwrap());
        }
        assert_eq!(cached, b"v1");
        assert_eq!(proxy.cached_entries(), 1);
        *backend.source_etag.lock().unwrap() = "v2".into();

        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            config,
        )
        .await
        .unwrap();
        let result = stack
            .rename(
                Request::new(RenameRequest {
                    source,
                    destination: Url::parse("file:///dst/object").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await;
        assert_eq!(*backend.destination.lock().unwrap(), b"v2");
        assert_eq!(
            backend.stream_writes.load(Ordering::SeqCst),
            usize::from(streamed)
        );
        // The rename's source read is pinned to v2: a different key from the
        // stale v1 entry, so it reaches the origin.
        assert_eq!(
            proxy.cache_statuses(),
            vec![UpstreamCacheStatus::Miss, UpstreamCacheStatus::Miss]
        );
        if overwrite_during_copy {
            assert_eq!(result.unwrap_err().code(), ErrorCode::CommitAmbiguous);
            assert_eq!(*backend.source_etag.lock().unwrap(), "v3");
            assert!(backend.deleted_with.lock().unwrap().is_empty());
        } else {
            result.unwrap();
            assert!(backend.source_etag.lock().unwrap().is_empty());
            assert_eq!(
                *backend.deleted_with.lock().unwrap(),
                vec![conditional_delete.then(|| "v2".into())]
            );
        }
    }
}

#[tokio::test]
async fn uncached_rename_pins_read_and_delete_only_for_a_strong_fresh_etag() {
    for (strength, native_copy_refuses, expected_pin) in [
        (EtagStrength::Strong, false, Some("source-v1".to_owned())),
        (EtagStrength::Strong, true, Some("source-v1".to_owned())),
        (EtagStrength::Weak, true, None),
        (EtagStrength::Unspecified, true, None),
    ] {
        let mut source = transfer_root("file:///source/");
        source.capabilities.supports_rename = false;
        let backend = FallbackProbe::with_source(
            SourceBody::Stream {
                chunks: vec![b"payload".to_vec()],
                trailing_error: None,
                pend: false,
            },
            native_copy_refuses,
            vec![source, transfer_root("file:///destination/")],
        );
        backend.reject_user_metadata();
        *backend.stat_etag.lock().unwrap() = Some(("source-v1".into(), strength));
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();

        let address = Url::parse("file:///source/object").unwrap();
        stack
            .rename(
                Request::new(RenameRequest {
                    source: address.clone(),
                    destination: Url::parse("file:///destination/object").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            *backend.stats.lock().unwrap(),
            [(address.clone(), InfoFields::empty(), true)],
            "{strength:?}"
        );
        assert_eq!(*backend.copy_validators.lock().unwrap(), [None]);
        let expected = [(address, expected_pin)];
        if native_copy_refuses {
            assert_eq!(*backend.reads.lock().unwrap(), expected, "{strength:?}");
        } else {
            assert!(backend.reads.lock().unwrap().is_empty());
        }
        assert_eq!(*backend.deleted.lock().unwrap(), expected, "{strength:?}");
    }
}

#[tokio::test]
async fn configured_cache_does_not_pin_uncached_rename_sources() {
    for native_copy in [false, true] {
        let mut source = transfer_root("file:///source/");
        source.layer_kind = "opendal".into();
        source.capabilities.supports_rename = false;
        source.capabilities.supports_copy = native_copy;
        source.capabilities.supports_if_match_delete = false;
        let mut destination = transfer_root("file:///destination/");
        destination.layer_kind = "opendal".into();
        let backend =
            FallbackProbe::with_roots(b"payload", !native_copy, vec![source, destination]);
        backend.reject_user_metadata();
        *backend.stat_error.lock().unwrap() = Some(ErrorCode::Unsupported);
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::from([(
                ovstorage_plugin::content_cache::URL_KEY.into(),
                ConfigValue::String("http://127.0.0.1:9".into()),
            )]),
        )
        .await
        .unwrap();
        stack
            .rename(
                Request::new(RenameRequest {
                    source: Url::parse("file:///source/object").unwrap(),
                    destination: Url::parse("file:///destination/object").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            backend.stat_calls.load(Ordering::SeqCst),
            1,
            "rename attempts a fresh source stat"
        );
        assert!(
            backend
                .deleted
                .lock()
                .unwrap()
                .iter()
                .all(|(_, pin)| pin.is_none())
        );
        if native_copy {
            assert_eq!(
                backend.copy_calls.load(Ordering::SeqCst),
                1,
                "preserve server-side copy"
            );
            assert!(backend.reads.lock().unwrap().is_empty());
            assert!(
                backend
                    .copy_validators
                    .lock()
                    .unwrap()
                    .iter()
                    .all(Option::is_none),
                "native copy receives no automatic precondition"
            );
        } else {
            assert!(!backend.reads.lock().unwrap().is_empty());
            assert!(
                backend
                    .reads
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|(_, pin)| pin.is_none())
            );
        }
    }
}

#[tokio::test]
async fn cached_rename_without_a_validator_refuses_before_writing() {
    for streamed in [false, true] {
        let backend = Arc::new(CachedRenameProbe {
            streamed,
            stream_writes: AtomicUsize::new(0),
            origin: "http://127.0.0.1:9".into(),
            source_etag: Mutex::new(String::new()),
            destination: Mutex::new(Vec::new()),
            deleted_with: Mutex::new(Vec::new()),
            conditional_delete: true,
            overwrite_during_copy: false,
        });
        let stack = build_stack(
            COPY_RENAME_FALLBACK_KIND,
            Arc::new(CopyRenameFallbackWrapperFactory),
            backend.clone(),
            LayerConfig::from([(
                ovstorage_plugin::content_cache::URL_KEY.into(),
                ConfigValue::String("http://127.0.0.1:9".into()),
            )]),
        )
        .await
        .unwrap();
        let error = stack
            .rename(
                Request::new(RenameRequest {
                    source: Url::parse("file:///source/a").unwrap(),
                    destination: Url::parse("file:///destination/a").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(error.message().contains("fresh source validator"));
        assert!(backend.destination.lock().unwrap().is_empty());
        assert!(backend.deleted_with.lock().unwrap().is_empty());
        assert_eq!(backend.stream_writes.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn rename_preserves_required_root_probe_errors_and_tolerates_unneeded_probes() {
    for (cache, eligible, conditional) in [
        (false, false, true),
        (true, false, true),
        (true, true, false),
        (true, true, true),
        (true, false, false),
        (false, false, false),
    ] {
        for code in [
            ErrorCode::Transient,
            ErrorCode::Cancelled,
            ErrorCode::NoRoute,
            ErrorCode::Unsupported,
        ] {
            let backend = FallbackProbe::new(b"payload", true);
            backend.reject_user_metadata();
            backend.cache_eligible.store(eligible, Ordering::SeqCst);
            *backend.root_error.lock().unwrap() = Some(code);
            let config = if cache {
                LayerConfig::from([(
                    ovstorage_plugin::content_cache::URL_KEY.into(),
                    ConfigValue::String("http://127.0.0.1:9".into()),
                )])
            } else {
                LayerConfig::new()
            };
            let stack = build_stack(
                COPY_RENAME_FALLBACK_KIND,
                Arc::new(CopyRenameFallbackWrapperFactory),
                backend.clone(),
                config,
            )
            .await
            .unwrap();
            let result = stack
                .rename(
                    Request::new(RenameRequest {
                        source: Url::parse("file:///source/a").unwrap(),
                        destination: Url::parse("file:///destination/a").unwrap(),
                        options: RenameOptions {
                            if_source: conditional.then(|| "v1".into()),
                            ..RenameOptions::default()
                        },
                    }),
                    None,
                )
                .await;
            if conditional || (cache && eligible) {
                assert_eq!(result.unwrap_err().code(), code);
                assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 0);
                assert_eq!(backend.write_calls.load(Ordering::SeqCst), 0);
                assert!(backend.deleted.lock().unwrap().is_empty());
            } else {
                result.unwrap();
            }
        }
    }
}

struct WarmCacheRenameProbe {
    content_cache: bool,
    roots: [RootInfo; 2],
    source: Mutex<Vec<u8>>,
    destination: Mutex<Vec<u8>>,
    source_stats: AtomicUsize,
    read_pins: Mutex<Vec<Option<String>>>,
    delete_pins: Mutex<Vec<Option<String>>>,
    rename_calls: AtomicUsize,
    copy_calls: AtomicUsize,
}

impl WarmCacheRenameProbe {
    const SOURCE: &'static str = "file:///src/object";
    const DESTINATION: &'static str = "file:///dst/object";

    fn new(content_cache: bool, conditional_delete: bool) -> Self {
        let mut source = transfer_root("file:///src/");
        // An attempted native rename triggers both caches' write-ahead guards.
        // On a root without rename the cached source survives until the copy.
        source.capabilities.supports_rename = false;
        source.capabilities.supports_copy = false;
        source.capabilities.supports_server_side_rename = false;
        source.capabilities.supports_server_side_copy = false;
        source.capabilities.supports_if_match_delete = conditional_delete;
        Self {
            content_cache,
            roots: [source, transfer_root("file:///dst/")],
            source: Mutex::new(b"v1".to_vec()),
            destination: Mutex::default(),
            source_stats: AtomicUsize::default(),
            read_pins: Mutex::default(),
            delete_pins: Mutex::default(),
            rename_calls: AtomicUsize::default(),
            copy_calls: AtomicUsize::default(),
        }
    }

    // The fixture's two bodies, "v1" and "v2", are their own strong etags.
    fn source_info(address: Url, bytes: &[u8], pin: Option<&str>) -> Result<ObjectInfo> {
        assert_eq!(address.as_str(), Self::SOURCE);
        if bytes.is_empty() {
            return Err(Error::new(ErrorCode::NotFound, "source deleted"));
        }
        let etag = std::str::from_utf8(bytes).unwrap();
        if pin.is_some_and(|pin| pin != etag) {
            return Err(Error::new(ErrorCode::PreconditionFailed, "source changed"));
        }
        let mut info = object_info(address, bytes.len() as u64);
        info.etag = Some(etag.into());
        info.etag_strength = ovstorage::EtagStrength::Strong;
        Ok(info)
    }
}

#[async_trait]
impl Layer for WarmCacheRenameProbe {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = backend_descriptor(PROBE_KIND);
        descriptor.supports_user_metadata = false;
        if self.content_cache {
            descriptor
                .config_schema
                .extend(ovstorage_plugin::content_cache::config_fields());
        }
        descriptor
    }

    async fn root_info_for(
        &self,
        address: &Url,
        _: &ovstorage::Extensions,
        _: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        self.roots
            .iter()
            .find(|root| ovstorage::address::is_ancestor_or_self(&root.root, address))
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "unknown root"))
    }

    async fn stat(
        &self,
        request: Request<ovstorage::StatRequest>,
        _: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.source_stats.fetch_add(1, Ordering::SeqCst);
        Self::source_info(request.input.address, &self.source.lock().unwrap(), None)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let pin = request.input.options.if_match;
        self.read_pins.lock().unwrap().push(pin.clone());
        let bytes = self.source.lock().unwrap();
        let info = Self::source_info(request.input.address, &bytes, pin.as_deref())?;
        Ok(ReadResult::Bytes {
            bytes: bytes.clone(),
            info,
        })
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        _: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        assert_eq!(request.input.address.as_str(), Self::DESTINATION);
        let Body::Stream(mut stream) = request.input.body else {
            panic!("expected a streamed destination write");
        };
        let bytes = tokio::task::spawn_blocking(move || {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next_chunk() {
                bytes.extend(chunk?);
            }
            Ok::<_, Error>(bytes)
        })
        .await
        .unwrap()?;
        let info = object_info(request.input.address, bytes.len() as u64);
        *self.destination.lock().unwrap() = bytes;
        Ok(WriteResult { info })
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        _: Option<CancellationToken>,
    ) -> Result<()> {
        let pin = request.input.options.if_match;
        self.delete_pins.lock().unwrap().push(pin.clone());
        let mut source = self.source.lock().unwrap();
        Self::source_info(request.input.address, &source, pin.as_deref())?;
        source.clear();
        Ok(())
    }

    async fn rename(&self, _: Request<RenameRequest>, _: Option<CancellationToken>) -> Result<()> {
        self.rename_calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::new(ErrorCode::Unsupported, "no native rename"))
    }

    async fn copy(
        &self,
        _: Request<CopyRequest>,
        _: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        self.copy_calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::new(ErrorCode::Unsupported, "no native copy"))
    }
}

#[tokio::test]
async fn emulated_rename_reads_the_current_source_over_warm_byte_and_metadata_caches() {
    for content_cache in [false, true] {
        for conditional_delete in [true, false] {
            let backend = Arc::new(WarmCacheRenameProbe::new(content_cache, conditional_delete));
            let cache_root = tempfile::tempdir().unwrap();
            let mut fallback = LayerSpec::wrapper("fallback", COPY_RENAME_FALLBACK_KIND, "bytes");
            if content_cache {
                fallback.config.insert(
                    ovstorage_plugin::content_cache::URL_KEY.into(),
                    ConfigValue::String("http://127.0.0.1:9".into()),
                );
            }
            let mut bytes = LayerSpec::wrapper("bytes", BYTE_CACHE_KIND, "metadata");
            bytes.config.insert(
                "cache_root".into(),
                ConfigValue::String(cache_root.path().to_string_lossy().into_owned()),
            );
            let mut metadata = LayerSpec::wrapper("metadata", METADATA_CACHE_KIND, "backend");
            metadata
                .config
                .insert("ttl_seconds".into(), ConfigValue::Int(300));
            let stack = Stack::builder("fallback")
                .wrapper_factory(Arc::new(CopyRenameFallbackWrapperFactory))
                .wrapper_factory(Arc::new(ByteCacheWrapperFactory::default()))
                .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
                .backend_factory(Arc::new(SharedBackendFactory {
                    backend: backend.clone(),
                }))
                .layer(fallback)
                .layer(bytes)
                .layer(metadata)
                .layer(LayerSpec::backend("backend", PROBE_KIND))
                .build()
                .await
                .unwrap();

            let source = Url::parse(WarmCacheRenameProbe::SOURCE).unwrap();
            // Warm a row that covers the byte cache's validator probe, not
            // just a plain stat that may omit those fields.
            let stat = stack
                .stat(
                    Request::new(ovstorage::StatRequest {
                        address: source.clone(),
                        options: ovstorage::StatOptions {
                            fields: InfoFields::ETAG | InfoFields::SIZE | InfoFields::MTIME,
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(stat.etag.as_deref(), Some("v1"));
            let read = read_request(source.as_str());
            assert_eq!(
                collect(stack.read(read.clone(), None).await.unwrap()).await,
                b"v1"
            );
            let stats_before = backend.source_stats.load(Ordering::SeqCst);
            assert_eq!(collect(stack.read(read, None).await.unwrap()).await, b"v1");
            assert_eq!(
                backend.read_pins.lock().unwrap().len(),
                1,
                "warm byte cache"
            );
            assert_eq!(
                backend.source_stats.load(Ordering::SeqCst),
                stats_before,
                "warm metadata cache"
            );

            // This out-of-band change leaves both cache entries warm. A stale
            // copy could write v1 to the destination and delete the v2 source.
            *backend.source.lock().unwrap() = b"v2".to_vec();
            stack
                .rename(
                    Request::new(RenameRequest {
                        source,
                        destination: Url::parse(WarmCacheRenameProbe::DESTINATION).unwrap(),
                        options: RenameOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();

            let case =
                format!("content_cache={content_cache}, conditional_delete={conditional_delete}");
            assert!(backend.source.lock().unwrap().is_empty(), "{case}");
            assert_eq!(*backend.destination.lock().unwrap(), b"v2", "{case}");
            assert_eq!(
                &backend.read_pins.lock().unwrap()[1..],
                &[Some("v2".into())],
                "{case}"
            );
            assert!(
                backend.source_stats.load(Ordering::SeqCst) > stats_before,
                "{case}"
            );
            assert_eq!(backend.rename_calls.load(Ordering::SeqCst), 0, "{case}");
            assert_eq!(backend.copy_calls.load(Ordering::SeqCst), 0, "{case}");
            assert_eq!(
                *backend.delete_pins.lock().unwrap(),
                [conditional_delete.then(|| "v2".into())],
                "{case}"
            );
        }
    }
}
