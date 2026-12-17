// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `CopyRenameFallbackWrapper` composes **above** the `Router`; delegates
//! `copy`/`rename` to inner and, when inner will not perform the operation,
//! falls back to read-source plus write-destination, with `delete`-source for
//! `rename`.
//!
//! ## Fallback trigger
//!
//! The wrapper emulates whenever the layer below declines the operation,
//! independent of the roots involved. Two signals mean "declined":
//!
//! - The source root reports `supports_copy` / `supports_rename` as `false`,
//!   in which case inner is never asked. The gate is availability, not
//!   `supports_server_side_*`: a backend that performs the operation itself
//!   without the bytes staying on the server must still be asked.
//! - Inner answers `Unsupported`, which is the SPI's single marker for "this
//!   layer does not perform this operation" — the roots differ, the backend
//!   has no copy, or it declines the request's preconditions. The fallback
//!   serves all of these, carrying the caller's `if_source` onto the read and
//!   `if_dest` onto the write, so a backend that refuses a *conditional* copy
//!   still yields one. A policy refusal is `PermissionDenied` and propagates.
//!
//! Root topology is not part of the trigger: whether the two addresses share a
//! root says nothing about whether the layer below can perform the operation,
//! so the same `copy` succeeds or fails on capability alone.
//!
//! ## Composition requirement: below any address-rewriting layer
//!
//! This layer must compose **below** `alias` and any other layer that rewrites
//! addresses, which is where all four shipped configurations place it
//! (`alias.inner = copy_rename_fallback`). The emulation refuses to run when
//! source and destination name one object, and that check compares the
//! addresses as they arrive: there is no address-resolution slot in the SPI, so
//! a rewriting layer *below* this one could collapse two distinct caller
//! addresses onto one object after the check has passed. The emulation would
//! then write the object onto itself and — for `rename` — delete the only copy.
//!
//! ## Metadata and atomicity semantics
//!
//! The fallback carries source [`ObjectInfo::user_metadata`] to the
//! destination when its layer kind advertises `supports_user_metadata`, after
//! removing reserved host/provenance keys. It does not preserve other
//! backend-native copy metadata or checksums. For `rename`, it deletes the
//! source only after the destination write succeeds. An unpinned emulated
//! rename first requests a source stat that bypasses the metadata cache. A
//! strong, non-empty etag pins the source read. A content-cache-routed source
//! requires a non-empty etag of any strength or the rename fails before writing.
//! Roots that support conditional delete use the same pin for deletion. With a
//! pinned read and an unconditional delete, the race with a concurrent source
//! change is limited to the duration of the rename itself. Source changes can
//! return `PreconditionFailed` when a pinned copy or source read opens.
//! Outside the content-cache route, a native copy receives only the caller's
//! `if_source`. If an unpinned native copy transfers an intermediate version
//! and the source regains its original etag before deletion, the pinned delete
//! can succeed. Callers may retry the rename after checking its reported outcome.
//!
//! An emulated conditional `copy` validates `if_source` while reading the
//! source, but cannot hold that source version through the destination write.
//! A concurrent source change can therefore leave the destination containing
//! the bytes read before the change; the emulated path is not source-atomic
//! like a native conditional copy.
//!
//! ## Destination write slot
//!
//! The fallback selects the destination slot **before** reading the source:
//!
//! - A `write_stream`-capable destination root receives the body on
//!   `write_stream`, chunk by chunk — a `ReadResult::Stream` source is bridged
//!   async→sync through a bounded channel drained by a spawned task
//!   ([`body_stream_from_read_stream`]) and a `LocalDelegate` source is
//!   streamed from its file, so neither is held whole. A source the layer
//!   below already materialized (`ReadResult::Bytes`) rides the write as a
//!   single chunk, so it remains subject to the buffered-transfer cap.
//! - A `write`-only destination root uses the buffered path:
//!   `Body::Bytes` needs the whole object in host memory. When neither slot
//!   resolves, `write` is attempted and the backend's own typed error
//!   surfaces, per the capability self-gate contract.
//!
//! Preconditions and the caller's request extensions ride both slots.
//!
//! ## Buffered-transfer memory cap
//!
//! Because a `write`-only destination cannot stream, the buffered path is the
//! one slot whose host memory scales with object size (~object-size resident
//! per transfer; N concurrent transfers are N × object-size). The optional
//! [`MAX_BUFFERED_TRANSFER_BYTES`] `LayerConfig` key bounds it: a source larger
//! than the cap surfaces `ResourceExhausted` instead of OOMing the host,
//! refusing up front when the source's size is known (`ObjectInfo.size`) and
//! enforcing the running total chunk by chunk when it is not. The cap is
//! opt-in (absent → uncapped); genuinely streamed `write_stream` transfers
//! are bounded by chunk size × channel capacity regardless, while a source
//! already buffered by the backend remains subject to the cap.

use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt as _;

use ovstorage_plugin::content_cache::reqwest::parallel;

use super::config_u64;
use crate::layers::{COPY_RENAME_FALLBACK_KIND, descriptor};
use crate::*;

/// [`LayerConfig`] key bounding host memory for a buffered transfer
/// to a `write`-only destination. A non-negative integer byte cap;
/// absent (the default) leaves buffered transfers uncapped. Streamed transfers
/// to `write_stream`-capable destinations are bounded by chunk size × channel
/// capacity regardless. A source the backend has already materialized as
/// [`ReadResult::Bytes`] is still subject to this cap, because the whole object
/// is already resident before the destination slot sees it.
pub const MAX_BUFFERED_TRANSFER_BYTES: &str = "max_buffered_transfer_bytes";

// ---------------------------------------------------------------------------
// CopyRenameFallbackWrapper
// ---------------------------------------------------------------------------

/// [`WrapperFactory`] for the `copy_rename_fallback` wrapper kind
/// ([`COPY_RENAME_FALLBACK_KIND`]).
pub struct CopyRenameFallbackWrapperFactory;

#[async_trait]
impl WrapperFactory for CopyRenameFallbackWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = descriptor(COPY_RENAME_FALLBACK_KIND, LayerType::Wrapper, false);
        descriptor.config_schema.push(config_field(
            MAX_BUFFERED_TRANSFER_BYTES,
            "Max buffered transfer bytes",
            ConfigFieldKind::Integer,
            "Byte cap on a copy or rename this layer buffers in host memory; a larger \
             transfer fails with ResourceExhausted (default uncapped)",
        ));
        descriptor
            .config_schema
            .extend(ovstorage_plugin::content_cache::config_fields());
        // The source reads this layer follows itself split as the redirect
        // follower's do, under this layer's own settings and per-origin limit.
        descriptor.config_schema.extend(parallel::config_fields());
        descriptor
    }

    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let max_buffered_bytes = match config.get(MAX_BUFFERED_TRANSFER_BYTES) {
            Some(value) => Some(config_u64(value, MAX_BUFFERED_TRANSFER_BYTES)?),
            None => None,
        };
        let cache = ovstorage_plugin::content_cache::ContentCache::from_config(config)?;
        let parallel = parallel::ParallelReadConfig::from_config(config)?;
        Ok(Arc::new(CopyRenameFallbackWrapper {
            name: name.to_string(),
            descriptor: self.descriptor(),
            inner,
            max_buffered_bytes,
            cache_configured: cache.is_some(),
            transport: ovstorage_plugin_http::RedirectTransport::with_parallel_reads(
                cache, parallel,
            )?,
        }))
    }
}

/// Handles `copy`/`rename` that the layer below declines, falling back to
/// read-source + write-destination — streamed chunk-by-chunk to a
/// `write_stream`-capable destination, buffered to a `write`-only one.
/// Operations the layer below performs itself delegate straight to inner.
struct CopyRenameFallbackWrapper {
    transport: ovstorage_plugin_http::RedirectTransport,
    cache_configured: bool,
    name: String,
    descriptor: LayerKindDescriptor,
    inner: LayerHandle,
    /// Optional cap on host memory for the buffered (`write`-only destination)
    /// fallback path. `None` leaves buffered transfers uncapped.
    max_buffered_bytes: Option<u64>,
}

/// The refusal for an emulated `copy`/`rename` whose endpoints name one
/// object. The emulation reads the source and writes the destination, so in
/// place it races its own read against the destination write — and for
/// `rename` the trailing delete then removes the only copy.
fn same_object_error(op: &str) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("{op} source and destination resolve to the same object"),
    )
    .with_next_action(
        "Name a different destination. This layer emulates the operation as \
         read-then-write, which cannot be performed in place.",
    )
}

/// Normalize a precondition failure detected on the fabricated source read.
///
/// The read carries the caller's `if_source` as `ReadOptions::if_match`.
/// In-tree readers report `PreconditionFailed` when they refuse that
/// precondition at open. This remap normalizes a layer that still reports
/// `ObjectModified` before any byte has moved, keeping the emulated copy's
/// caller-precondition failure consistent with the native path.
///
/// Only when the caller supplied `if_source`, and only until the transfer has
/// moved a byte. `ObjectModified` also arises for reasons that are not a
/// caller precondition at all — a backend-native identity token being
/// rejected, or the source changing partway through a transfer that had
/// already started — and those must keep their meaning.
///
/// "Has moved a byte" rather than "`read` has returned", because the SPI lets
/// a backend defer its `if_match` check to the first poll of a
/// `ReadResult::Stream`. Both are failures to open the transfer, and
/// [`CopyOptions::if_source`] splits on whether work had started, so drawing
/// the line at `read` returning would make the reported code depend on where
/// inside a backend the check sits. Callers therefore apply this to
/// `inner.read` and, on the buffered path, to a drain failure that precedes
/// the first chunk — never to one after it.
///
/// The streaming slot reaches only the first of those: its drain runs inside
/// the destination write, past any remap here, so a lazily-checking backend
/// that reports `ObjectModified` behind a streaming destination passes that
/// code through without normalization. Closing that gap needs a signal the
/// write slot does not carry. What the caller
/// finally sees there is whatever the destination backend does with a
/// body-stream error; every in-tree backend propagates it verbatim, but the
/// SPI does not require that.
///
/// Only the code changes. The typed [`ErrorContext::Identity`] payload and the
/// recovery hint carry across untouched — `new_etag` is precisely what a
/// caller retrying a conditional copy needs, and the native path reports
/// `PreconditionFailed` carrying it, so dropping it here would reintroduce the
/// native/emulated divergence this remap exists to close.
fn as_pre_write_precondition(error: Error, had_if_source: bool) -> Error {
    if !had_if_source || error.code() != ErrorCode::ObjectModified {
        return error;
    }
    let mut remapped = Error::new(ErrorCode::PreconditionFailed, error.message().to_string());
    if let Some(context) = error.context() {
        remapped = remapped.with_context(context.clone());
    }
    if let Some(next_action) = error.next_action() {
        remapped = remapped.with_next_action(next_action.to_string());
    }
    remapped
}

/// Whether `source` and `destination` may name the same object, in which
/// case emulating the operation would copy the object onto itself and then
/// delete it.
///
/// The addresses are compared as they arrive, which is correct **only because
/// this layer composes below every address-rewriting layer** — see the
/// composition requirement in the module docs. There is no address-resolution
/// slot in the SPI, so a rewriting layer placed *below* this one could still
/// collapse two distinct addresses onto one object after the check has run.
///
/// Two addresses whose paths decode to the same bytes are also treated as one
/// object. On http(s) the canonical form keeps `a%2Bb` and `a+b` apart, but a
/// backend serving such a root may decode both onto the key `a+b`. Refusing a
/// rename between two objects an origin does tell apart is an error the caller
/// sees; emulating one between two spellings of a key loses the object.
fn names_same_object(source: &Url, destination: &Url) -> bool {
    source == destination
        || (source.scheme() == destination.scheme()
            && source.host() == destination.host()
            && source.port() == destination.port()
            && source.query() == destination.query()
            && address::key(source) == address::key(destination))
}

/// Raise the **availability** bits this wrapper makes true, leaving mechanism
/// (`supports_server_side_*`) and guarantee (`supports_atomic_rename`) as the
/// layer below reported them — except on a root that reports the operation
/// unavailable, where emulation is certain and the mechanism and guarantee
/// bits describe a native path that will never run. See the comment in the
/// body.
///
/// The single source of truth for "what can this wrapper serve?", so the
/// advertisement and the executable path cannot drift: `copy` is always
/// servable, and `rename` additionally needs the source root to delete,
/// because the emulation is a copy followed by a delete of the source.
fn raise_availability(caps: &mut Capabilities) {
    // A root that reports no rename of its own is never asked, so every
    // rename against it is emulated — copy-then-delete, which is not atomic.
    // Clearing the guarantee here is not the per-request over-reach of
    // clearing it whenever this wrapper is merely composed: emulation is
    // certain for this root, so `true` would be a promise the stack cannot
    // keep for any call.
    //
    // Where the root does rename, the bit is left alone. Whether a
    // *particular* request degrades is decided per request — a backend can
    // rename most objects natively and decline the one carrying a
    // precondition it cannot express — and a per-root bit cannot express
    // that. Those callers get the emulation event instead.
    if !caps.supports_rename {
        caps.supports_atomic_rename = false;
        caps.supports_server_side_rename = false;
    }
    if !caps.supports_copy {
        caps.supports_server_side_copy = false;
    }
    caps.supports_copy = true;
    caps.supports_rename = caps.supports_rename || emulated_rename_available(caps);
}

fn raise_all(mut roots: Vec<RootInfo>) -> Vec<RootInfo> {
    for root in &mut roots {
        raise_availability(&mut root.capabilities);
    }
    roots
}

/// Whether an emulated `rename` can complete against a root with `caps`.
///
/// The emulation is a copy followed by a delete of the source, so it needs
/// `delete` and nothing else. [`raise_availability`] publishes
/// `supports_rename || emulated_rename_available(..)`, so the advertisement is
/// derived from this rather than restating it — a root can be advertised
/// because inner renames natively *or* because this wrapper can emulate.
fn emulated_rename_available(caps: &Capabilities) -> bool {
    caps.supports_delete
}

fn emulated_conditional_rename_available(caps: &Capabilities) -> bool {
    caps.supports_delete && caps.supports_if_match_delete
}

fn fresh_source_stat(address: Url, extensions: &Extensions) -> Request<StatRequest> {
    let mut extensions = extensions.clone();
    extensions.insert(ovstorage_layer::ext::FRESH_STAT, Vec::new());
    Request {
        extensions,
        input: StatRequest {
            address,
            options: StatOptions::default(),
        },
    }
}

/// The wrapper's fallback-read `Request` for `address`: a full-object read
/// (no range) carrying the caller's `if_source` precondition and request
/// extensions. `max_bytes` bounds the read on the buffered (`write`-only
/// destination) path so a cooperative backend caps its own buffered
/// read; the streamed path passes `None`.
fn source_read_request(
    address: Url,
    if_match: Option<String>,
    extensions: Extensions,
    max_bytes: Option<u64>,
) -> Request<ReadRequest> {
    Request {
        extensions,
        input: ReadRequest {
            address,
            options: ReadOptions {
                if_match,
                range: None,
                max_bytes,
            },
        },
    }
}

enum BufferedBy {
    Destination,
    Source,
}

/// The typed error surfaced when an emulated transfer would exceed the
/// configured whole-object residency cap. `size` is the source's known size
/// when available.
fn buffered_transfer_cap_error(cap: u64, size: Option<u64>, buffered_by: BufferedBy) -> Error {
    let (detail, next_action) = match buffered_by {
        BufferedBy::Destination => {
            let detail = match size {
                Some(size) => format!(
                    "transfer source is {size} bytes, over the \
                     {cap}-byte buffered-transfer cap for this write-only destination"
                ),
                None => format!(
                    "transfer exceeded the {cap}-byte buffered-transfer \
                     cap for this write-only destination"
                ),
            };
            (
                detail,
                "Use a destination backend that supports write_stream, raise the \
                 copy_rename_fallback `max_buffered_transfer_bytes` cap, or \
                 transfer a smaller object.",
            )
        }
        BufferedBy::Source => {
            let detail = match size {
                Some(size) => format!(
                    "transfer source is {size} bytes, over the \
                     {cap}-byte buffered-transfer cap after the source read \
                     materialized it in host memory"
                ),
                None => format!(
                    "transfer exceeded the {cap}-byte buffered-transfer \
                     cap after the source read materialized it in host memory"
                ),
            };
            (
                detail,
                "Use a source backend that returns a stream or local delegate, \
                 raise the copy_rename_fallback `max_buffered_transfer_bytes` \
                 cap, or transfer a smaller object.",
            )
        }
    };
    Error::new(ErrorCode::ResourceExhausted, detail).with_next_action(next_action)
}

/// Error if `resident` exceeds `max_bytes` — the running-total guard the
/// buffered path applies as it fills, so at most the cap is ever resident.
fn ensure_within_cap(resident: u64, max_bytes: Option<u64>, buffered_by: BufferedBy) -> Result<()> {
    match max_bytes {
        Some(cap) if resident > cap => Err(buffered_transfer_cap_error(cap, None, buffered_by)),
        _ => Ok(()),
    }
}

/// Refuse a buffered transfer up front when the source's size is KNOWN and over
/// cap — so a too-large object never begins buffering (the size rides the read's
/// `ObjectInfo.size`).
fn refuse_known_size_over_cap(
    size: Option<u64>,
    max_bytes: Option<u64>,
    buffered_by: BufferedBy,
) -> Result<()> {
    match (max_bytes, size) {
        (Some(cap), Some(size)) if size > cap => {
            Err(buffered_transfer_cap_error(cap, Some(size), buffered_by))
        }
        _ => Ok(()),
    }
}

fn metadata_key_is_reserved(key: &str) -> bool {
    // `MESSAGE_METADATA_KEY` is portable caller metadata rather than part of
    // the reserved attribution namespace. It still is not carried from the
    // source object because it is the prior operation's annotation; the
    // destination write carries the current `WriteOptions::message`.
    is_reserved_metadata_key(key) || key.eq_ignore_ascii_case(MESSAGE_METADATA_KEY)
}

fn metadata_key_is_portable(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn carried_user_metadata(info: &ObjectInfo) -> Option<UserMetadata> {
    let metadata = info.user_metadata.as_ref()?;
    let carried: UserMetadata = metadata
        .iter()
        .filter(|(key, _)| {
            let keep = !metadata_key_is_reserved(key) && metadata_key_is_portable(key);
            if !keep && !metadata_key_is_reserved(key) {
                tracing::debug!(
                    key,
                    "copy_rename_fallback: dropping non-portable source metadata key"
                );
            }
            keep
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    (!carried.is_empty()).then_some(carried)
}

fn source_identity_changed(read_info: &ObjectInfo, stat_info: &ObjectInfo) -> bool {
    let read_etag = read_info.etag.as_deref();
    let stat_etag = stat_info.etag.as_deref();
    if matches!((read_etag, stat_etag), (Some(read), Some(stat)) if read != stat) {
        return true;
    }
    let read_version = read_info.version.as_deref();
    let stat_version = stat_info.version.as_deref();
    matches!((read_version, stat_version), (Some(read), Some(stat)) if read != stat)
}

fn source_metadata_identity_error(stat_info: &ObjectInfo) -> Error {
    let mut error = Error::new(
        ErrorCode::ObjectModified,
        "source identity changed while fetching metadata for an emulated transfer",
    );
    if let Some(etag) = stat_info.etag.as_ref() {
        error = error.with_context(ErrorContext::Identity {
            new_etag: Some(etag.clone()),
        });
    }
    error.with_next_action("Re-read the source and retry the transfer.")
}

fn transfer_cancelled_error() -> Error {
    Error::new(ErrorCode::Cancelled, "transfer cancelled")
}

async fn await_transfer_or_cancel<F, T>(future: F, cancel: Option<&CancellationToken>) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match cancel {
        Some(token) => {
            tokio::select! {
                _ = token.cancelled() => Err(transfer_cancelled_error()),
                result = future => result,
            }
        }
        None => future.await,
    }
}

async fn next_read_chunk_or_cancel(
    stream: &mut ReadStream,
    cancel: Option<&CancellationToken>,
) -> Result<Option<Vec<u8>>> {
    match cancel {
        Some(token) => {
            tokio::select! {
                _ = token.cancelled() => Err(transfer_cancelled_error()),
                next = stream.next() => next.map(|chunk| chunk.map(|bytes| bytes.to_vec())).transpose(),
            }
        }
        None => stream
            .next()
            .await
            .map(|chunk| chunk.map(|bytes| bytes.to_vec()))
            .transpose(),
    }
}

fn redirect_batch_needs_user_bytes(batch: &WriteRedirectBatch) -> bool {
    batch
        .redirects
        .iter()
        .any(|redirect| matches!(redirect.body_source, RedirectBodySource::UserBytes { .. }))
}

impl CopyRenameFallbackWrapper {
    async fn carried_user_metadata_for_read(
        &self,
        source: &Url,
        read_info: &ObjectInfo,
        carry_metadata: bool,
        extensions: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<Option<UserMetadata>> {
        if !carry_metadata {
            return Ok(None);
        }
        if read_info.user_metadata.is_some() {
            return Ok(carried_user_metadata(read_info));
        }
        let stat_info = match self
            .inner
            .stat(
                Request {
                    extensions: extensions.clone(),
                    input: StatRequest {
                        address: source.clone(),
                        options: StatOptions {
                            fields: InfoFields::USER_METADATA
                                | InfoFields::ETAG
                                | InfoFields::VERSION,
                            ..StatOptions::default()
                        },
                    },
                },
                cancel,
            )
            .await
        {
            Ok(info) => info,
            Err(error) => {
                tracing::debug!(
                    address = %RedactedUrl(source),
                    code = ?error.code(),
                    "copy_rename_fallback: skipping best-effort source metadata carry"
                );
                return Ok(None);
            }
        };
        if source_identity_changed(read_info, &stat_info) {
            return Err(source_metadata_identity_error(&stat_info));
        }
        Ok(carried_user_metadata(&stat_info))
    }

    fn read_redirect_mint(
        &self,
        address: Url,
        if_match: Option<String>,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
        max_bytes: Option<u64>,
    ) -> ovstorage_plugin_http::RedirectMint {
        let inner = self.inner.clone();
        Arc::new(move || {
            let inner = inner.clone();
            let address = address.clone();
            let if_match = if_match.clone();
            let extensions = extensions.clone();
            let cancel = cancel.clone();
            Box::pin(async move {
                let request = source_read_request(address, if_match, extensions, max_bytes);
                match inner.read(request, cancel).await? {
                    ReadResult::Redirect(redirect) => Ok(redirect),
                    _ => Err(Error::new(
                        ErrorCode::Unsupported,
                        "refreshed source read did not return a redirect",
                    )),
                }
            })
        })
    }

    async fn follow_source_redirect(
        &self,
        address: Url,
        redirect: ReadRedirect,
        if_match: Option<String>,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
        max_bytes: Option<u64>,
    ) -> Result<ovstorage_plugin_http::StreamedReadRedirect> {
        let transport = self
            .transport
            .for_source(self.inner.as_ref(), &address, &extensions, cancel.clone())
            .await?;
        let had_if_source = if_match.is_some();
        let pin = if_match.clone();
        let mint = self.read_redirect_mint(
            address.clone(),
            if_match,
            extensions,
            cancel.clone(),
            max_bytes,
        );
        let retry = ovstorage_retry::RetryConfig::default();
        let follow = ovstorage_plugin_http::follow_read_redirect_streaming_with_transport(
            &transport,
            address,
            &redirect,
            pin.as_deref(),
            None,
            &retry,
            Some(mint),
        );
        await_transfer_or_cancel(follow, cancel.as_ref())
            .await
            .map_err(|error| as_pre_write_precondition(error, had_if_source))
    }

    async fn source_bytes_for_redirect(
        &self,
        source: Url,
        if_source: Option<String>,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<Vec<u8>>> {
        let (body, _) = self
            .read_to_bytes(
                source,
                if_source,
                extensions,
                cancel,
                self.max_buffered_bytes,
                false,
            )
            .await?;
        Ok(Arc::new(body))
    }

    /// Best-effort abandonment of an outstanding redirect batch: an empty
    /// result set tells the backend to release any server-side state the
    /// batch initialized. Failures are ignored; the transfer error already
    /// in flight is what the caller sees.
    async fn abandon_redirect_batch(
        &self,
        destination: &Url,
        extensions: &Extensions,
        batch: &WriteRedirectBatch,
    ) {
        if batch.redirects.is_empty() {
            return;
        }
        let cleanup_request = Request {
            extensions: extensions.clone(),
            input: ContinueWriteRequest {
                address: destination.clone(),
                redirects: batch.clone(),
                results: RedirectResultBatch {
                    results: Vec::new(),
                },
            },
        };
        let _ = self.inner.continue_write(cleanup_request, None).await;
    }

    /// Drive a redirected destination copy to completion. Source bytes are
    /// fetched the first time any round (initial or continuation) asks for
    /// `UserBytes` and reused for later rounds, so a multipart-shaped redirect
    /// whose first round carries no body still gets the source in the round
    /// that needs it.
    async fn drive_rename_copy_redirects(
        &self,
        destination: Url,
        source: Url,
        if_source: Option<String>,
        extensions: Extensions,
        mut batch: WriteRedirectBatch,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let retry = ovstorage_retry::RetryConfig::default();
        let mut body: Option<Arc<Vec<u8>>> = None;
        loop {
            let redirect_body = if redirect_batch_needs_user_bytes(&batch) {
                let bytes = match body.as_ref() {
                    Some(bytes) => Arc::clone(bytes),
                    None => {
                        let fetched = self
                            .source_bytes_for_redirect(
                                source.clone(),
                                if_source.clone(),
                                extensions.clone(),
                                cancel.clone(),
                            )
                            .await;
                        let bytes = match fetched {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                // The batch is outstanding, so the backend may
                                // hold initialized state for this destination.
                                self.abandon_redirect_batch(&destination, &extensions, &batch)
                                    .await;
                                return Err(error);
                            }
                        };
                        body = Some(Arc::clone(&bytes));
                        bytes
                    }
                };
                ovstorage_plugin_http::WriteBody::Buffered(bytes)
            } else {
                ovstorage_plugin_http::WriteBody::Buffered(Arc::new(Vec::new()))
            };
            let follow = ovstorage_plugin_http::follow_write_redirects_with_transport(
                &self.transport,
                redirect_body,
                &batch,
                &retry,
            );
            let results = match await_transfer_or_cancel(follow, cancel.as_ref()).await {
                Ok(results) => results,
                Err(error) => {
                    if error.code() == ErrorCode::Cancelled || error.code().retryable() {
                        self.abandon_redirect_batch(&destination, &extensions, &batch)
                            .await;
                    }
                    return Err(error);
                }
            };
            let continue_request = Request {
                extensions: extensions.clone(),
                input: ContinueWriteRequest {
                    address: destination.clone(),
                    redirects: batch,
                    results,
                },
            };
            match self
                .inner
                .continue_write(continue_request, cancel.clone())
                .await?
            {
                WriteStep::Done(mut result) => {
                    result.info.address = destination;
                    return Ok(result);
                }
                WriteStep::Redirects(next_batch) => batch = next_batch,
            }
        }
    }

    /// Read `address` fully into memory — the `write`-only destination path
    /// (`Body::Bytes` needs the whole object). A redirected source is fetched
    /// with the same bounded streaming follower the redirect layer uses, then
    /// drained through this helper's cap checks.
    ///
    /// `max_bytes` bounds host memory: the source's known size (from the
    /// read's `ObjectInfo.size`) refuses an over-cap transfer up front — never
    /// beginning to buffer — and, when the size is unknown, the running total is
    /// checked chunk by chunk so at most the cap is ever resident. Either way an
    /// over-cap transfer surfaces [`buffered_transfer_cap_error`]
    /// (`ResourceExhausted`) instead of OOMing the host.
    async fn read_to_bytes(
        &self,
        address: Url,
        if_match: Option<String>,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
        max_bytes: Option<u64>,
        carry_metadata: bool,
    ) -> Result<(Vec<u8>, Option<UserMetadata>)> {
        let had_if_source = if_match.is_some();
        let source_for_metadata = address.clone();
        let address_for_redirect = address.clone();
        let if_match_for_redirect = if_match.clone();
        let extensions_for_redirect = extensions.clone();
        let cancel_for_redirect = cancel.clone();
        let extensions_for_metadata = extensions.clone();
        let cancel_for_metadata = cancel.clone();
        let request = source_read_request(address, if_match, extensions, max_bytes);
        // Normalization of a layer's `ObjectModified` refusal reaches until
        // the first chunk arrives, not just until `read` returns: the SPI
        // lets a backend defer its `if_match` check to
        // the first poll of a `ReadResult::Stream`, and a mismatch reported
        // there has still moved nothing. What it must not reach is a failure
        // *after* bytes have flowed, which is a source moving under a started
        // transfer and stays `ObjectModified`.
        let result = self
            .inner
            .read(request, cancel.clone())
            .await
            .map_err(|error| as_pre_write_precondition(error, had_if_source))?;
        match result {
            ReadResult::Bytes { bytes, info } => {
                ensure_within_cap(bytes.len() as u64, max_bytes, BufferedBy::Destination)?;
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((bytes, metadata))
            }
            ReadResult::Stream { mut stream, info } => {
                // Refuse up front when the source's size is known and over cap —
                // never begin buffering a too-large object.
                refuse_known_size_over_cap(info.size, max_bytes, BufferedBy::Destination)?;
                let mut out = Vec::new();
                let mut moved_bytes = false;
                loop {
                    let chunk = match next_read_chunk_or_cancel(&mut stream, cancel.as_ref()).await
                    {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => break,
                        Err(error) => {
                            return Err(as_pre_write_precondition(
                                error,
                                had_if_source && !moved_bytes,
                            ));
                        }
                    };
                    // A failure before the first chunk is still a failure to
                    // open: nothing has moved, so a caller precondition that
                    // the backend checked lazily reports like an eager one.
                    // Only a non-empty chunk counts as movement. `ReadStream`
                    // carries no non-empty invariant, so a backend may yield
                    // `Bytes::new()` before reporting a lazily-checked
                    // precondition — after which nothing has moved and the
                    // failure is still one to open.
                    moved_bytes = moved_bytes || !chunk.is_empty();
                    ensure_within_cap(
                        (out.len() as u64).saturating_add(chunk.len() as u64),
                        max_bytes,
                        BufferedBy::Destination,
                    )?;
                    out.extend_from_slice(&chunk);
                }
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((out, metadata))
            }
            ReadResult::LocalDelegate(local) => {
                let mut file = tokio::fs::File::open(&local.path)
                    .await
                    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?;
                let mut bytes = Vec::new();
                let mut chunk = vec![0; 64 * 1024];
                use tokio::io::AsyncReadExt as _;
                loop {
                    let count = file
                        .read(&mut chunk)
                        .await
                        .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?;
                    if count == 0 {
                        break;
                    }
                    ensure_within_cap(
                        (bytes.len() as u64).saturating_add(count as u64),
                        max_bytes,
                        BufferedBy::Destination,
                    )?;
                    bytes.extend_from_slice(&chunk[..count]);
                }
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &local.info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((bytes, metadata))
            }
            ReadResult::Redirect(redirect) => {
                let streamed = self
                    .follow_source_redirect(
                        address_for_redirect,
                        redirect,
                        if_match_for_redirect,
                        extensions_for_redirect,
                        cancel_for_redirect,
                        max_bytes,
                    )
                    .await?;
                refuse_known_size_over_cap(
                    streamed.content_length.or(streamed.info.size),
                    max_bytes,
                    BufferedBy::Destination,
                )?;
                let mut out = Vec::new();
                let mut moved_bytes = false;
                let mut stream = streamed.stream;
                loop {
                    let chunk = match next_read_chunk_or_cancel(&mut stream, cancel.as_ref()).await
                    {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => break,
                        Err(error) => {
                            return Err(as_pre_write_precondition(
                                error,
                                had_if_source && !moved_bytes,
                            ));
                        }
                    };
                    moved_bytes = moved_bytes || !chunk.is_empty();
                    ensure_within_cap(
                        (out.len() as u64).saturating_add(chunk.len() as u64),
                        max_bytes,
                        BufferedBy::Destination,
                    )?;
                    out.extend_from_slice(&chunk);
                }
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &streamed.info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((out, metadata))
            }
        }
    }

    /// Read `address` as a chunked [`Body::Stream`] plus the source's size
    /// (the destination write's `size_hint`) — the `write_stream` destination
    /// path. Each `ReadResult` variant maps to its cheapest streaming shape.
    /// A redirected source is followed here and then bridged into the
    /// destination's sync [`BodyStream`] consumer.
    ///
    /// A source the backend already buffered (`ReadResult::Bytes`) occupies
    /// whole-object host memory here, as a single chunk, so it is checked
    /// against `max_bytes`. A local delegate streams from its file, so its
    /// object size does not determine host-memory residency; the other
    /// variants stream too.
    async fn read_to_body(
        &self,
        address: Url,
        if_match: Option<String>,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
        carry_metadata: bool,
    ) -> Result<(Body, Option<u64>, Option<UserMetadata>)> {
        let had_if_source = if_match.is_some();
        // The streamed path is bounded by chunk size × channel capacity
        // regardless of object size — no `max_bytes` cap.
        let source_for_metadata = address.clone();
        let address_for_redirect = address.clone();
        let if_match_for_redirect = if_match.clone();
        let extensions_for_redirect = extensions.clone();
        let cancel_for_redirect = cancel.clone();
        let extensions_for_metadata = extensions.clone();
        let cancel_for_metadata = cancel.clone();
        let request = source_read_request(address, if_match, extensions, None);
        // Normalize a layer's `ObjectModified` refusal while opening the read.
        // The drain happens later, inside the destination write, outside this
        // normalization; a source that moves then stays `ObjectModified`.
        let result = self
            .inner
            .read(request, cancel.clone())
            .await
            .map_err(|error| as_pre_write_precondition(error, had_if_source))?;
        match result {
            ReadResult::Bytes { bytes, info } => {
                ensure_within_cap(
                    bytes.len() as u64,
                    self.max_buffered_bytes,
                    BufferedBy::Source,
                )?;
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((
                    Body::Stream(BodyStream::from_iter(std::iter::once(Ok(bytes)))),
                    info.size,
                    metadata,
                ))
            }
            ReadResult::Stream { stream, info } => {
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((
                    Body::Stream(body_stream_from_read_stream(stream, cancel)),
                    info.size,
                    metadata,
                ))
            }
            ReadResult::LocalDelegate(local) => {
                let size = local.info.size;
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &local.info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                let stream = ovstorage_layer::body_stream_from_file(&local.path)?;
                // The delegate's guard pins the file against cache eviction
                // only while held — ride it on the iterator so the lease
                // outlives the last chunk.
                let guard = local.guard;
                let stream = BodyStream::from_iter(stream.inspect(move |_| {
                    let _ = &guard;
                }));
                Ok((Body::Stream(stream), size, metadata))
            }
            ReadResult::Redirect(redirect) => {
                let streamed = self
                    .follow_source_redirect(
                        address_for_redirect,
                        redirect,
                        if_match_for_redirect,
                        extensions_for_redirect,
                        cancel_for_redirect,
                        None,
                    )
                    .await?;
                let size = streamed.info.size;
                let metadata = self
                    .carried_user_metadata_for_read(
                        &source_for_metadata,
                        &streamed.info,
                        carry_metadata,
                        &extensions_for_metadata,
                        cancel_for_metadata,
                    )
                    .await?;
                Ok((
                    Body::Stream(body_stream_from_read_stream(streamed.stream, cancel)),
                    size,
                    metadata,
                ))
            }
        }
    }

    fn destination_accepts_user_metadata(&self, root: &RootInfo, extensions: &Extensions) -> bool {
        self.inner
            .list_kinds(extensions)
            .map(|kinds| {
                kinds
                    .into_iter()
                    .any(|kind| kind.kind == root.layer_kind && kind.supports_user_metadata)
            })
            .unwrap_or(false)
    }

    /// Record that this request degraded to emulation.
    ///
    /// Whether a given `copy`/`rename` runs natively or is emulated is a
    /// property of the **request**, not of the root: a backend can perform
    /// most renames server-side and decline the one that carries a
    /// precondition it cannot express. So `supports_server_side_*` and
    /// `supports_atomic_rename` stay accurate about the native path and cannot
    /// be lowered to describe this — lowering them would deny a capability that
    /// usually holds. This event is the only per-request signal, and the reason
    /// an operator sees egress or a non-atomic outcome where the capability
    /// bits promised neither.
    fn note_emulated(&self, op: &str, reason: &str, extensions: &Extensions) {
        if let Some(outcome) = extensions.get_local::<TransferOutcome>() {
            outcome.mark_emulated();
        }
        tracing::info!(
            layer = %self.name,
            op,
            reason,
            emulated = true,
            server_side = false,
            rename_atomic = false,
            "copy_rename_fallback: emulating through the host; this transfer is \
             not server-side and an emulated rename is not atomic",
        );
    }

    async fn copy_with_fallback(
        &self,
        request: Request<CopyRequest>,
        fallback_read_pin: Option<&str>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let extensions = request.extensions.clone();
        if let Some(outcome) = extensions.get_local::<TransferOutcome>() {
            outcome.mark_native();
        }
        let source = request.input.source.clone();
        let destination = request.input.destination.clone();
        let options = request.input.options.clone();
        // Ask inner whenever the root says a copy can be *attempted*. Gating on
        // `supports_server_side_copy` instead would skip the native path of a
        // backend that implements `copy` without the bytes staying on the
        // server — the availability-without-mechanism shape this vocabulary
        // exists to express — and emulate an operation it could have done
        // itself. Mechanism stays an optimization hint, never a dispatch gate.
        // When the caps cannot be resolved, attempt and fall back on
        // `Unsupported`.
        let attempt_inner = self
            .inner
            .root_info_for(&source, &extensions, cancel.clone())
            .await
            .map(|info| info.capabilities.supports_copy)
            .unwrap_or(true);
        if !attempt_inner {
            self.note_emulated("copy", "root reports copy unavailable", &extensions);
        }
        if attempt_inner {
            match self.inner.copy(request, cancel.clone()).await {
                Ok(step) => return Ok(step),
                // `Unsupported` means the layer below does not perform this
                // operation — because the roots differ, because the backend has
                // no copy, or because it declines the request's preconditions.
                // All of those are cases the fallback can serve, carrying the
                // caller's `if_source`/`if_dest` onto the read and the write.
                // Any other error stands.
                Err(error) if error.code() == ErrorCode::Unsupported => {
                    self.note_emulated("copy", "inner declined with Unsupported", &extensions);
                }
                Err(error) => return Err(error),
            }
        }
        // The emulation reads the source and writes the destination; in place
        // that races the read against the destination write, and a
        // non-atomic write slot can commit a truncated object. Guard here
        // rather than before delegating, so a backend that performs the
        // in-place copy natively still gets the chance.
        if names_same_object(&source, &destination) {
            return Err(same_object_error("copy"));
        }
        // Carry the caller's request context onto the fabricated read+write
        // (matching the sibling wrappers — no empty-extension drop).
        let mut result = self
            .transfer_fallback(
                source,
                destination.clone(),
                options
                    .if_source
                    .or_else(|| fallback_read_pin.map(str::to_owned)),
                WriteOptions {
                    if_dest: options.if_dest,
                    message: options.message,
                    ..WriteOptions::default()
                },
                extensions,
                cancel,
            )
            .await?;
        result.info.address = destination;
        Ok(WriteStep::Done(result))
    }

    /// Read `source` and write it to `destination` on the slot the
    /// destination root advertises, selecting the slot
    /// **before** reading so the read can keep its streaming shape:
    /// `write_stream` chunk-by-chunk when the root supports it, the buffered
    /// `write` otherwise (`Body::Bytes` needs the full object; when neither
    /// slot resolves, `write` surfaces the backend's own typed error, per
    /// the capability self-gate contract). Preconditions and the caller's
    /// request extensions ride both slots.
    async fn transfer_fallback(
        &self,
        source: Url,
        destination: Url,
        if_source: Option<String>,
        options: WriteOptions,
        extensions: Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        // The probe carries the caller's extensions: `root_info_for` is
        // context-sensitive by contract, and an anonymous probe against a
        // credential-gated destination answers `NoRoute`/`AuthRequired`, which
        // `unwrap_or` would silently read as "cannot stream".
        //
        // Slot choice is streaming-first, decided by `supports_write_stream`
        // alone. It is tempting to divert a *conditional* destination to the
        // buffered slot, on the theory that the buffered slot is the one that
        // enforces preconditions — the in-tree OpenDAL fs/webdav profiles are
        // that shape, their `write_stream` refusing an `IfDestExists::Fail`
        // that `write` honours via `if_none_match`. But the capability bits
        // are per-root, not per-slot, and every other in-tree backend enforces
        // `if_dest` on `write_stream` too. Diverting on a per-root bit would
        // therefore buffer the whole object on backends that stream it
        // perfectly well, and the buffered path is the one whose host memory
        // scales with object size.
        //
        // An unresolvable probe selects the STREAMING slot, not the buffered
        // one. Both are guesses, but the buffered guess is the one that
        // materializes the whole object in host memory, uncapped by default —
        // so a transient `NoRoute`/`AuthRequired`/`Transient` on the probe
        // must not be what decides to buffer a multi-gigabyte source. If the
        // destination truly has no streaming slot, its own typed error
        // surfaces, per the capability self-gate contract.
        let destination_root = self
            .inner
            .root_info_for(&destination, &extensions, cancel.clone())
            .await
            .ok();
        let stream_capable = destination_root
            .as_ref()
            .map(|info| info.capabilities.supports_write_stream)
            .unwrap_or(true);
        let carry_metadata = destination_root
            .as_ref()
            .map(|root| self.destination_accepts_user_metadata(root, &extensions))
            .unwrap_or(false);
        if !stream_capable {
            let (bytes, user_metadata) = self
                .read_to_bytes(
                    source,
                    if_source,
                    extensions.clone(),
                    cancel.clone(),
                    self.max_buffered_bytes,
                    carry_metadata,
                )
                .await?;
            let request = Request {
                extensions,
                input: WriteRequest {
                    address: destination,
                    body: Body::Bytes(bytes),
                    options: WriteOptions {
                        user_metadata,
                        ..options
                    },
                },
            };
            return self.inner.write(request, cancel).await;
        }
        let (body, size_hint, user_metadata) = self
            .read_to_body(
                source,
                if_source,
                extensions.clone(),
                cancel.clone(),
                carry_metadata,
            )
            .await?;
        let request = Request {
            extensions,
            input: WriteRequest {
                address: destination,
                body,
                // The stream carries no length; the source's size lets the
                // backend pick its upload strategy up front.
                options: WriteOptions {
                    size_hint,
                    user_metadata,
                    ..options
                },
            },
        };
        self.inner.write_stream(request, cancel).await
    }
}

/// Capacity of the async→sync bridge channel in
/// [`body_stream_from_read_stream`]: peak in-flight memory is
/// Approximately chunk size times capacity (the FFI codec uses the same bound).
const BRIDGE_CHANNEL_CAPACITY: usize = 16;

/// One item on the async→sync bridge. The explicit `End` marker lets the
/// consumer distinguish a clean end-of-stream from the drain task dying
/// (runtime shutdown, panic) — a bare channel-close would otherwise read as
/// EOF and silently commit a truncated destination object.
enum BridgeItem {
    Chunk(Vec<u8>),
    End,
    Failed(Error),
}

/// Bridge an async [`ReadStream`] into the sync-pull [`BodyStream`] chunk by
/// chunk: a bounded channel drained by a spawned task, so a slow destination
/// backpressures the source read instead of buffering it. A source error
/// mid-stream propagates as the next chunk's error, and `cancel` aborts the
/// drain with `ErrorCode::Cancelled` — either way the destination write
/// fails rather than committing a truncated object. Dropping the
/// [`BodyStream`] (consumer gone) closes the channel and ends the drain
/// task immediately — the producer selects on `tx.closed()`, so it releases
/// the source stream even while parked on a stalled source, rather than
/// leaking until its next send.
///
/// The returned [`BodyStream`] pulls with `recv_blocking` and MUST be
/// drained on a blocking thread (the standard `BodyStream` consumer
/// contract — see the `redirect.rs` write-probe notes): draining it on a
/// runtime worker parks that worker while the spawned drain task still
/// needs the runtime to make progress, which deadlocks a current-thread
/// runtime outright.
fn body_stream_from_read_stream(
    stream: ReadStream,
    cancel: Option<CancellationToken>,
) -> BodyStream {
    use futures::StreamExt as _;
    let (tx, rx) = async_channel::bounded::<BridgeItem>(BRIDGE_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        let mut stream = stream;
        loop {
            let next = match &cancel {
                Some(token) => tokio::select! {
                    _ = token.cancelled() => {
                        let _ = tx
                            .send(BridgeItem::Failed(Error::new(
                                ErrorCode::Cancelled,
                                "transfer cancelled mid-stream",
                            )))
                            .await;
                        return;
                    }
                    // The consumer (the sync `BodyStream`) was dropped — the
                    // destination write rejected (or the transfer future was
                    // dropped with no cancel token) before draining. Terminate
                    // now, releasing the source stream/connection, instead of
                    // staying parked in `stream.next()` on a stalled source
                    // until the next `tx.send`.
                    _ = tx.closed() => return,
                    next = stream.next() => next,
                },
                // No cancel token: still observe consumer closure so a dropped
                // consumer terminates the producer immediately rather than
                // leaking the spawned task and source stream.
                None => tokio::select! {
                    _ = tx.closed() => return,
                    next = stream.next() => next,
                },
            };
            let item = match next {
                Some(Ok(bytes)) => BridgeItem::Chunk(bytes.to_vec()),
                Some(Err(error)) => BridgeItem::Failed(error),
                None => BridgeItem::End,
            };
            let last = !matches!(item, BridgeItem::Chunk(_));
            if tx.send(item).await.is_err() || last {
                return;
            }
        }
    });
    let mut finished = false;
    BodyStream::from_iter(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        match rx.recv_blocking() {
            Ok(BridgeItem::Chunk(chunk)) => Some(Ok(chunk)),
            Ok(BridgeItem::End) => {
                finished = true;
                None
            }
            Ok(BridgeItem::Failed(error)) => {
                finished = true;
                Some(Err(error))
            }
            Err(_) => {
                finished = true;
                Some(Err(Error::new(
                    ErrorCode::Internal,
                    "transfer source stream ended without an \
                     end-of-stream marker",
                )))
            }
        }
    }))
}

#[async_trait]
impl Layer for CopyRenameFallbackWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    /// Everything except `copy`/`rename`, root discovery, and streaming list
    /// pass-through delegates to `inner` via the trait defaults.
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        Some(
            self.inner_layer()?
                .root_info_for_cached(url, cx)?
                .map(|mut info| {
                    raise_availability(&mut info.capabilities);
                    info
                }),
        )
    }

    /// This wrapper does not inspect listings. Delegate the streaming slot
    /// directly so the trait's buffered compatibility default cannot turn an
    /// inner native stream back into a whole-prefix allocation.
    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        self.inner.list_stream(request, cancel).await
    }

    /// Raise the **availability** bits the fallback makes true. The mechanism
    /// bits (`supports_server_side_*`, `supports_atomic_rename`) keep
    /// describing the native path — an emulated transfer is not server-side
    /// and an emulated rename is not atomic, and a caller optimizing for those
    /// must still see the truth — except where the root reports the operation
    /// unavailable, in which case every such call is emulated and those bits
    /// are cleared rather than left promising a path that cannot run.
    ///
    /// `supports_copy` is unconditional — a `copy` naming this root can always
    /// be attempted, and the fallback serves it when the backend will not.
    /// `supports_rename` additionally needs the source root to support
    /// `delete`, because an emulated rename is a copy followed by a delete of
    /// the source.
    async fn root_info_for(
        &self,
        address: &Url,
        extensions: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let mut info = self
            .inner
            .root_info_for(address, extensions, cancel)
            .await?;
        raise_availability(&mut info.capabilities);
        Ok(info)
    }

    async fn list_address_roots(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        // Discovery must agree with the point lookup above, on the snapshot and
        // on every update. A UI that builds a root picker from this stream and
        // greys out `copy` on `false` would otherwise hide operations the stack
        // actually serves.
        let (mut snapshot, updates) = self.inner.list_address_roots(cx, cancel).await?;
        for root in &mut snapshot.roots {
            raise_availability(&mut root.capabilities);
        }
        let updates = updates.map(|stream| {
            let mapped: RootInfoUpdateStream = Box::pin(stream.map(|change| {
                change.map(|change| match change {
                    RootInfoChange::Snapshot(roots) => RootInfoChange::Snapshot(raise_all(roots)),
                    RootInfoChange::Added(roots) => RootInfoChange::Added(raise_all(roots)),
                    RootInfoChange::Removed(roots) => RootInfoChange::Removed(raise_all(roots)),
                    RootInfoChange::Updated(roots) => RootInfoChange::Updated(raise_all(roots)),
                })
            }));
            mapped
        });
        Ok((snapshot, updates))
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        self.copy_with_fallback(request, None, cancel).await
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let extensions = request.extensions.clone();
        if let Some(outcome) = extensions.get_local::<TransferOutcome>() {
            outcome.mark_native();
        }
        let source = request.input.source.clone();
        let destination = request.input.destination.clone();
        let options = request.input.options.clone();
        // See `copy`: gate on availability so a backend that renames via its
        // own copy-then-delete (GCS, Azure without a hierarchical namespace)
        // is still asked.
        let source_root_result = self
            .inner
            .root_info_for(&source, &extensions, cancel.clone())
            .await;
        let source_root = source_root_result.as_ref().ok();
        let attempt_inner = source_root
            .as_ref()
            .map(|info| info.capabilities.supports_rename)
            .unwrap_or(true);
        if !attempt_inner {
            self.note_emulated("rename", "root reports rename unavailable", &extensions);
        }
        if attempt_inner {
            match self.inner.rename(request, cancel.clone()).await {
                Ok(()) => return Ok(()),
                // See `copy`: `Unsupported` is the layer below declining to
                // perform the operation, whatever the reason, and the fallback
                // can serve every such case.
                Err(error) if error.code() == ErrorCode::Unsupported => {
                    self.note_emulated("rename", "inner declined with Unsupported", &extensions);
                }
                Err(error) => return Err(error),
            }
        }
        // The emulation is copy-then-delete, which destroys the object outright
        // when the two addresses are the same one: the copy writes it onto
        // itself and the delete then removes the only surviving copy. A native
        // rename has no such hazard, so this is checked only on the emulated
        // path. Refusing keeps the caller's error rather than inventing a
        // success for an operation that was declined.
        if names_same_object(&source, &destination) {
            return Err(same_object_error("rename"));
        }
        // The emulation ends in a delete of the source, so a source root that
        // cannot delete can never complete one. Refuse now, before the
        // destination write, rather than leaving a committed duplicate behind
        // a failure at the last step.
        let can_emulate_rename = source_root
            .as_ref()
            .map(|info| emulated_rename_available(&info.capabilities))
            .unwrap_or(true);
        if !can_emulate_rename {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "rename fallback requires delete on the source root",
            ));
        }
        if options.if_source.is_some() {
            source_root_result.as_ref().map_err(Clone::clone)?;
        }
        let can_emulate_conditional_rename = source_root
            .as_ref()
            .is_some_and(|info| emulated_conditional_rename_available(&info.capabilities));
        if options.if_source.is_some() && !can_emulate_conditional_rename {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "conditional rename fallback requires if_match delete on the source root",
            )
            .with_next_action(
                "Use a backend that advertises supports_if_match_delete for the \
                 source root, or retry without an if_source precondition.",
            ));
        }
        // A metadata cache below this wrapper can retain the validator for an
        // old cached body. Bypass it when choosing a pin for the copy and delete.
        let cache_routed_source = if self.cache_configured {
            let kinds = self.inner.list_kinds(&extensions)?;
            ovstorage_plugin::content_cache::source_is_cache_eligible(&kinds, &source_root_result)?
        } else {
            false
        };
        let source_validator = if let Some(pin) = &options.if_source {
            Some(pin.clone())
        } else {
            match self
                .inner
                .stat(
                    fresh_source_stat(source.clone(), &extensions),
                    cancel.clone(),
                )
                .await
            {
                Ok(info) => {
                    let etag = info.etag.filter(|etag| !etag.is_empty());
                    if cache_routed_source && etag.is_none() {
                        return Err(Error::new(
                            ErrorCode::Unsupported,
                            "cache-routed rename fallback requires a fresh source validator",
                        ));
                    }
                    etag.filter(|_| {
                        cache_routed_source || info.etag_strength == EtagStrength::Strong
                    })
                }
                Err(error) if !cache_routed_source && error.code() == ErrorCode::Unsupported => {
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let delete_validator = if can_emulate_conditional_rename {
            source_validator.clone()
        } else {
            // Backends without conditional delete still receive a pinned,
            // cache-bypassing read; their rename remains non-atomic.
            None
        };
        // Outside the content-cache route, a native copy reads the current
        // source itself. Preserve its ability to serve an unconditional copy
        // even when it cannot enforce an etag. Any host-side read still uses
        // the validator from the fresh stat.
        let copy = Request {
            extensions: extensions.clone(),
            input: CopyRequest {
                source: source.clone(),
                destination: destination.clone(),
                options: CopyOptions {
                    if_source: if cache_routed_source {
                        source_validator.clone()
                    } else {
                        options.if_source
                    },
                    if_dest: options.if_dest,
                    message: options.message,
                },
            },
        };
        match self
            .copy_with_fallback(copy, source_validator.as_deref(), cancel.clone())
            .await?
        {
            WriteStep::Done(_) => {}
            WriteStep::Redirects(batch) => {
                self.drive_rename_copy_redirects(
                    destination.clone(),
                    source.clone(),
                    source_validator,
                    extensions.clone(),
                    batch,
                    cancel.clone(),
                )
                .await?;
            }
        }
        let source_for_error = source.clone();
        let destination_for_error = destination;
        let delete = Request {
            extensions,
            input: DeleteRequest {
                address: source,
                options: DeleteOptions {
                    if_match: delete_validator,
                },
            },
        };
        // The destination is already committed. A failure here leaves the
        // object at BOTH addresses, and the wrapper deliberately stops rather
        // than finishing the job: re-checking the source and deleting it
        // unconditionally would synthesize a compare-and-swap out of
        // stat-then-delete, which CONFORMANCE.md forbids precisely because a
        // writer landing in that window has its content deleted without ever
        // being copied. Reporting the partial state is worse ergonomics and
        // strictly better than silently destroying a write.
        //
        // A failure here cannot surface as the inner code —
        // a bare `Unsupported` would be indistinguishable from the
        // nothing-happened refusal the caller gets when the fallback declines
        // up front. Backends exist that accept a conditional read but not a
        // conditional delete (Nucleus, OpenDAL), which reach exactly here.
        match self.inner.delete(delete, cancel.clone()).await {
            Ok(()) => Ok(()),
            // The source is already gone — that is the state a rename
            // produces, so the operation succeeded.
            Err(error) if error.code() == ErrorCode::NotFound => Ok(()),
            Err(error) => Err(Error::new(
                ErrorCode::CommitAmbiguous,
                format!(
                    "rename fallback wrote the destination {} but could not \
                     delete the source {}: {error}",
                    RedactedUrl(&destination_for_error),
                    RedactedUrl(&source_for_error)
                ),
            )
            .with_next_action(
                "The destination is committed. Whether the source was deleted \
                 is unknown — a delete can commit and still report failure if \
                 its response is lost. Inspect both addresses before deleting \
                 either one.",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn root_info_for_cached_advertises_emulated_copy() {
        let root = "https://assets.example.test/models/";
        let config = LayerConfig::from([("root_url".into(), ConfigValue::String(root.into()))]);
        let inner = ovstorage_plugin_http::HttpBackendLayerFactory::default()
            .create_backend("http", &config, None)
            .await
            .unwrap();
        let address = Url::parse(root).unwrap().join("a.usd").unwrap();
        let cx = Extensions::new();
        let native = inner.root_info_for_cached(&address, &cx).unwrap().unwrap();
        assert!(!native.capabilities.supports_copy);

        let wrapper = CopyRenameFallbackWrapperFactory
            .create_wrapper("fallback", &LayerConfig::new(), inner, None)
            .await
            .unwrap();
        let info = wrapper
            .root_info_for_cached(&address, &cx)
            .unwrap()
            .unwrap();
        assert!(info.capabilities.supports_copy);
        assert_eq!(
            info,
            wrapper.root_info_for(&address, &cx, None).await.unwrap()
        );
    }

    #[test]
    fn fresh_source_stat_scopes_cache_bypass_to_the_stat() {
        let address = Url::parse("mem:///source").unwrap();
        let mut extensions = Extensions::new();
        extensions.insert("caller", vec![1]);

        let stat = fresh_source_stat(address.clone(), &extensions);

        assert_eq!(stat.input.address, address);
        assert_eq!(stat.input.options, StatOptions::default());
        assert_eq!(stat.extensions.get("caller"), Some([1].as_slice()));
        assert_eq!(
            stat.extensions.get(ovstorage_layer::ext::FRESH_STAT),
            Some([].as_slice())
        );
        assert!(extensions.get(ovstorage_layer::ext::FRESH_STAT).is_none());
    }

    fn info(etag: Option<&str>, version: Option<&str>) -> ObjectInfo {
        ObjectInfo {
            address: Url::parse("mem:///obj").unwrap(),
            kind: ObjectKind::File,
            etag: etag.map(str::to_string),
            etag_strength: EtagStrength::Strong,
            version: version.map(str::to_string),
            size: Some(1),
            mtime: None,
            checksums: ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }

    #[test]
    fn source_identity_requires_comparable_validators() {
        assert!(
            !source_identity_changed(&info(None, None), &info(None, Some("v1"))),
            "a field populated by stat but absent from read is inconclusive"
        );
        assert!(
            !source_identity_changed(&info(None, Some("v1")), &info(None, None)),
            "a field populated by read but absent from stat is inconclusive"
        );
        assert!(
            !source_identity_changed(&info(Some("e1"), None), &info(Some("e1"), Some("v2"))),
            "matching etags are stable even when only stat carries a version"
        );
        assert!(
            source_identity_changed(&info(Some("e1"), None), &info(Some("e2"), None)),
            "different comparable etags prove a change"
        );
        assert!(
            source_identity_changed(&info(None, Some("v1")), &info(None, Some("v2"))),
            "different comparable versions prove a change when etag is absent"
        );
    }
}
