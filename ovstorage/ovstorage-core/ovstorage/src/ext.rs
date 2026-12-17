// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The [`LayerExt`] ergonomic extension trait.
//!
//! Every [`Layer`] (and therefore every [`Stack`](crate::Stack)) is dispatched
//! through typed `Request<..>` envelopes. Callers that want the friendlier
//! `Url` + options verbs use a blanket
//! `impl<L: Layer + ?Sized> LayerExt for L`. The semantics — the `max_bytes` cap, the
//! `read_bytes` buffering signal, the object→directory `stat` fallback, the
//! `create_directory`/`update_metadata` address re-stamp, and the `copy`
//! `WriteStep::Done` unwrap — are consistent across every Layer.
//!
//! Method names that collide with [`Layer`]'s typed primitives (`stat`,
//! `write`, `delete`, `copy`, `rename`, `materialize`, `update_metadata`,
//! `create_directory`, `delete_directory`, `list_connections`,
//! `list_address_roots`) call the underlying primitive via fully-qualified
//! `Layer::method(self, ..)` syntax so the ergonomic verb never recurses into
//! itself.

use crate::read_helpers::{
    cancel_read_stream, ensure_read_bytes_within_max_bytes, maybe_cap_read_stream,
    read_local_delegate_bytes,
};
use crate::wrappers::{READ_TO_BYTES_EXTENSION, buffer_read_stream};
use crate::{
    Body, Capabilities, Connection, CopyOptions, CopyRequest, CreateDirectoryOptions,
    CreateDirectoryRequest, DeleteDirectoryOptions, DeleteDirectoryRequest, DeleteOptions,
    DeleteRequest, EMPTY_LAYER_KIND, Error, ErrorCode, Extensions, Layer, LayerType, ListOptions,
    ListRequest, ListStream, LocalDelegate, ObjectInfo, ReadOptions, ReadRequest, ReadResult,
    ReadStream, RenameOptions, RenameRequest, Request, Result, RootInfo, StatOptions, StatRequest,
    StorageBackendKindDescriptor, UpdateMetadataOptions, UpdateMetadataRequest, Url, WriteOptions,
    WriteRequest, WriteResult, WriteStep, address, layer_kind_to_backend_descriptor,
    validate_update_metadata_options,
};
use ovstorage_layer::{CollectedListing, collect_list_stream, io_error, try_canonicalize};
use tokio_util::sync::CancellationToken;

/// Ergonomic `Url` + options verbs over any [`Layer`]/[`Stack`](crate::Stack).
///
/// See the module docs for the collision rule.
///
/// # Deliberate verb-name collision with [`Layer`]
///
/// Several verbs here (`stat`, `write`, `delete`, `copy`, `rename`,
/// `materialize`, `update_metadata`, `create_directory`, `delete_directory`,
/// `list_connections`, `list_address_roots`) intentionally share a name with
/// [`Layer`]'s typed `Request<..>` primitives. This is not an oversight: the
/// names provide the ergonomic spelling expected by Stack callers, such as
/// `stack.stat(url, opts, cancel)`.
///
/// The cost of that parity is that both traits are in scope at once, so the
/// bare method name is ambiguous. Wherever both a `Layer` and a `LayerExt`
/// verb of the same name could apply, disambiguate with fully-qualified
/// (UFCS) syntax:
///
/// - **Inside this trait's impl**, every collided body calls the underlying
///   primitive via `Layer::method(self, request, cancel)` so the ergonomic
///   verb never recurses into itself.
/// - **At mixed call sites** (e.g. the CLI's connection-lifecycle and
///   introspection helpers) pick the intended trait explicitly:
///   `LayerExt::stat(&*stack, url, opts, cancel)` for the ergonomic verb,
///   `Layer::stat(&*stack, request, cancel)` for the typed primitive.
///
/// The module deliberately is not re-exported at the crate root (see `lib.rs`)
/// to keep the collision opt-in per importer rather than crate-wide.
#[async_trait::async_trait]
pub trait LayerExt: Layer {
    /// # Errors
    ///
    /// The [`Layer::stat`] contract: [`ErrorCode::NoRoute`],
    /// [`ErrorCode::PermissionDenied`], [`ErrorCode::InvalidArgument`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`]. Because of the object→directory
    /// fallback, [`ErrorCode::NotFound`] means neither the object nor the
    /// directory spelling exists.
    async fn stat(
        &self,
        addr: Url,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo>;

    /// # Errors
    ///
    /// The [`Layer::read`] contract ([`ErrorCode::NotFound`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::PreconditionFailed`] for a stale caller precondition,
    /// [`ErrorCode::ObjectModified`] for a post-start change,
    /// [`ErrorCode::Unsupported`],
    /// [`ErrorCode::Cancelled`], [`ErrorCode::Transient`]), plus:
    ///
    /// - [`ErrorCode::ReadCapExceeded`] — the read exceeds `opts.max_bytes`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fires before or while a returned
    ///   local delegate is read off disk.
    /// - [`ErrorCode::NotFound`] / [`ErrorCode::PermissionDenied`] /
    ///   [`ErrorCode::Transient`] — reading a returned local delegate off
    ///   disk failed.
    /// - [`ErrorCode::Internal`] — the chain returned an unfollowed read
    ///   redirect (a mis-composed Stack).
    async fn read_bytes(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<(Vec<u8>, ObjectInfo)>;

    /// The `cancel` token supplied at open also governs the returned stream.
    /// If it fires while the stream is active, the next poll yields exactly one
    /// `Err` item with [`ErrorCode::Cancelled`], then the stream ends: further polls
    /// yield `None`. Cancelling an ended stream also leaves further polls at `None`.
    ///
    /// # Errors
    ///
    /// The [`Layer::read`] contract ([`ErrorCode::NotFound`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::PreconditionFailed`] for a stale caller precondition,
    /// [`ErrorCode::ObjectModified`] for a post-start change,
    /// [`ErrorCode::Unsupported`],
    /// [`ErrorCode::Cancelled`], [`ErrorCode::Transient`]), plus:
    ///
    /// - [`ErrorCode::ReadCapExceeded`] — a buffered response already
    ///   exceeds `opts.max_bytes`; a capped stream reports overflow as an
    ///   `Err` item mid-stream instead.
    /// - [`ErrorCode::NotFound`] / [`ErrorCode::PermissionDenied`] /
    ///   [`ErrorCode::Transient`] — opening a returned local delegate off
    ///   disk failed.
    /// - [`ErrorCode::Internal`] — the chain returned an unfollowed read
    ///   redirect (a mis-composed Stack).
    async fn read_stream(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ReadStream, ObjectInfo)>;

    /// # Errors
    ///
    /// The [`Layer::materialize`] contract: [`ErrorCode::NotFound`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::PreconditionFailed`] (the supplied `if_match` does not
    /// match the object's current etag),
    /// [`ErrorCode::InvalidArgument`] (the address names a directory
    /// rather than an object, or `opts.range` is set and the chain hands
    /// out the object's own file, as a `file://` root does),
    /// [`ErrorCode::Unsupported`] (the chain cannot produce a local file),
    /// [`ErrorCode::Cancelled`], and [`ErrorCode::Transient`].
    async fn materialize(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate>;

    /// # Errors
    ///
    /// The [`Layer::write`] contract: [`ErrorCode::NoRoute`],
    /// [`ErrorCode::PermissionDenied`], [`ErrorCode::AlreadyExists`],
    /// [`ErrorCode::PreconditionFailed`], [`ErrorCode::InvalidArgument`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`]. Deriving a size hint from a
    /// [`Body::LocalFile`] never fails — an unreadable file simply yields
    /// no hint.
    async fn write(
        &self,
        dest: Url,
        body: Body,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult>;

    /// # Errors
    ///
    /// The [`Layer::delete`] contract: [`ErrorCode::PreconditionFailed`]
    /// on an `if_match` mismatch, [`ErrorCode::InvalidArgument`] when the
    /// target is a directory, plus [`ErrorCode::NotFound`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`].
    async fn delete(
        &self,
        addr: Url,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()>;

    /// Collect the entries below `prefix` into memory, stopping after
    /// `max_entries`.
    ///
    /// This is the buffered convenience over [`LayerExt::list_stream`]. It
    /// exposes no continuation token: when the directory holds more than
    /// `max_entries` entries the result reports `truncated: true`, and a
    /// caller must not present the buffer as the whole listing. Use
    /// [`crate::collect_complete_list_stream`] when a partial listing is an
    /// error rather than a fact to report.
    ///
    /// # Errors
    ///
    /// The [`Layer::list_stream`] contract: [`ErrorCode::NotFound`],
    /// [`ErrorCode::InvalidArgument`] (object prefix), [`ErrorCode::NoRoute`],
    /// [`ErrorCode::PermissionDenied`], [`ErrorCode::Unsupported`],
    /// [`ErrorCode::Cancelled`], and [`ErrorCode::Transient`]. The prefix is
    /// converted to directory form before dispatch, so both spellings list
    /// the same directory.
    async fn list_collect(
        &self,
        prefix: Url,
        opts: ListOptions,
        max_entries: usize,
        cancel: Option<CancellationToken>,
    ) -> Result<CollectedListing>;

    /// Stream entries below `prefix` until the stream is exhausted or dropped.
    ///
    /// Dropping the stream stops the listing and makes no promise that it can
    /// be resumed; a backend that pages natively follows its own tokens inside
    /// the stream. Cancellation uses the token supplied when the stream is
    /// opened.
    ///
    /// # Errors
    ///
    /// The [`Layer::list_stream`] contract: [`ErrorCode::NotFound`],
    /// [`ErrorCode::InvalidArgument`] (object prefix), [`ErrorCode::NoRoute`],
    /// [`ErrorCode::PermissionDenied`], [`ErrorCode::Unsupported`],
    /// [`ErrorCode::Cancelled`], and [`ErrorCode::Transient`]. The prefix is
    /// converted to directory form before dispatch, so both spellings stream
    /// the same listing.
    async fn list_stream(
        &self,
        prefix: Url,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream>;

    /// # Errors
    ///
    /// The [`Layer::create_directory`] contract:
    /// [`ErrorCode::AlreadyExists`], [`ErrorCode::InvalidArgument`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`].
    async fn create_directory(
        &self,
        addr: Url,
        opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo>;

    /// # Errors
    ///
    /// The [`Layer::delete_directory`] contract:
    /// [`ErrorCode::DirectoryNotEmpty`], [`ErrorCode::InvalidArgument`]
    /// (the target is an object (use [`Layer::delete`]) or a symlink, which is
    /// operator state that `delete_directory` does not remove or follow),
    /// [`ErrorCode::NotFound`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`].
    async fn delete_directory(
        &self,
        addr: Url,
        opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()>;

    /// # Errors
    ///
    /// The [`Layer::rename`] contract: [`ErrorCode::NotFound`],
    /// [`ErrorCode::AlreadyExists`], [`ErrorCode::PreconditionFailed`]
    /// (checked before anything is committed),
    /// [`ErrorCode::ObjectModified`] (an emulated rename runs as a copy, so
    /// the source changing after staging surfaces here too),
    /// [`ErrorCode::Unsupported`] (the stack performs no rename for this
    /// pair and no `copy_rename_fallback` layer is composed),
    /// [`ErrorCode::CommitAmbiguous`] (an emulated rename wrote the
    /// destination but could not delete the source, so the object exists at
    /// both addresses; or its copy reports this code as
    /// [`copy`](LayerExt::copy) does, and the rename sends no source delete),
    /// [`ErrorCode::DirectoryNotEmpty`] (a directory renamed
    /// onto a destination directory that has children, which a native rename
    /// cannot replace), [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::Cancelled`], and [`ErrorCode::Transient`].
    async fn rename(
        &self,
        src: Url,
        dest: Url,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()>;

    /// # Errors
    ///
    /// The [`Layer::copy`] contract: [`ErrorCode::NotFound`],
    /// [`ErrorCode::AlreadyExists`], [`ErrorCode::PreconditionFailed`]
    /// (checked before anything is committed),
    /// [`ErrorCode::ObjectModified`] (the source changed after the bytes
    /// were staged),
    /// [`ErrorCode::CommitAmbiguous`] (the store accepted the copy and its
    /// outcome is unknown, so the destination may or may not hold it),
    /// [`ErrorCode::Unsupported`] (the stack performs no copy for this pair
    /// and no `copy_rename_fallback` layer is composed),
    /// [`ErrorCode::NoRoute`],
    /// [`ErrorCode::PermissionDenied`], [`ErrorCode::ResourceExhausted`],
    /// [`ErrorCode::Cancelled`], and [`ErrorCode::Transient`] — plus
    /// [`ErrorCode::Unsupported`] when the server-side copy returns a
    /// redirect continuation this ergonomic verb does not drive.
    async fn copy(
        &self,
        src: Url,
        dest: Url,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult>;

    /// # Errors
    ///
    /// The [`Layer::update_metadata`] contract:
    /// [`ErrorCode::NotFound`], [`ErrorCode::PreconditionFailed`],
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::Unsupported`], [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`] — plus [`ErrorCode::InvalidArgument`]
    /// when the options set and remove the same user-metadata key.
    async fn update_metadata(
        &self,
        addr: Url,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo>;

    /// # Errors
    ///
    /// The [`Layer::root_info_for`] contract: [`ErrorCode::NoRoute`] when
    /// no configured root matches `prefix`, [`ErrorCode::Unsupported`] on
    /// a chain without root introspection, [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`].
    async fn capabilities_for(
        &self,
        prefix: &Url,
        cancel: Option<CancellationToken>,
    ) -> Result<Capabilities>;

    /// The backend Layers this Stack was built with, as backend-kind
    /// descriptors.
    ///
    /// This enumerates the graph in front of you; it is not a catalogue of
    /// the kinds the process is able to construct. A Stack assembled from a
    /// single backend layer reports exactly that one kind, and a Stack with no
    /// configured layers reports zero — regardless of which backend factories
    /// are linked into the binary or loaded from plugins. The built-in `file`
    /// backend needs no plugin artifact, and it appears here once the config
    /// declares a `file` layer, not before.
    ///
    /// For the connectable-kind catalogue — every backend factory built in or
    /// loaded, whether or not the graph declares a Layer for it — use
    /// [`host::discover_backend_kinds`](crate::host::discover_backend_kinds).
    /// That is what the REST gateway's `GET /v1/backend-kinds` and the
    /// broker's discovery RPC serve, so those two answers differ by design.
    ///
    /// # Errors
    ///
    /// The [`Layer::list_kinds`] contract: the built-in default only
    /// fails when a delegated layer fails — a plugin-bridged layer may
    /// surface [`ErrorCode::Internal`], and a gating layer may answer
    /// [`ErrorCode::PermissionDenied`].
    fn list_backend_kinds(&self) -> Result<Vec<StorageBackendKindDescriptor>>;

    /// Flat connection list — drops the [`Layer::list_connections`] update-stream half.
    ///
    /// # Errors
    ///
    /// The [`Layer::list_connections`] contract:
    /// [`ErrorCode::Transient`] from a child enumeration and
    /// [`ErrorCode::Cancelled`] when `cancel` fires during the fan-out.
    async fn list_connections(&self, cancel: Option<CancellationToken>) -> Result<Vec<Connection>>;

    /// Flat address-root list — drops the [`Layer::list_address_roots`] update-stream half.
    ///
    /// # Errors
    ///
    /// The [`Layer::list_address_roots`] contract:
    /// [`ErrorCode::Transient`] from a child enumeration and
    /// [`ErrorCode::Cancelled`] when `cancel` fires during the fan-out.
    async fn list_address_roots(&self, cancel: Option<CancellationToken>) -> Result<Vec<RootInfo>>;
}

#[async_trait::async_trait]
impl<L: Layer + ?Sized> LayerExt for L {
    async fn stat(
        &self,
        addr: Url,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let extensions = crate::host_tracer::entry_extensions();
        // Canonicalize at entry so the exact-object-vs-directory decision agrees
        // with what the Layer routes (an authority-form `mock://team`
        // canonicalizes to `mock://team/`). Dispatch under the anonymous,
        // single-identity scope (`Extensions` is empty except for the trace
        // context captured at this facade entry).
        let addr = try_canonicalize(addr)?;
        if !address::is_directory(&addr) {
            match Layer::stat(
                self,
                Request {
                    extensions: extensions.clone(),
                    input: StatRequest {
                        address: addr.clone(),
                        options: opts.clone(),
                    },
                },
                cancel.clone(),
            )
            .await
            {
                Ok(info) => return Ok(info),
                Err(error) if error.code() == ErrorCode::NotFound => {}
                Err(error) => return Err(error),
            }
            let dir_addr = address::to_directory(&addr)?;
            return Layer::stat(
                self,
                Request {
                    extensions,
                    input: StatRequest {
                        address: dir_addr,
                        options: opts,
                    },
                },
                cancel,
            )
            .await;
        }
        Layer::stat(
            self,
            Request {
                extensions,
                input: StatRequest {
                    address: addr,
                    options: opts,
                },
            },
            cancel,
        )
        .await
    }

    async fn read_bytes(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<(Vec<u8>, ObjectInfo)> {
        let max_bytes = opts.max_bytes;
        let mut request = Request::new(ReadRequest {
            address: addr,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        // Signal the byte-cache wrapper that this is a buffering read, so a
        // streamed / delegated / redirected object is materialized and cached
        // once rather than re-fetched on every call. Streaming callers
        // (`read_stream`) don't set this, so their reads still stream unbuffered.
        request
            .extensions
            .insert(READ_TO_BYTES_EXTENSION.to_string(), vec![1]);
        let delegate_cancel = cancel.clone();
        let read_result = self.read(request, cancel).await?;
        match read_result {
            ReadResult::Bytes { bytes, info } => {
                ensure_read_bytes_within_max_bytes(bytes.len(), max_bytes)?;
                Ok((bytes, info))
            }
            ReadResult::Stream { stream, info } => {
                let bytes = buffer_read_stream(stream, max_bytes).await?;
                Ok((bytes, info))
            }
            ReadResult::LocalDelegate(local) => {
                let bytes =
                    read_local_delegate_bytes(&local.path, max_bytes, delegate_cancel.as_ref())
                        .await?;
                Ok((bytes, local.info))
            }
            ReadResult::Redirect(_) => Err(Error::new(
                ErrorCode::Internal,
                "internal Stack returned an unfollowed read redirect",
            )),
        }
    }

    async fn read_stream(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ReadStream, ObjectInfo)> {
        let max_bytes = opts.max_bytes;
        let stream_cancel = cancel.clone();
        let mut request = Request::new(ReadRequest {
            address: addr,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        let read_result = self.read(request, cancel).await?;
        match read_result {
            ReadResult::Stream { stream, info } => {
                let stream = maybe_cap_read_stream(stream, max_bytes);
                Ok((cancel_read_stream(stream, stream_cancel), info))
            }
            ReadResult::Bytes { bytes, info } => {
                ensure_read_bytes_within_max_bytes(bytes.len(), max_bytes)?;
                let stream: ReadStream = Box::pin(futures::stream::once(async move {
                    Ok(bytes::Bytes::from(bytes))
                }));
                Ok((cancel_read_stream(stream, stream_cancel), info))
            }
            ReadResult::LocalDelegate(local) => {
                let file = tokio::fs::File::open(&local.path).await.map_err(io_error)?;
                let reader = tokio_util::io::ReaderStream::new(file);
                use futures::StreamExt;
                let stream: ReadStream = Box::pin(reader.map(|chunk| chunk.map_err(io_error)));
                let stream = maybe_cap_read_stream(stream, max_bytes);
                Ok((cancel_read_stream(stream, stream_cancel), local.info))
            }
            ReadResult::Redirect(_) => Err(Error::new(
                ErrorCode::Internal,
                "internal Stack returned an unfollowed read redirect",
            )),
        }
    }

    async fn materialize(
        &self,
        addr: Url,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        let mut request = Request::new(ReadRequest {
            address: addr,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        Layer::materialize(self, request, cancel).await
    }

    async fn write(
        &self,
        dest: Url,
        body: Body,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let extensions = crate::host_tracer::entry_extensions();
        // Size-hint derivation stays at this ergonomic edge (the write-redirect
        // wrapper reads it for its threshold decision). Body-type dispatch, the
        // write-redirect loop, write-through byte caching, and metadata-cache
        // invalidation are owned by the wrapper chain + backend.
        let size_hint = match opts.size_hint {
            Some(hint) => Some(hint),
            None => match &body {
                Body::Bytes(bytes) => Some(bytes.len() as u64),
                Body::LocalFile(path) => {
                    let path = path.clone();
                    tokio::fs::metadata(path).await.ok().map(|m| m.len())
                }
                Body::Stream(_) => None,
            },
        };
        let opts = WriteOptions { size_hint, ..opts };
        let mut request = Request::new(WriteRequest {
            address: dest,
            body,
            options: opts,
        });
        request.extensions = extensions;
        Layer::write(self, request, cancel).await
    }

    async fn delete(
        &self,
        addr: Url,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let mut request = Request::new(DeleteRequest {
            address: addr,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        Layer::delete(self, request, cancel).await
    }

    async fn list_collect(
        &self,
        prefix: Url,
        opts: ListOptions,
        max_entries: usize,
        cancel: Option<CancellationToken>,
    ) -> Result<CollectedListing> {
        let stream = LayerExt::list_stream(self, prefix, opts, cancel).await?;
        collect_list_stream(stream, max_entries).await
    }

    async fn list_stream(
        &self,
        prefix: Url,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let prefix = address::to_directory(&prefix)?;
        Layer::list_stream(
            self,
            Request {
                extensions: crate::host_tracer::entry_extensions(),
                input: ListRequest {
                    prefix,
                    options: opts,
                },
            },
            cancel,
        )
        .await
    }

    async fn create_directory(
        &self,
        addr: Url,
        opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let addr = address::to_directory(&addr)?;
        // The Layer returns a `BackendItemInfo`; stamp the caller-facing address
        // back on via `ObjectInfo::from`.
        let mut request = Request::new(CreateDirectoryRequest {
            address: addr.clone(),
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        let info = Layer::create_directory(self, request, cancel).await?;
        Ok(ObjectInfo::from((addr, info)))
    }

    async fn delete_directory(
        &self,
        addr: Url,
        opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let addr = address::to_directory(&addr)?;
        let mut request = Request::new(DeleteDirectoryRequest {
            address: addr,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        Layer::delete_directory(self, request, cancel).await
    }

    async fn rename(
        &self,
        src: Url,
        dest: Url,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let mut request = Request::new(RenameRequest {
            source: src,
            destination: dest,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        Layer::rename(self, request, cancel).await
    }

    async fn copy(
        &self,
        src: Url,
        dest: Url,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        // Server-side vs. emulated transfer is decided by the
        // CopyRenameFallbackWrapper; unwrap the completed step.
        let mut request = Request::new(CopyRequest {
            source: src,
            destination: dest,
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        match Layer::copy(self, request, cancel).await? {
            WriteStep::Done(result) => Ok(result),
            WriteStep::Redirects(_) => Err(Error::new(
                ErrorCode::Unsupported,
                "server-side copy returned redirect continuation",
            )),
        }
    }

    async fn update_metadata(
        &self,
        addr: Url,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        validate_update_metadata_options(&opts)?;
        // The Layer returns a `BackendItemInfo`; stamp the caller-facing address
        // back on via `ObjectInfo::from`.
        let mut request = Request::new(UpdateMetadataRequest {
            address: addr.clone(),
            options: opts,
        });
        request.extensions = crate::host_tracer::entry_extensions();
        let info = Layer::update_metadata(self, request, cancel).await?;
        Ok(ObjectInfo::from((addr, info)))
    }

    async fn capabilities_for(
        &self,
        prefix: &Url,
        cancel: Option<CancellationToken>,
    ) -> Result<Capabilities> {
        // Anonymous in-process entry (CLI/MCP): no principal to gate on, so pass
        // an empty context bag to the N6-widened introspection slots.
        Ok(
            Layer::root_info_for(self, prefix, &Extensions::new(), cancel)
                .await?
                .capabilities,
        )
    }

    fn list_backend_kinds(&self) -> Result<Vec<StorageBackendKindDescriptor>> {
        Ok(self
            .list_kinds(&Extensions::new())?
            .into_iter()
            // `EmptyLayer` (the root of an unconfigured Stack) reports the
            // reserved kind `"empty"` as a `Backend`. It is not a connectable
            // backend, so exclude it: an unconfigured host reports zero backend
            // kinds and `connect`'s "no backend kinds registered" guard fires.
            .filter(|d| d.layer_type == LayerType::Backend && d.kind != EMPTY_LAYER_KIND)
            .map(|d| {
                let mut descriptor = layer_kind_to_backend_descriptor(&d);
                descriptor
                    .config_schema
                    .retain(|field| !crate::content_cache::is_host_owned_key(&field.key));
                descriptor
            })
            .collect())
    }

    async fn list_connections(&self, cancel: Option<CancellationToken>) -> Result<Vec<Connection>> {
        Ok(Layer::list_connections(self, &Extensions::new(), cancel)
            .await?
            .0
            .connections)
    }

    async fn list_address_roots(&self, cancel: Option<CancellationToken>) -> Result<Vec<RootInfo>> {
        Ok(Layer::list_address_roots(self, &Extensions::new(), cancel)
            .await?
            .0
            .roots)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LayerKindDescriptor, StackConfig};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct CancellingDelegateProbe {
        path: std::path::PathBuf,
        cancel_before_return: bool,
        delegate_returned: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Layer for CancellingDelegateProbe {
        fn name(&self) -> &str {
            "cancelling-delegate-probe"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            LayerKindDescriptor {
                kind: self.name().to_owned(),
                layer_type: LayerType::Backend,
                display_name: self.name().to_owned(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: false,
                auth_capable: false,
                supports_user_metadata: false,
            }
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            if self.cancel_before_return
                && let Some(cancel) = cancel
            {
                cancel.cancel();
            }
            let info = ObjectInfo {
                etag_strength: Default::default(),
                address: request.input.address,
                kind: crate::ObjectKind::File,
                etag: None,
                version: None,
                size: None,
                mtime: None,
                checksums: crate::ChecksumSet::default(),
                effective_permissions: None,
                system_metadata: None,
                user_metadata: None,
                modified_by: None,
                versioned_address: None,
            };
            self.delegate_returned.store(true, Ordering::Relaxed);
            Ok(ReadResult::LocalDelegate(LocalDelegate {
                path: self.path.clone(),
                info,
                guard: None,
            }))
        }
    }

    #[tokio::test]
    async fn read_bytes_returns_cancelled_when_the_token_fires_after_the_delegate_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegate");
        tokio::fs::write(&path, b"abcd").await.unwrap();
        let address = Url::from_file_path(&path).unwrap();
        let probe = CancellingDelegateProbe {
            path,
            cancel_before_return: true,
            delegate_returned: AtomicBool::new(false),
        };

        for opts in [
            ReadOptions::default(),
            ReadOptions {
                max_bytes: Some(1024),
                ..Default::default()
            },
        ] {
            let token = CancellationToken::new();
            let error =
                LayerExt::read_bytes(&probe, address.clone(), opts.clone(), Some(token.clone()))
                    .await
                    .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Cancelled);
            assert!(token.is_cancelled());

            let (bytes, _) = LayerExt::read_bytes(&probe, address.clone(), opts, None)
                .await
                .unwrap();
            assert_eq!(bytes, b"abcd");
        }
    }

    #[test]
    fn read_bytes_cancels_while_local_delegate_io_is_pending() {
        use std::task::{Context, Poll};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegate");
        std::fs::write(&path, b"abcd").unwrap();
        let address = Url::from_file_path(&path).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();

        for max_bytes in [None, Some(1024)] {
            let probe = CancellingDelegateProbe {
                path: path.clone(),
                cancel_before_return: false,
                delegate_returned: AtomicBool::new(false),
            };
            // Hold the only blocking worker so delegate filesystem work stays
            // pending. Dropping the sender also releases it during unwinding,
            // before the runtime waits for its blocking tasks at shutdown.
            let (release, wait) = std::sync::mpsc::channel();
            let (started, ready) = std::sync::mpsc::channel();
            let blocker = runtime.spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait.recv();
            });
            ready.recv().unwrap();

            runtime.block_on(async {
                let token = CancellationToken::new();
                let mut future = LayerExt::read_bytes(
                    &probe,
                    address.clone(),
                    ReadOptions {
                        max_bytes,
                        ..Default::default()
                    },
                    Some(token.clone()),
                );
                let mut cx = Context::from_waker(futures::task::noop_waker_ref());
                assert!(future.as_mut().poll(&mut cx).is_pending());
                assert!(probe.delegate_returned.load(Ordering::Relaxed));
                assert!(!token.is_cancelled());

                token.cancel();
                let Poll::Ready(result) = future.as_mut().poll(&mut cx) else {
                    panic!("cancellation must finish the read while delegate I/O is pending");
                };
                assert_eq!(result.unwrap_err().code(), ErrorCode::Cancelled);
                drop(future);

                release.send(()).unwrap();
                blocker.await.unwrap();
            });
        }
    }

    struct ReadResultProbe {
        result: Mutex<Option<ReadResult>>,
    }

    #[async_trait::async_trait]
    impl Layer for ReadResultProbe {
        fn name(&self) -> &str {
            "read-result-probe"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            LayerKindDescriptor {
                kind: self.name().to_owned(),
                layer_type: LayerType::Backend,
                display_name: self.name().to_owned(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: false,
                auth_capable: false,
                supports_user_metadata: false,
            }
        }

        async fn read(
            &self,
            _request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            // The source ignores cancellation; the facade owns the stream contract.
            Ok(self.result.lock().unwrap().take().unwrap())
        }
    }

    #[tokio::test]
    async fn read_stream_cancels_stream_and_delegate_after_the_first_chunk() {
        use futures::StreamExt as _;
        use std::task::Poll;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegate");
        let payload = vec![b'x'; 128 * 1024];
        tokio::fs::write(&path, &payload).await.unwrap();
        let address = Url::from_file_path(&path).unwrap();
        let info = ObjectInfo {
            etag_strength: Default::default(),
            address: address.clone(),
            kind: crate::ObjectKind::File,
            etag: None,
            version: None,
            size: Some(payload.len() as u64),
            mtime: None,
            checksums: crate::ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        };

        for max_bytes in [None, Some(payload.len() as u64)] {
            let results = [
                ReadResult::Stream {
                    stream: Box::pin(
                        futures::stream::iter([Ok(bytes::Bytes::from_static(b"xx"))])
                            .chain(futures::stream::pending()),
                    ),
                    info: info.clone(),
                },
                ReadResult::LocalDelegate(LocalDelegate {
                    path: path.clone(),
                    info: info.clone(),
                    guard: None,
                }),
            ];
            for result in results {
                let pending_source = matches!(&result, ReadResult::Stream { .. });
                let probe = ReadResultProbe {
                    result: Mutex::new(Some(result)),
                };
                let cancel = CancellationToken::new();
                let (mut stream, _) = LayerExt::read_stream(
                    &probe,
                    address.clone(),
                    ReadOptions {
                        max_bytes,
                        ..Default::default()
                    },
                    Some(cancel.clone()),
                )
                .await
                .unwrap();
                let first = stream.next().await.unwrap().unwrap();
                assert!(!first.is_empty());
                assert!(first.len() < payload.len());
                assert_eq!(first.as_ref(), &payload[..first.len()]);
                assert!(!cancel.is_cancelled());
                if pending_source {
                    assert!(futures::poll!(stream.next()).is_pending());
                }

                cancel.cancel();
                let Poll::Ready(Some(Err(error))) = futures::poll!(stream.next()) else {
                    panic!("the next poll must report mid-stream cancellation");
                };
                assert_eq!(error.code(), ErrorCode::Cancelled);
                assert!(stream.next().await.is_none());
                assert!(stream.next().await.is_none());
            }
        }
    }

    #[derive(Default)]
    struct TraceContextProbe {
        requests: Mutex<Vec<(&'static str, Extensions)>>,
    }

    macro_rules! impl_trace_context_probe {
        ($($verb:ident($input:ty) -> $output:ty),+ $(,)?) => {
            #[async_trait::async_trait]
            impl Layer for TraceContextProbe {
                fn name(&self) -> &str {
                    "trace-context-probe"
                }

                fn descriptor(&self) -> LayerKindDescriptor {
                    LayerKindDescriptor {
                        kind: self.name().to_owned(),
                        layer_type: LayerType::Backend,
                        display_name: self.name().to_owned(),
                        description: None,
                        config_schema: Vec::new(),
                        credential_schema: Vec::new(),
                        credential_methods: Vec::new(),
                        icon: None,
                        accepts_connections: false,
                        auth_capable: false,
                        supports_user_metadata: false,
                    }
                }

                $(async fn $verb(
                    &self,
                    request: Request<$input>,
                    _cancel: Option<CancellationToken>,
                ) -> Result<$output> {
                    self.requests.lock().unwrap().push((stringify!($verb), request.extensions));
                    // NotFound exercises the facade's object-to-directory stat fallback.
                    Err(Error::new(ErrorCode::NotFound, "probe"))
                })+
            }
        };
    }

    impl_trace_context_probe! {
        stat(StatRequest) -> ObjectInfo,
        read(ReadRequest) -> ReadResult,
        materialize(ReadRequest) -> LocalDelegate,
        write(WriteRequest) -> WriteResult,
        delete(DeleteRequest) -> (),
        list_stream(ListRequest) -> ListStream,
        create_directory(CreateDirectoryRequest) -> crate::BackendItemInfo,
        delete_directory(DeleteDirectoryRequest) -> (),
        rename(RenameRequest) -> (),
        copy(CopyRequest) -> WriteStep,
        update_metadata(UpdateMetadataRequest) -> crate::BackendItemInfo,
    }

    fn assert_facade_trace_context(expected: Extensions) {
        let layer = TraceContextProbe::default();
        let addr = Url::parse("test://root/object").unwrap();
        let dir = Url::parse("test://root/directory/").unwrap();
        // Poll on this thread so the caller's tracing subscriber and OTel
        // context remain active for every facade entry.
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                macro_rules! missing {
                    ($verb:ident($($arg:expr),*)) => {
                        assert_eq!(
                            LayerExt::$verb(&layer, $($arg),*).await.err().unwrap().code(),
                            ErrorCode::NotFound,
                        );
                    };
                }
                missing!(stat(addr.clone(), StatOptions::default(), None));
                missing!(stat(dir, StatOptions::default(), None));
                missing!(read_bytes(addr.clone(), ReadOptions::default(), None));
                missing!(read_stream(addr.clone(), ReadOptions::default(), None));
                missing!(materialize(addr.clone(), ReadOptions::default(), None));
                missing!(write(
                    addr.clone(),
                    Body::Bytes(vec![1]),
                    WriteOptions::default(),
                    None
                ));
                missing!(delete(addr.clone(), DeleteOptions::default(), None));
                missing!(list_stream(addr.clone(), ListOptions::default(), None));
                missing!(list_collect(addr.clone(), ListOptions::default(), 10, None));
                missing!(create_directory(
                    addr.clone(),
                    CreateDirectoryOptions::default(),
                    None
                ));
                missing!(delete_directory(addr.clone(), DeleteDirectoryOptions, None));
                missing!(rename(
                    addr.clone(),
                    addr.clone(),
                    RenameOptions::default(),
                    None
                ));
                missing!(copy(
                    addr.clone(),
                    addr.clone(),
                    CopyOptions::default(),
                    None
                ));
                missing!(update_metadata(
                    addr,
                    UpdateMetadataOptions::default(),
                    None
                ));
            });

        let requests = layer.requests.into_inner().unwrap();
        let expected_verbs = [
            "stat",
            "stat",
            "stat",
            "read",
            "read",
            "materialize",
            "write",
            "delete",
            "list_stream",
            "list_stream",
            "create_directory",
            "delete_directory",
            "rename",
            "copy",
            "update_metadata",
        ];
        assert_eq!(requests.len(), expected_verbs.len());
        for (index, ((verb, extensions), expected_verb)) in
            requests.into_iter().zip(expected_verbs).enumerate()
        {
            assert_eq!(verb, expected_verb);
            let mut expected = expected.clone();
            if index == 3 {
                expected.insert(READ_TO_BYTES_EXTENSION.to_owned(), vec![1]);
            }
            assert_eq!(extensions, expected, "request {index}: {verb}");
        }
    }

    #[test]
    fn facade_captures_attached_context_and_adds_nothing_without_a_trace() {
        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry_sdk::propagation::TraceContextPropagator;

        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let empty = opentelemetry::Context::new();
            let _empty = empty.clone().attach();
            assert_facade_trace_context(Extensions::new());

            let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
            let state = "vendor=value";
            let headers = std::collections::HashMap::from([
                ("traceparent".to_owned(), parent.to_owned()),
                ("tracestate".to_owned(), state.to_owned()),
            ]);
            let context = TraceContextPropagator::new().extract_with_context(&empty, &headers);
            let mut expected = Extensions::new();
            ovstorage_layer::ext::insert_trace_context(&mut expected, parent, Some(state));
            let attached = context.attach();
            assert_facade_trace_context(expected);
            drop(attached);
            assert_facade_trace_context(Extensions::new());
        });
    }

    #[test]
    fn facade_captures_current_tracing_span_context() {
        use opentelemetry::{propagation::TextMapPropagator, trace::TracerProvider};
        use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::SdkTracerProvider};
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        use tracing_subscriber::prelude::*;

        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("facade-test")));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(parent: None, "facade-parent");
            let _entered = span.enter();
            let mut headers = std::collections::HashMap::new();
            TraceContextPropagator::new().inject_context(&span.context(), &mut headers);
            let mut expected = Extensions::new();
            ovstorage_layer::ext::insert_trace_context(
                &mut expected,
                &headers["traceparent"],
                headers.get("tracestate").map(String::as_str),
            );
            assert_facade_trace_context(expected);
        });
        provider.shutdown().unwrap();
    }

    #[test]
    fn stat_fallback_preserves_context_when_resumed_without_the_parent() {
        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use std::task::{Context, Poll};

        struct YieldingStatProbe(TraceContextProbe);

        #[async_trait::async_trait]
        impl Layer for YieldingStatProbe {
            fn name(&self) -> &str {
                self.0.name()
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                self.0.descriptor()
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                let is_object = !address::is_directory(&request.input.address);
                let result = Layer::stat(&self.0, request, cancel).await;
                if is_object {
                    let mut yielded = false;
                    std::future::poll_fn(|cx| {
                        if yielded {
                            Poll::Ready(())
                        } else {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                }
                result
            }
        }

        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let empty = opentelemetry::Context::new();
            let _empty = empty.clone().attach();
            let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
            let state = "vendor=value";
            let headers = std::collections::HashMap::from([
                ("traceparent".to_owned(), parent.to_owned()),
                ("tracestate".to_owned(), state.to_owned()),
            ]);
            let context = TraceContextPropagator::new().extract_with_context(&empty, &headers);
            let layer = YieldingStatProbe(TraceContextProbe::default());
            let mut future = LayerExt::stat(
                &layer,
                Url::parse("test://root/object").unwrap(),
                StatOptions::default(),
                None,
            );
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            {
                let _parent = context.attach();
                assert!(future.as_mut().poll(&mut cx).is_pending());
            }
            assert!(crate::host_tracer::entry_extensions().is_empty());
            let Poll::Ready(result) = future.as_mut().poll(&mut cx) else {
                panic!("stat fallback must complete after the initial request resumes");
            };
            assert_eq!(result.unwrap_err().code(), ErrorCode::NotFound);
            drop(future);

            let mut expected = Extensions::new();
            ovstorage_layer::ext::insert_trace_context(&mut expected, parent, Some(state));
            let requests = layer.0.requests.into_inner().unwrap();
            assert_eq!(
                requests,
                vec![("stat", expected.clone()), ("stat", expected)]
            );
        });
    }

    #[test]
    fn local_file_write_preserves_context_when_resumed_without_the_parent() {
        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use std::task::Context;

        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let empty = opentelemetry::Context::new();
            let _empty = empty.clone().attach();
            let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
            let state = "vendor=value";
            let headers = std::collections::HashMap::from([
                ("traceparent".to_owned(), parent.to_owned()),
                ("tracestate".to_owned(), state.to_owned()),
            ]);
            let context = TraceContextPropagator::new().extract_with_context(&empty, &headers);
            let layer = TraceContextProbe::default();
            let file = tempfile::NamedTempFile::new().unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(1)
                .build()
                .unwrap();
            // Occupy the blocking worker so metadata cannot finish while the
            // caller's parent context is attached during the initial poll.
            let (release, wait) = std::sync::mpsc::channel();
            let (started, ready) = std::sync::mpsc::channel();
            let blocker = runtime.spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait.recv();
            });
            ready.recv().unwrap();
            runtime.block_on(async {
                let mut future = LayerExt::write(
                    &layer,
                    Url::parse("test://root/object").unwrap(),
                    Body::LocalFile(file.path().to_path_buf()),
                    WriteOptions::default(),
                    None,
                );
                let mut cx = Context::from_waker(futures::task::noop_waker_ref());
                {
                    let _parent = context.attach();
                    assert!(future.as_mut().poll(&mut cx).is_pending());
                }
                assert!(crate::host_tracer::entry_extensions().is_empty());
                assert!(layer.requests.lock().unwrap().is_empty());
                release.send(()).unwrap();
                assert_eq!(future.await.unwrap_err().code(), ErrorCode::NotFound);
                blocker.await.unwrap();
            });

            let mut expected = Extensions::new();
            ovstorage_layer::ext::insert_trace_context(&mut expected, parent, Some(state));
            assert_eq!(
                layer.requests.into_inner().unwrap(),
                vec![("write", expected)]
            );
        });
    }

    struct ListStreamProbe {
        request: Mutex<Option<ListRequest>>,
        cancel: Mutex<Option<CancellationToken>>,
    }

    #[async_trait::async_trait]
    impl Layer for ListStreamProbe {
        fn name(&self) -> &str {
            "list-stream-probe"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            LayerKindDescriptor {
                kind: "list-stream-probe".to_string(),
                layer_type: LayerType::Backend,
                display_name: "List stream probe".to_string(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: false,
                auth_capable: false,
                supports_user_metadata: false,
            }
        }

        async fn list_stream(
            &self,
            request: Request<ListRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            *self.request.lock().unwrap() = Some(request.input);
            *self.cancel.lock().unwrap() = cancel;
            Ok(Box::pin(futures::stream::empty()))
        }
    }

    #[tokio::test]
    async fn list_stream_canonicalizes_prefix_and_delegates() {
        let layer = ListStreamProbe {
            request: Mutex::new(None),
            cancel: Mutex::new(None),
        };
        let options = ListOptions {
            recursive: true,
            ..ListOptions::default()
        };
        let cancel = CancellationToken::new();

        let _stream = LayerExt::list_stream(
            &layer,
            Url::parse("test://root/prefix").unwrap(),
            options.clone(),
            Some(cancel.clone()),
        )
        .await
        .unwrap();

        let request = layer.request.lock().unwrap().take().unwrap();
        assert_eq!(request.prefix.as_str(), "test://root/prefix/");
        assert_eq!(request.options, options);

        cancel.cancel();
        assert!(
            layer
                .cancel
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .is_cancelled()
        );
    }

    /// An unconfigured host is a one-layer Stack rooted at `EmptyLayer`, whose
    /// reserved `"empty"` backend kind must not surface as connectable.
    #[tokio::test]
    async fn list_backend_kinds_excludes_reserved_empty_kind() {
        let stack = crate::host::build_stack(&StackConfig::default(), Vec::new())
            .await
            .unwrap();
        let kinds = LayerExt::list_backend_kinds(stack.as_ref()).unwrap();
        assert!(
            kinds.is_empty(),
            "EmptyLayer-rooted stack must report zero backend kinds, got: {:?}",
            kinds.iter().map(|d| &d.kind).collect::<Vec<_>>()
        );
    }
}
