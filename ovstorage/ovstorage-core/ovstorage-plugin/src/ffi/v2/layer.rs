// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The ABI-v2 operational Layer vtable — one C-ABI vtable shared by
//! every Layer (backend, wrapper, router) in every language. It is the
//! FFI projection of `ovstorage_layer::Layer`. Rust has no trait
//! reflection, so the `slot_order` test instead parses the `Layer`
//! trait's method names from the `ovstorage-layer` *source* and diffs
//! them against this vtable's slot list — adding or reordering a trait
//! method fails that test until the vtable is updated in lockstep.
//!
//! # Calling convention
//!
//! - **Lifecycle** (`drop`): synchronous; releases per-instance state.
//! - **Identity** (`name`, `descriptor`, `owned_targets`): synchronous,
//!   infallible getters writing into an out-pointer. The `Layer` trait
//!   methods are infallible, so these slots cannot fail.
//! - **Structural introspection** (`list_kinds`, `byte_cache_failure`): synchronous, fallible.
//!   It returns `*mut Error` (NULL on success) and writes the result into
//!   an out-pointer. `list_kinds` reports fixed manifest/graph metadata
//!   under the trait's no-I/O contract, so it performs no I/O and needs no
//!   cancellation. `byte_cache_failure` returns a retained construction
//!   diagnostic under the same no-I/O contract.
//! - **Runtime-state queries & object/connection operations**
//!   (`root_info_for`, `list_address_roots`, `list_connections`, plus every
//!   object/connection op): always-async. The three runtime-state queries
//!   inspect live backend state, so they cross the ABI callback-shaped and
//!   cancellable exactly like the data ops. Input passed by `*const
//!   Request` borrowed for the synchronous prologue; `cancel: *const
//!   CancelTokenFFI` is nullable (retain past the prologue via
//!   `cancel.clone`/`cancel.drop` in pairs); [`OnComplete`] fires exactly
//!   once. Outcome is pointer-presence based: `error == NULL` means
//!   success and `result` (when non-null) is the heap-allocated payload
//!   named per slot. The receiver reclaims every non-null pointer it is
//!   handed.
//!   The two `list_*` slots' result payload pairs the snapshot with a
//!   nullable change-stream pointer ([`ListAddressRootsResult`] /
//!   [`ListConnectionsResult`]). `FFI_STATUS_OK` (0) is reserved for
//!   success because `ErrorCode::NotFound = 0` would otherwise collide.

use super::super::*;

/// Layer-owned state plus the Layer's vtable pointer. The host owns the
/// handle until dropped, then invokes `vtable->drop(state)` exactly once.
/// The same opaque handle shape backs every Layer regardless of `layer_type`.
///
/// A handle a completed op hands back -- a body, a change stream, an
/// auth-event stream, a root or connection update stream -- is owned by the
/// host and may outlive the Layer that produced it: the host routinely drops
/// its Layer reference and keeps pulling such a stream. So `drop(state)`
/// relinquishes this handle's owned reference and may free layer state, but it
/// must not invalidate any live derived handle. Each derived handle must be
/// self-contained, or own all producer state it needs -- normally through a
/// counted reference -- and the producer runtime must outlive every live
/// derived handle, not just this one.
#[repr(C)]
pub struct LayerHandle {
    pub state: *mut core::ffi::c_void,
    pub vtable: *const LayerVTableV1,
}

unsafe impl Send for LayerHandle {}

impl Drop for LayerHandle {
    fn drop(&mut self) {
        if !self.state.is_null() && !self.vtable.is_null() {
            // SAFETY: `vtable->drop` is valid for the lifetime of `state`.
            unsafe {
                ((*self.vtable).drop)(self.state);
            }
            self.state = std::ptr::null_mut();
            self.vtable = std::ptr::null();
        }
    }
}

/// Uniform async completion callback for every object/connection
/// operation. `result` points at the operation-specific heap payload
/// (the type is fixed per slot and documented on each slot below); it is
/// NULL for unit-shaped operations and on error. `error` is non-null
/// exactly on failure. `user_data` is the host's opaque context. Fires
/// exactly once. `result` and `error`, when non-null, are reclaimed by
/// the receiver.
pub type OnComplete = extern "C" fn(
    status: i32,
    result: *mut core::ffi::c_void,
    error: *mut Error,
    user_data: *mut core::ffi::c_void,
);

// ---------------------------------------------------------------------
// Identity slot signatures (synchronous, infallible)
// ---------------------------------------------------------------------

/// `name`: the config Layer name. Writes the owned [`Str`] into `out`.
pub type LayerNameFn = unsafe extern "C" fn(state: *mut core::ffi::c_void, out: *mut Str);

/// `descriptor`: the Layer's own kind descriptor (including
/// `layer_type`). Writes the owned descriptor into `out`.
pub type LayerDescriptorFn =
    unsafe extern "C" fn(state: *mut core::ffi::c_void, out: *mut LayerKindDescriptor);

/// `owned_targets`: connection-owning Layer names reachable through this
/// Layer. Writes the owned list into `out`.
pub type LayerOwnedTargetsFn =
    unsafe extern "C" fn(state: *mut core::ffi::c_void, out: *mut List<Str>);

/// Query the named byte cache's immutable build-time failure, without I/O.
/// `target` is borrowed for the call. On success, writes an owned error into
/// `out` for a pass-through cache, or NULL when no failure is reported. The
/// return value is a separate owned transport error, NULL on success. The
/// caller reclaims every non-NULL error with the ABI allocator.
pub type LayerByteCacheFailureFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    target: *const Str,
    out: *mut *mut Error,
) -> *mut Error;

// ---------------------------------------------------------------------
// Structural introspection slot signature (synchronous, fallible:
// NULL == success)
// ---------------------------------------------------------------------

/// `list_kinds`: enumerate every Layer kind reachable from here. Reports
/// fixed manifest/graph metadata under the trait's no-I/O contract, so it
/// stays synchronous while the three runtime-state queries went async.
/// `extensions` carries the per-request context bag (`*const Extensions`,
/// NULL = none); the host owns the pointer for the call and the plugin
/// borrows it.
pub type LayerListKindsFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    extensions: *const Extensions,
    out: *mut List<LayerKindDescriptor>,
) -> *mut Error;

/// `invalidate_cached_metadata_subtree`: synchronously clear every cached
/// metadata entry at and below `prefix` — the same scope `ovstorage.h` and
/// the Layer trait state, so the entry for the prefix's own node goes too.
/// The Layer trait hook is infallible; the ABI return value reports
/// malformed input or a producer-side failure for this vtable entry. Failures
/// from lower layers reached through an infallible Rust wrapper are logged by
/// that wrapper rather than propagated through the ABI return value.
pub type LayerInvalidateCachedMetadataSubtreeFn =
    unsafe extern "C" fn(state: *mut core::ffi::c_void, prefix: *const Str) -> *mut Error;

// ---------------------------------------------------------------------
// Runtime-state introspection slot signatures
//
// `root_info_for` / `list_address_roots` / `list_connections` inspect live
// backend state, so their async slots are callback-shaped like the object ops: a
// borrowed `*const Request`, a nullable `*const CancelTokenFFI`, an
// [`OnComplete`], and `user_data`. The two `list_*` slots' success payload
// pairs the snapshot with a nullable change-stream pointer.
// ---------------------------------------------------------------------

/// Optional cached equivalent of `LayerRootInfoForFn`: it answers from the
/// state the layer has already published in memory, without waiting. The
/// answer MAY NOT BE CURRENT; a caller that needs current information uses
/// the async `root_info_for` slot, which waits for settled state. The caller
/// retains the request and all its fields. `false` leaves both outputs untouched and
/// asks the caller to use the async slot. `true` transfers one ABI-heap result
/// or error to the caller through the corresponding output (both initially
/// NULL). The slot must not perform network or backend I/O, enter an async
/// runtime, wait on a lock, or spawn a task. Cache-only path resolution
/// is allowed; decline if resolution could need filesystem I/O. The foreign
/// ABI bridge may briefly lock its teardown counter on release; no producer
/// code runs under that lock.
pub type LayerRootInfoForCachedFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const RootInfoForRequest,
    out: *mut *mut RootInfo,
    out_error: *mut *mut Error,
) -> bool;

/// `root_info_for` (`result`: [`RootInfo`]). Per-URL root introspection;
/// the [`RootInfoForRequest`] carries the resolved URL and per-request
/// extensions.
pub type LayerRootInfoForFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const RootInfoForRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `list_address_roots` (`result`: [`ListAddressRootsResult`], pairing the
/// [`RootInfoSnapshot`] with a nullable [`RootInfoChangeStream`] pointer).
pub type LayerListAddressRootsFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ListAddressRootsRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `list_connections` (`result`: [`ListConnectionsResult`], pairing the
/// [`ConnectionSnapshot`] with a nullable [`ConnectionChangeStream`]
/// pointer).
pub type LayerListConnectionsFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ListConnectionsRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// Success payload for the `list_address_roots` slot: the complete
/// [`RootInfoSnapshot`] paired with `updates`, a heap
/// [`RootInfoChangeStream`] pointer (NULL when the Layer has no update
/// channel). Heap-allocated by the producer and reclaimed by the receiver;
/// dropping it frees the snapshot's buffers and, when `updates` is
/// non-null, drives the change stream's `drop_fn`. A decoder that adopts
/// the two fields separately must read them out (e.g. `ptr::read`) and skip
/// this `Drop`, so neither buffer is freed twice.
#[repr(C)]
pub struct ListAddressRootsResult {
    pub snapshot: RootInfoSnapshot,
    pub updates: *mut RootInfoChangeStream,
}

unsafe impl Send for ListAddressRootsResult {}

impl Drop for ListAddressRootsResult {
    fn drop(&mut self) {
        if !self.updates.is_null() {
            // SAFETY: `updates`, when non-null, is an ABI heap pointer
            // the producer minted for this payload.
            unsafe { crate::ffi::abi_alloc::abi_box_free(self.updates) };
            self.updates = std::ptr::null_mut();
        }
    }
}

/// Reclaim a heap-allocated [`ListAddressRootsResult`], freeing the
/// snapshot and its optional change stream. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an ovstorage
/// call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_list_address_roots_result_free(
    value: *mut ListAddressRootsResult,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

/// Success payload for the `list_connections` slot: the complete
/// [`ConnectionSnapshot`] paired with `updates`, a heap
/// [`ConnectionChangeStream`] pointer (NULL when the Layer has no update
/// channel). Same ownership contract as [`ListAddressRootsResult`].
#[repr(C)]
pub struct ListConnectionsResult {
    pub snapshot: ConnectionSnapshot,
    pub updates: *mut ConnectionChangeStream,
}

unsafe impl Send for ListConnectionsResult {}

impl Drop for ListConnectionsResult {
    fn drop(&mut self) {
        if !self.updates.is_null() {
            // SAFETY: `updates`, when non-null, is an ABI heap pointer
            // the producer minted for this payload.
            unsafe { crate::ffi::abi_alloc::abi_box_free(self.updates) };
            self.updates = std::ptr::null_mut();
        }
    }
}

/// Reclaim a heap-allocated [`ListConnectionsResult`], freeing the snapshot
/// and its optional change stream. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an ovstorage
/// call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_list_connections_result_free(
    value: *mut ListConnectionsResult,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------
// Async operation slot signatures (one per distinct request type)
// ---------------------------------------------------------------------

/// `stat` (`result`: [`ObjectInfo`]).
pub type LayerStatFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const StatRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `read` / `materialize` / `get_latest_version`. `result` is
/// [`ReadResult`] for `read`, [`LocalDelegate`] for `materialize`, and
/// [`ObjectInfo`] for `get_latest_version`.
pub type LayerReadFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ReadRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `write` / `write_stream` (`result`: [`WriteResult`]) and
/// `write_redirect` (`result`: [`WriteRedirectBatch`]).
pub type LayerWriteFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const WriteRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `continue_write` (`result`: [`WriteStep`]).
pub type LayerContinueWriteFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ContinueWriteRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `delete` (unit `result`: NULL on success).
pub type LayerDeleteFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const DeleteRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `copy` (`result`: [`WriteStep`]).
pub type LayerCopyFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const CopyRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `rename` (unit `result`: NULL on success).
pub type LayerRenameFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const RenameRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `update_metadata` (`result`: [`BackendItemInfo`]).
pub type LayerUpdateMetadataFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const UpdateMetadataRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `check_access` (`result`: [`AccessDecision`]).
pub type LayerCheckAccessFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const CheckAccessRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `list_versions` (`result`: [`ListEntryStream`]).
///
/// The `CancelTokenFFI` passed when opening the stream stays live for the
/// stream's whole lifetime, as for `list_stream`.
pub type LayerListVersionsFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ListVersionsRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `watch_directory` (`result`: [`BackendChangeStream`]).
pub type LayerWatchDirectoryFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const WatchDirectoryRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `list_stream` (`result`: [`ListEntryStream`]).
///
/// The `CancelTokenFFI` passed when opening the stream stays live for the
/// stream's whole lifetime. `ListEntryStream::next_fn` takes no separate
/// cancel argument and polls that open-time token.
pub type LayerListStreamFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ListRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `update_layer_config` (unit `result`: NULL on success). Older ABI-v2
/// vtables leave this reserved slot NULL.
pub type LayerUpdateConfigFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const UpdateLayerConfigRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `create_directory` (`result`: [`BackendItemInfo`]).
pub type LayerCreateDirectoryFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const CreateDirectoryRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `delete_directory` (unit `result`: NULL on success).
pub type LayerDeleteDirectoryFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const DeleteDirectoryRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `probe` / `add_connection` (`result`: [`Connection`]).
pub type LayerConnectionOpFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const LayerConnectionRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `remove_connection` (unit `result`: NULL on success).
pub type LayerRemoveConnectionFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const RemoveConnectionRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `update_connection_credentials` (`result`: [`Connection`]).
pub type LayerUpdateCredentialsFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const UpdateConnectionCredentialsRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `update_connection_attributes` (`result`: [`Connection`]).
pub type LayerUpdateAttributesFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const UpdateConnectionAttributesRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `replace_connection` (`result`: [`Connection`]).
pub type LayerReplaceConnectionFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const ReplaceConnectionRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `watch_directory_push` (unit `result`: NULL on success).
///
/// `owner` is a non-NULL borrowed handle identifying the invoked Layer, including
/// its own vtable. The producer must not retain the handle pointer. This lets
/// default slots bridge that same Layer's pull watch across independently linked
/// images and host implementations. Forwarders pass the inner Layer's handle.
///
/// `sink` is non-NULL and borrowed for the synchronous prologue. The
/// producer must copy `*sink` by value before `on_complete` returns;
/// it must not retain the borrowed pointer. Delivery follows [`ChangeSink`]'s
/// ownership, ordering, completion, and cancellation contract. The open-time
/// cancellation token stays live for the subscription's lifetime.
pub type LayerWatchDirectoryPushFn = unsafe extern "C" fn(
    owner: *const LayerHandle,
    request: *const WatchDirectoryRequest,
    cancel: *const CancelTokenFFI,
    sink: *const ChangeSink,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `current_access_token` (`result`: [`AccessToken`], released with
/// `ovstorage_plugin_access_token_free`). Errors: `AuthRequired` (the
/// connection is parked), `Unsupported` (its credential is not an access
/// token), `NotFound` (unknown target or connection). Routed by
/// `request.key.target`.
pub type LayerCurrentAccessTokenFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const CurrentAccessTokenRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

/// `authenticate_connection` (`result`: [`AuthEventStream`]).
pub type LayerAuthenticateFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    request: *const AuthenticateRequest,
    cancel: *const CancelTokenFFI,
    on_complete: OnComplete,
    user_data: *mut core::ffi::c_void,
);

// ---------------------------------------------------------------------
// The vtable
// ---------------------------------------------------------------------

/// The operational Layer vtable. **Slot order is the freeze**: it
/// mirrors the original `ovstorage_layer::Layer` trait method order
/// (`{drop}` is the only C-only lifecycle slot, ahead of the 34 trait
/// slots), enforced by the `slot_order` test. Existing slots retain their
/// frozen order and additive methods are appended. Current vtables populate
/// every slot — pure wrappers install `OVSTORAGE_PASSTHROUGH_VTABLE` thunks
/// and backends install `OVSTORAGE_UNSUPPORTED_VTABLE` thunks (see
/// `thunks_v2`). The additive `update_layer_config` slot may be NULL in an
/// older v19 vtable. The named `invalidate_cached_metadata_subtree` hook follows it,
/// and v26 appends `replace_connection` after that terminal sync hook.
/// v27 appends `watch_directory_push`, a required slot validated non-NULL
/// at load. This vtable-only slot uses the Rust Layer's `watch_directory`
/// method through the exporter. v28 appends `current_access_token`, a
/// required slot validated non-NULL at load.
/// The trailing 10 `_reserved` slots grow the ABI additively pre-2.0.
#[repr(C)]
pub struct LayerVTableV1 {
    pub struct_size: usize,
    pub abi_version: u32,

    /// Lifecycle.
    pub drop: VTableDropFn,

    /// Identity.
    pub name: LayerNameFn,
    pub descriptor: LayerDescriptorFn,
    pub owned_targets: LayerOwnedTargetsFn,

    /// Introspection.
    pub root_info_for: LayerRootInfoForFn,
    pub list_kinds: LayerListKindsFn,
    pub list_address_roots: LayerListAddressRootsFn,

    /// Object operations.
    pub stat: LayerStatFn,
    pub read: LayerReadFn,
    pub write: LayerWriteFn,
    pub write_stream: LayerWriteFn,
    pub write_redirect: LayerWriteFn,
    pub continue_write: LayerContinueWriteFn,
    pub delete: LayerDeleteFn,
    pub copy: LayerCopyFn,
    pub rename: LayerRenameFn,
    pub update_metadata: LayerUpdateMetadataFn,
    pub check_access: LayerCheckAccessFn,
    pub materialize: LayerReadFn,
    pub list_stream: LayerListStreamFn,
    pub list_versions: LayerListVersionsFn,
    pub get_latest_version: LayerReadFn,
    pub watch_directory: LayerWatchDirectoryFn,
    pub create_directory: LayerCreateDirectoryFn,
    pub delete_directory: LayerDeleteDirectoryFn,

    /// Connection management.
    pub probe: LayerConnectionOpFn,
    pub add_connection: LayerConnectionOpFn,
    pub remove_connection: LayerRemoveConnectionFn,
    pub list_connections: LayerListConnectionsFn,
    pub update_connection_credentials: LayerUpdateCredentialsFn,
    pub update_connection_attributes: LayerUpdateAttributesFn,
    pub authenticate_connection: LayerAuthenticateFn,

    /// Nullable for v19 vtables produced before this slot was assigned.
    pub update_layer_config: Option<
        unsafe extern "C" fn(
            state: *mut core::ffi::c_void,
            request: *const UpdateLayerConfigRequest,
            cancel: *const CancelTokenFFI,
            on_complete: OnComplete,
            user_data: *mut core::ffi::c_void,
        ),
    >,

    /// Cache invalidation hook. This is a named terminal slot rather than a
    /// normal operation because it is host-side cache maintenance.
    pub invalidate_cached_metadata_subtree: LayerInvalidateCachedMetadataSubtreeFn,

    pub replace_connection: LayerReplaceConnectionFn,

    // Spell out LayerWatchDirectoryPushFn so cbindgen recognizes the nullable
    // function pointer instead of emitting an opaque Option typedef.
    pub watch_directory_push: Option<
        unsafe extern "C" fn(
            owner: *const LayerHandle,
            request: *const WatchDirectoryRequest,
            cancel: *const CancelTokenFFI,
            sink: *const ChangeSink,
            on_complete: OnComplete,
            user_data: *mut core::ffi::c_void,
        ),
    >,

    // Spell out LayerCurrentAccessTokenFn so cbindgen recognizes the
    // nullable function pointer. Hosts refuse a vtable that leaves it NULL.
    pub current_access_token: Option<
        unsafe extern "C" fn(
            state: *mut core::ffi::c_void,
            request: *const CurrentAccessTokenRequest,
            cancel: *const CancelTokenFFI,
            on_complete: OnComplete,
            user_data: *mut core::ffi::c_void,
        ),
    >,

    /// Optional immutable build-time diagnostic. NULL reports no retained
    /// failure. This consumes one reserved slot without changing the layout.
    pub byte_cache_failure: Option<
        unsafe extern "C" fn(
            state: *mut core::ffi::c_void,
            target: *const Str,
            out: *mut *mut Error,
        ) -> *mut Error,
    >,

    /// Optional cached routing query, answered from published in-memory state
    /// without waiting; its answer MAY NOT BE CURRENT. NULL uses the async
    /// slot.
    pub root_info_for_cached: Option<
        unsafe extern "C" fn(
            state: *mut core::ffi::c_void,
            request: *const RootInfoForRequest,
            out: *mut *mut RootInfo,
            out_error: *mut *mut Error,
        ) -> bool,
    >,

    /// Reserved padding for additive growth pre-2.0.
    pub _reserved: [Option<unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut Error>; 10],
}

unsafe impl Sync for LayerVTableV1 {}

// ---------------------------------------------------------------------
// Slot-order gate (keystone): the C vtable slot list is derived
// mechanically from the Rust `Layer` trait, so drift fails CI rather
// than being caught — or missed — in review.
// ---------------------------------------------------------------------

#[cfg(test)]
mod slot_order {
    /// The 35 operational slots, in the exact order they must appear in
    /// `LayerVTableV1` after the C-only `drop` lifecycle slot. Kept as data
    /// so the test below can diff it against the live trait source while
    /// preserving the frozen order of older slots.
    pub(super) const OPERATIONAL_SLOTS: &[&str] = &[
        "name",
        "descriptor",
        "owned_targets",
        "root_info_for",
        "list_kinds",
        "list_address_roots",
        "stat",
        "read",
        "write",
        "write_stream",
        "write_redirect",
        "continue_write",
        "delete",
        "copy",
        "rename",
        "update_metadata",
        "check_access",
        "materialize",
        "list_stream",
        "list_versions",
        "get_latest_version",
        "watch_directory",
        "create_directory",
        "delete_directory",
        "probe",
        "add_connection",
        "remove_connection",
        "list_connections",
        "update_connection_credentials",
        "update_connection_attributes",
        "authenticate_connection",
        "update_layer_config",
        "invalidate_cached_metadata_subtree",
        "replace_connection",
        "watch_directory_push",
        "current_access_token",
        "byte_cache_failure",
        "root_info_for_cached",
    ];

    /// Extract the method names of `pub trait Layer` from the
    /// `ovstorage-layer` source, in source order. A deliberately small
    /// scanner (no `syn` build dependency): find the `trait Layer`
    /// block, then collect every `fn <ident>(` / `async fn <ident>(`
    /// declared at the block's top level (brace depth 1).
    fn layer_trait_methods() -> Vec<String> {
        // CARGO_MANIFEST_DIR is .../ovstorage-core/ovstorage-plugin.
        let src = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ovstorage-layer/src/traits.rs"
        );
        let text = std::fs::read_to_string(src).unwrap_or_else(|e| panic!("read {src}: {e}"));
        let start = text
            .find("pub trait Layer")
            .expect("`pub trait Layer` not found in traits.rs");
        let open = text[start..]
            .find('{')
            .map(|i| start + i + 1)
            .expect("trait body open brace");

        let mut methods = Vec::new();
        let mut depth = 1usize;
        let bytes = text.as_bytes();
        let mut i = open;
        // Track the start of the current line so we only pick up method
        // declarations at the trait's top level (depth 1).
        while i < bytes.len() && depth > 0 {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {
                    // The keyword scan slices `text` at byte offset `i`, so `i`
                    // must land on a UTF-8 char boundary — the trait body's doc
                    // comments contain multi-byte characters (e.g. an em dash).
                    // A continuation byte can never begin `fn`/`async fn`, so
                    // skipping it loses no method declaration.
                    if depth == 1 && text.is_char_boundary(i) {
                        let rest = &text[i..];
                        // Match `async fn <name>` or `fn <name>`, but not
                        // the inner `fn ` of an `async fn ` (which would
                        // otherwise double-count every async method).
                        let after_fn = rest.strip_prefix("async fn ").or_else(|| {
                            let preceded_by_async = text[..i].ends_with("async ");
                            (!preceded_by_async)
                                .then(|| rest.strip_prefix("fn "))
                                .flatten()
                        });
                        // Only match when the keyword begins a token
                        // (preceded by whitespace) to avoid matching
                        // inside idents.
                        let boundary = i == open || bytes[i - 1].is_ascii_whitespace();
                        if boundary && let Some(after) = after_fn {
                            let name: String = after
                                .chars()
                                .take_while(|c| c.is_alphanumeric() || *c == '_')
                                .collect();
                            if !name.is_empty() {
                                methods.push(name);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        methods
    }

    /// `Layer` trait methods excluded from the `OPERATIONAL_SLOTS` order
    /// check because they are host-side composition machinery, not
    /// operational slots. Most have no `OvStorage_LayerVTable` entry at all:
    /// `inner_layer` is the wrapper default-delegation hook — plugin layers
    /// are leaves on the host side, so it stays at its `None` default there —
    /// and `owning_target_for` resolves a connection op's target-layer name
    /// from the values that DO cross the ABI (`owned_targets` +
    /// `root_info_for`), so it needs no slot of its own.
    /// `invalidate_cached_subtree` is the same kind of hook as `inner_layer`:
    /// it walks the host-side wrapper chain to reach caches BELOW the layer
    /// that owns a notification drain, and a plugin layer is a leaf on that
    /// chain, so its default is a no-op there.
    /// `invalidate_cached_metadata_subtree` is NOT here: it has a vtable slot
    /// (a caller-visible verb that must reach a metadata cache loaded from a
    /// cdylib), so the drift gate covers it like every other slot.
    const NON_SLOT_METHODS: &[&str] = &[
        "inner_layer",
        "invalidate_cached_subtree",
        "owning_target_for",
        "supports_buffered_write_capture",
    ];

    #[test]
    fn vtable_slot_order_matches_layer_trait() {
        let mut methods: Vec<String> = layer_trait_methods()
            .into_iter()
            .filter(|method| !NON_SLOT_METHODS.contains(&method.as_str()))
            .collect();
        // New ABI slots append rather than moving older slots to follow the
        // trait's semantic grouping. Keep this relocation explicit so a
        // future trait method cannot silently reorder the frozen vtable.
        for appended in [
            "update_layer_config",
            "invalidate_cached_metadata_subtree",
            "replace_connection",
        ] {
            let slot = methods
                .iter()
                .position(|method| method == appended)
                .map(|index| methods.remove(index))
                .unwrap_or_else(|| panic!("`{appended}` not found in Layer trait"));
            methods.push(slot);
        }
        // Vtable-only slot: the exporter drives Layer::watch_directory;
        // there is no separate push method on the Rust trait.
        methods.push("watch_directory_push".to_owned());
        // The token query and build-time cache diagnostic follow the
        // vtable-only push slot.
        let token = methods
            .iter()
            .position(|method| method == "current_access_token")
            .map(|index| methods.remove(index))
            .expect("`current_access_token` not found in Layer trait");
        methods.push(token);
        let failure = methods
            .iter()
            .position(|method| method == "byte_cache_failure")
            .map(|index| methods.remove(index))
            .expect("`byte_cache_failure` not found in Layer trait");
        methods.push(failure);
        let cached_root = methods
            .iter()
            .position(|method| method == "root_info_for_cached")
            .map(|index| methods.remove(index))
            .expect("`root_info_for_cached` not found in Layer trait");
        methods.push(cached_root);
        assert_eq!(
            methods, OPERATIONAL_SLOTS,
            "OvStorage_LayerVTable slot list drifted from the Rust `Layer` \
             trait. Update `LayerVTableV1`, `OPERATIONAL_SLOTS`, and the v2 \
             thunks in lockstep — this is the ABI freeze point."
        );
    }

    #[test]
    fn push_watch_consumes_one_reserved_slot() {
        use super::*;
        use core::mem::{offset_of, size_of};

        // The inline spelling for cbindgen must match the public Rust alias.
        let _: fn(&LayerVTableV1) -> Option<LayerWatchDirectoryPushFn> =
            |vtable| vtable.watch_directory_push;
        assert_eq!(
            offset_of!(LayerVTableV1, watch_directory_push),
            offset_of!(LayerVTableV1, replace_connection) + size_of::<LayerReplaceConnectionFn>(),
        );
        assert_eq!(size_of::<LayerVTableV1>(), 51 * size_of::<usize>());
    }

    #[test]
    fn current_access_token_consumes_one_reserved_slot() {
        use super::*;
        use core::mem::{offset_of, size_of};

        let _: fn(&LayerVTableV1) -> Option<LayerCurrentAccessTokenFn> =
            |vtable| vtable.current_access_token;
        assert_eq!(OVSTORAGE_PLUGIN_ABI_V2_VERSION, 30);
        assert_eq!(
            offset_of!(LayerVTableV1, current_access_token),
            offset_of!(LayerVTableV1, watch_directory_push)
                + size_of::<Option<LayerWatchDirectoryPushFn>>(),
        );
        assert_eq!(
            offset_of!(LayerVTableV1, byte_cache_failure),
            offset_of!(LayerVTableV1, current_access_token)
                + size_of::<Option<LayerCurrentAccessTokenFn>>(),
        );
        assert_eq!(size_of::<LayerVTableV1>(), 51 * size_of::<usize>());
    }

    #[test]
    fn byte_cache_failure_consumes_one_reserved_slot() {
        use super::*;
        use core::mem::{offset_of, size_of};

        let _: fn(&LayerVTableV1) -> Option<LayerByteCacheFailureFn> =
            |vtable| vtable.byte_cache_failure;
        assert_eq!(
            offset_of!(LayerVTableV1, root_info_for_cached),
            offset_of!(LayerVTableV1, byte_cache_failure)
                + size_of::<Option<LayerByteCacheFailureFn>>(),
        );
        let _: fn(&LayerVTableV1) -> Option<LayerRootInfoForCachedFn> =
            |vtable| vtable.root_info_for_cached;
        assert_eq!(
            offset_of!(LayerVTableV1, _reserved),
            offset_of!(LayerVTableV1, root_info_for_cached)
                + size_of::<Option<LayerRootInfoForCachedFn>>(),
        );
        assert_eq!(
            size_of::<LayerVTableV1>() - offset_of!(LayerVTableV1, _reserved),
            10 * size_of::<Option<unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut Error>>(),
        );
        assert_eq!(size_of::<LayerVTableV1>(), 51 * size_of::<usize>());
    }
}
