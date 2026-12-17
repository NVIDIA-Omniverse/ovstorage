// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

// Backend change events
// ---------------------------------------------------------------------

/// Tag for [`BackendChangeEvent`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackendChangeEventTag {
    Object = 0,
    Lapsed = 1,
}

abi_discriminant!(BackendChangeEventTag: u32 { Object, Lapsed });

/// `BackendChangeEvent::Object` payload.
///
/// `mtime_unix_ms` is Unix milliseconds; ms precision is the
/// FFI-boundary clock contract.
#[repr(C)]
#[derive(Debug)]
pub struct BackendChangeEventObject {
    pub address: Str,
    /// A [`ChangeKind`] discriminant.
    pub kind: u32,
    /// Etag of the object after the change. Opaque precondition token.
    pub etag: Optional<Str>,
    /// Backend-specific version identifier when the notification
    /// carries it.
    pub version: Optional<Str>,
    /// Object size in bytes when the notification carries it.
    pub size: Optional<u64>,
    /// Last-modified time of the object after the change in Unix
    /// milliseconds, when the notification carries it.
    pub mtime_unix_ms: Optional<i64>,
    pub at_unix_ms: i64,
}

unsafe impl Send for BackendChangeEventObject {}

/// `BackendChangeEvent::Lapsed` payload: continuity was lost and changes
/// may have gone unobserved since `since_unix_ms` (absent when the gap
/// started at subscription open). The host relists to rebuild state.
#[repr(C)]
#[derive(Debug)]
pub struct BackendChangeEventLapsed {
    pub since_unix_ms: Optional<i64>,
}

unsafe impl Send for BackendChangeEventLapsed {}

/// One change event yielded by a [`BackendChangeStream`].
#[repr(C)]
#[derive(Debug)]
pub struct BackendChangeEvent {
    /// A [`BackendChangeEventTag`] discriminant.
    pub tag: u32,
    pub object: core::mem::MaybeUninit<BackendChangeEventObject>,
    pub lapsed: core::mem::MaybeUninit<BackendChangeEventLapsed>,
}

unsafe impl Send for BackendChangeEvent {}

impl BackendChangeEvent {
    pub fn from_object(value: BackendChangeEventObject) -> Self {
        Self {
            tag: BackendChangeEventTag::Object.to_raw(),
            object: core::mem::MaybeUninit::new(value),
            lapsed: core::mem::MaybeUninit::uninit(),
        }
    }
    pub fn from_lapsed(value: BackendChangeEventLapsed) -> Self {
        Self {
            tag: BackendChangeEventTag::Lapsed.to_raw(),
            object: core::mem::MaybeUninit::uninit(),
            lapsed: core::mem::MaybeUninit::new(value),
        }
    }
}

impl Drop for BackendChangeEvent {
    fn drop(&mut self) {
        unsafe {
            match BackendChangeEventTag::from_raw(self.tag) {
                Some(BackendChangeEventTag::Object) => self.object.assume_init_drop(),
                Some(BackendChangeEventTag::Lapsed) => self.lapsed.assume_init_drop(),
                // An unknown tag selects no initialized slot: release nothing.
                None => {}
            }
        }
    }
}

/// Drop a [`BackendChangeEvent`]'s active payload in place. Safe with
/// NULL. The pointee is caller-owned `out_item` storage.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`BackendChangeEvent`] produced by an ovstorage call.
/// Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_backend_change_event_free(
    value: *mut BackendChangeEvent,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

// ---------------------------------------------------------------------
// Streaming iterator shapes
//
// Two concrete stream types (`AuthEventStream`, `BackendChangeStream`)
// rather than a generic — C consumers get explicit named types.
// Shape: `(state, next_fn, drop_fn)`. `next_fn` writes item or error
// into out-pointers and returns [`StreamStep`]. The plugin must not
// retain `state` after `drop_fn` returns.
// ---------------------------------------------------------------------

/// Status returned by a stream's `next_fn`, as a `u32` discriminant (see
/// [`AbiDiscriminant`]).
///
/// Two error variants distinguish stream lifetime: [`Failed`](Self::Failed)
/// is terminal (the stream is exhausted, like a panic or unrecoverable
/// fault), while [`TransientError`](Self::TransientError) is non-terminal —
/// the error is a recoverable signal (e.g. an update-stream resync) and the
/// stream keeps producing. Terminal-on-error streams (the auth-event stream)
/// use only `Failed`; recoverable streams (the v2 update streams) use
/// `TransientError` for per-item errors.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StreamStep {
    /// `out_item` has been written; continue calling `next_fn`.
    Yielded = 0,
    /// Stream is exhausted; neither out-pointer is written. Subsequent
    /// calls are no-ops.
    Ended = 1,
    /// `out_error` written; the stream is now exhausted (terminal error).
    /// Subsequent calls are no-ops.
    Failed = 2,
    /// `out_error` written; the stream is NOT exhausted — the error is a
    /// recoverable signal and `next_fn` may be called again for further
    /// items.
    TransientError = 3,
}

abi_discriminant!(StreamStep: u32 { Yielded, Ended, Failed, TransientError });

/// Receive a change event by value, transferring ownership to the sink.
/// The consumer must return promptly and never call back into the producer.
pub type ChangeSinkOnEventFn =
    unsafe extern "C" fn(context: *mut core::ffi::c_void, event: BackendChangeEvent);

/// Finish a push watch: `Ended` carries a NULL error; `Failed` carries an
/// owned heap [`Error`] that the sink reclaims via `abi_unbox`.
/// No other [`StreamStep`] value is valid here.
pub type ChangeSinkOnTerminalFn =
    unsafe extern "C" fn(context: *mut core::ffi::c_void, step: u32, error: *mut Error);

/// Consumer callbacks for an owner-driven directory watch.
///
/// The producer copies this value during the open's synchronous prologue,
/// before `on_complete` returns. No `on_event` may run before the open's
/// `on_complete` returns. Events are serialized and ordered per sink, and
/// each event is transferred by value to `on_event`, which owns it.
/// Exactly one `on_terminal` follows the last event of a successful open:
/// `Ended` with a NULL error, or `Failed` with an owned heap [`Error`] that
/// the sink reclaims via `abi_unbox`. Cancellation triggers `on_terminal`
/// promptly. The consumer's `on_event` returns promptly and never calls
/// back into the producer.
///
/// The consumer keeps `context` and both callbacks valid until
/// `on_terminal` returns. Callbacks may run on producer threads, subject
/// to the per-sink serialization above. Set `struct_size` to
/// `sizeof(ChangeSink)` and initialize every reserved pointer to NULL.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ChangeSink {
    pub struct_size: usize,
    pub context: *mut core::ffi::c_void,
    pub on_event: ChangeSinkOnEventFn,
    pub on_terminal: ChangeSinkOnTerminalFn,
    pub _reserved: [*mut core::ffi::c_void; 4],
}

// SAFETY: the consumer guarantees callback/context validity across producer
// threads; the producer guarantees serialized delivery for each sink.
unsafe impl Send for ChangeSink {}
unsafe impl Sync for ChangeSink {}

/// `next_fn` signature for [`AuthEventStream`].
pub type AuthEventNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut AuthEvent,
    out_error: *mut Error,
) -> u32;

/// `drop_fn` signature shared by every stream type.
pub type StreamDropFn = unsafe extern "C" fn(state: *mut core::ffi::c_void);

/// Plugin-emitted iterator yielding `AuthEvent`s. `state` is opaque
/// plugin-owned data; `next_fn` and `drop_fn` are non-null.
#[repr(C)]
pub struct AuthEventStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: AuthEventNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for AuthEventStream {}

impl Drop for AuthEventStream {
    fn drop(&mut self) {
        // SAFETY: `drop_fn` is valid for the lifetime of `state`.
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// `next_fn` signature for [`BackendChangeStream`].
pub type BackendChangeNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut BackendChangeEvent,
    out_error: *mut Error,
) -> u32;

/// Plugin-emitted iterator over `Result<BackendChangeEvent>`.
///
/// **Cancellation contract:** `next_fn` takes no cancel argument by
/// design — cancellation flows through the token the host passed to
/// `watch_directory` at open, which is now guaranteed live for the stream's
/// whole lifetime (the host retains its `CancelTokenHandle` and the plugin
/// retains the matching `CancelTokenLocal` guard in the stream state, rather
/// than dropping them when the open returns). A plugin change stream therefore
/// MUST poll that open-time token between blocking waits so a host cancel can
/// interrupt a parked `next()`; a `next()` that blocks without polling its
/// token cannot be preempted (inherent to a pull iterator). Dropping the
/// stream runs `drop_fn`, which tears down the transport subscription.
#[repr(C)]
pub struct BackendChangeStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: BackendChangeNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for BackendChangeStream {}

impl Drop for BackendChangeStream {
    fn drop(&mut self) {
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// Reclaim a heap-allocated [`AuthEventStream`] returned through a
/// `FactoryAuthenticateCallback`. Drives `drop_fn` exactly once
/// before releasing the outer allocation. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an
/// ovstorage call. Passing a non-heap pointer is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_auth_event_stream_free(value: *mut AuthEventStream) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

/// Reclaim a heap-allocated [`BackendChangeStream`] returned through
/// a `BackendChangeStreamCallback`. Drives `drop_fn` exactly once
/// before releasing the outer allocation. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an
/// ovstorage call. Passing a non-heap pointer is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_backend_change_stream_free(
    value: *mut BackendChangeStream,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------
// Backend address-roots change events
// ---------------------------------------------------------------------

/// Tag for [`BackendAddressRootsChange`]. Mirrors the variants of the
/// crate-root `AddressRootsChange` enum.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackendAddressRootsChangeTag {
    Snapshot = 0,
    Added = 1,
    Removed = 2,
}

abi_discriminant!(BackendAddressRootsChangeTag: u32 { Snapshot, Added, Removed });

/// One frame in a [`BackendAddressRootsStream`]. All three variants
/// carry the same payload shape — a list of address-root entries —
/// so a single discriminated struct (no MaybeUninit union) suffices.
#[repr(C)]
pub struct BackendAddressRootsChange {
    /// A [`BackendAddressRootsChangeTag`] discriminant.
    pub tag: u32,
    pub roots: List<AddressRootEntry>,
}

unsafe impl Send for BackendAddressRootsChange {}

/// Drop a [`BackendAddressRootsChange`] in place. Safe with NULL. The
/// pointee is caller-owned `out_item` storage.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`BackendAddressRootsChange`] produced by an ovstorage call.
/// Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_backend_address_roots_change_free(
    value: *mut BackendAddressRootsChange,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// `next_fn` signature for [`BackendAddressRootsStream`].
pub type BackendAddressRootsNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut BackendAddressRootsChange,
    out_error: *mut Error,
) -> u32;

/// Plugin-emitted iterator over `Result<BackendAddressRootsChange>`.
/// Address-root deltas are coarse-grained and infrequent; the host
/// drives the iterator from a per-connection task that wakes on each
/// pushed frame.
#[repr(C)]
pub struct BackendAddressRootsStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: BackendAddressRootsNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for BackendAddressRootsStream {}

impl Drop for BackendAddressRootsStream {
    fn drop(&mut self) {
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// Reclaim a heap-allocated [`BackendAddressRootsStream`] returned
/// through a `BackendWatchAddressRootsCallback`. Drives `drop_fn`
/// exactly once before releasing the outer allocation. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an
/// ovstorage call. Passing a non-heap pointer is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_backend_address_roots_stream_free(
    value: *mut BackendAddressRootsStream,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------

#[cfg(test)]
mod sink_layout {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn change_sink_is_copyable_across_threads_with_c_layout() {
        fn assert_copy_send_sync<T: Copy + Send + Sync>() {}
        assert_copy_send_sync::<ChangeSink>();

        let word = size_of::<usize>();
        assert_eq!(offset_of!(ChangeSink, struct_size), 0);
        assert_eq!(offset_of!(ChangeSink, context), word);
        assert_eq!(offset_of!(ChangeSink, on_event), 2 * word);
        assert_eq!(offset_of!(ChangeSink, on_terminal), 3 * word);
        assert_eq!(offset_of!(ChangeSink, _reserved), 4 * word);
        assert_eq!(size_of::<ChangeSink>(), 8 * word);
    }
}
