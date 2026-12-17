// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! repr(C) shadow types for the ABI-v2 *introspection* and
//! *connection-management* surfaces — the answers the Layer vtable's
//! synchronous slots (`root_info_for`, `list_kinds`,
//! `list_address_roots`, `list_connections`) and the connection ops
//! return. Object-operation request/result types reuse the shared FFI
//! values; these types carry Layer-specific introspection state.
//!
//! Names are unprefixed; cbindgen adds the `OvStoragePlugin_` prefix at
//! header-emit time. Ownership follows the crate convention: every
//! allocation carries a matching free function or rides a parent's
//! `Drop`.

use super::super::*;

// ---------------------------------------------------------------------
// Per-root introspection (`root_info_for`, `list_address_roots`)
// ---------------------------------------------------------------------

/// Whether a root can serve efficient random-access range reads.
/// Mirrors `ovstorage_layer::RangeReadStrategy`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RangeReadStrategy {
    Native = 0,
    CachedReadThrough = 1,
    MaterializeOnly = 2,
    Unsupported = 3,
}

abi_discriminant!(RangeReadStrategy: u32 {
    Native,
    CachedReadThrough,
    MaterializeOnly,
    Unsupported,
});

/// Whether a root is presented to listings. Mirrors
/// `ovstorage_layer::AddressVisibility`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddressVisibility {
    Visible = 0,
    Hidden = 1,
    Suppressed = 2,
}

abi_discriminant!(AddressVisibility: u32 { Visible, Hidden, Suppressed });

/// Tag for [`AliasSource`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AliasSourceTag {
    Static = 0,
    Runtime = 1,
    BrokerDelivered = 2,
}

abi_discriminant!(AliasSourceTag: u32 { Static, Runtime, BrokerDelivered });

/// Provenance of an alias edge. Mirrors `ovstorage_layer::AliasSource`.
#[repr(C)]
pub struct AliasSource {
    /// An [`AliasSourceTag`] discriminant.
    pub tag: u32,
    /// `Static` payload: the config layer that declared the alias.
    /// A [`ConfigLayer`] discriminant.
    pub layer: u32,
    /// `Runtime` payload: whether the runtime alias is persisted.
    pub persisted: bool,
    /// `BrokerDelivered` payload: the principal the broker delivered for.
    pub broker_principal: Optional<Str>,
}

unsafe impl Send for AliasSource {}

/// Tag for [`AliasState`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AliasStateTag {
    Live = 0,
    Dangling = 1,
    ChainTooLong = 2,
}

abi_discriminant!(AliasStateTag: u32 { Live, Dangling, ChainTooLong });

/// Resolution state of an alias root. Mirrors
/// `ovstorage_layer::AliasState`.
#[repr(C)]
pub struct AliasState {
    /// An [`AliasStateTag`] discriminant.
    pub tag: u32,
    /// `ChainTooLong` payload: human-readable reason.
    pub reason: Optional<Str>,
}

unsafe impl Send for AliasState {}

/// Tag for [`RouteSource`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RouteSourceTag {
    Static = 0,
    ConnectionContributed = 1,
    BrokerDelivered = 2,
    Alias = 3,
}

abi_discriminant!(RouteSourceTag: u32 { Static, ConnectionContributed, BrokerDelivered, Alias });

/// How a root entered the routing table. Mirrors
/// `ovstorage_layer::RouteSource`. A single discriminated struct (no
/// `MaybeUninit` union) keeps the layout legible for C consumers; only
/// the fields named by `tag` carry meaning.
#[repr(C)]
pub struct RouteSource {
    /// A [`RouteSourceTag`] discriminant.
    pub tag: u32,
    /// `Static` payload: declaring config layer.
    /// A [`ConfigLayer`] discriminant.
    pub layer: u32,
    /// `ConnectionContributed` / `BrokerDelivered` payload.
    pub connection_id: Optional<ConnectionId>,
    /// `BrokerDelivered` payload: delivering principal.
    pub broker_principal: Optional<Str>,
    /// `Alias` payload: rewrite destination URL.
    pub alias_to: Optional<Str>,
    /// `Alias` payload: provenance of the alias edge.
    pub alias_source: Optional<AliasSource>,
}

unsafe impl Send for RouteSource {}

/// How a client secures the channel to a service endpoint. Mirrors
/// `ovstorage_layer::TransportSecurity`. Zero is `Default`: TLS except on a
/// loopback endpoint.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportSecurity {
    Default = 0,
    Required = 1,
    Plaintext = 2,
}

abi_discriminant!(TransportSecurity: u32 { Default, Required, Plaintext });

/// Where a service entry comes from; provenance only. Mirrors
/// `ovstorage_layer::ServiceSource`. Discriminant 1 is unassigned and stays
/// unused.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceSource {
    Discovered = 0,
    Declared = 2,
}

abi_discriminant!(ServiceSource: u32 { Discovered, Declared });

/// One service a provider associates with a root, carried in
/// [`RootInfo::services`]. Mirrors the provider-set fields of
/// `ovstorage_layer::ServiceEntry`.
///
/// The host stamps the realm, the auth connection and the provider name when
/// it converts the root to its public form; a provider states at most the
/// realm it expects in `requested_realm`, and the host drops the entry when
/// that differs from the realm it stamps. `kind` is the transport-defined
/// identifier: for `grpc`, the fully-qualified service name.
///
/// `tls` and `source` cross as raw `u32` discriminants (see
/// [`AbiDiscriminant`]). The host drops an entry whose value it does not
/// know, with a WARN.
#[repr(C)]
pub struct ServiceEntry {
    pub kind: Str,
    pub endpoint: Str,
    pub transport: Str,
    /// A [`TransportSecurity`] discriminant.
    pub tls: u32,
    /// A [`ServiceSource`] discriminant.
    pub source: u32,
    pub requested_realm: Optional<Str>,
    pub metadata: UserMetadata,
    /// Zero. Room for later fields without changing the element stride.
    pub _reserved: [*mut core::ffi::c_void; 4],
}

unsafe impl Send for ServiceEntry {}

/// Per-root introspection answer. Mirrors `ovstorage_layer::RootInfo`.
/// Returned by the `root_info_for` vtable slot and carried in
/// [`RootInfoSnapshot`] / [`RootInfoChange`].
#[repr(C)]
pub struct RootInfo {
    pub struct_size: usize,
    /// Post-alias canonical root URL.
    pub root: Str,
    pub display_name: Optional<Str>,
    pub layer_kind: Str,
    pub connection_id: Optional<ConnectionId>,
    pub capabilities: Capabilities,
    /// A [`RangeReadStrategy`] discriminant.
    pub range_read_strategy: u32,
    pub source: RouteSource,
    pub visible: bool,
    /// An [`AddressVisibility`] discriminant.
    pub visibility: u32,
    pub alias_state: Optional<AliasState>,
    pub icon: Optional<Bytes>,
    pub user_metadata: UserMetadata,
    /// Instance name of the Layer owning connections for this root (the
    /// `ConnectionKey.target` connection ops route by). Reported alongside
    /// `connection_id` so a caller resolves both from one `root_info_for`, and
    /// so a loaded composite plugin's internal owning backend crosses the ABI.
    ///
    /// APPENDED AT THE TAIL, consuming three `_reserved` slots (an
    /// `Optional<Str>` is 24 bytes), so `size_of::<RootInfo>()` is UNCHANGED
    /// and every prior field keeps its offset. A plugin built against the
    /// earlier v7 header (no `owning_target`) zeroes those bytes as part of
    /// `_reserved`, and a zeroed `Optional` decodes as absent (`present ==
    /// false` → `None`) — so no ABI version bump is required and mixed builds
    /// stay memory-safe. The `layout_is_frozen` assertion below pins this.
    pub owning_target: Optional<Str>,
    /// Requests match this root with an ASCII fold of the canonical path.
    /// Folding is for comparison only; addresses keep the caller's spelling.
    ///
    /// APPENDED AT THE TAIL, consuming one reserved pointer slot with seven
    /// padding bytes. The total size and every prior field offset stay fixed.
    /// An older producer zeroes this slot, which decodes as `false` (exact
    /// matching). A bool imposes no release obligation on an older consumer,
    /// so no `OVSTORAGE_PLUGIN_ABI_V2_VERSION` bump is required.
    pub case_insensitive: bool,
    /// Services associated with this root, set by the Layer that originates
    /// each entry. Consumers filter the list by `(transport, kind)`.
    ///
    /// Takes two reserved pointer slots (a `List` is a pointer and a length),
    /// so the struct size and every prior offset stay fixed. The list owns its
    /// entries, which a host built before it would leak, so it rides
    /// `OVSTORAGE_PLUGIN_ABI_V2_VERSION` 28.
    pub services: List<ServiceEntry>,
    /// When the provider last obtained `services`, in nanoseconds since the
    /// Unix epoch; 0 when it never did. Takes one reserved pointer slot.
    pub services_refreshed_at_unix_nanos: u64,
    /// Route-property flags in the last reserved tail slot. On supported
    /// 64-bit platforms this preserves size, alignment and preceding offsets.
    /// Bit 0 (`READS_IN_PLACE`) advertises local content read in place. Zero
    /// means not advertised; other bits are reserved. Producers zero unknown
    /// bits and consumers ignore them. This word carries no ownership.
    pub flags: u64,
}

impl RootInfo {
    /// [`RootInfo::flags`] bit 0: the root's content is local and read in
    /// place. Mirrors `ovstorage_layer::RootInfo::reads_in_place`.
    pub const READS_IN_PLACE: u64 = 1 << 0;
}

/// Freeze the `#[repr(C)] RootInfo` binary layout: `owning_target` consumes
/// three of the eight original reserved slots, `case_insensitive` plus
/// padding one, `services` two, `services_refreshed_at_unix_nanos` one and
/// `flags` the last. The tail budget and all preceding offsets stay fixed.
/// Layout changes require a deliberate `OVSTORAGE_PLUGIN_ABI_V2_VERSION`
/// decision.
/// cbindgen:ignore
const _: () = {
    // owning_target (24) + bool and padding (8) + services (16) +
    // services_refreshed_at_unix_nanos (8) + flags (8) preserves the original
    // _reserved[8] (64 bytes) tail budget.
    assert!(core::mem::size_of::<Optional<Str>>() == 24);
    assert!(core::mem::size_of::<List<ServiceEntry>>() == 16);
    assert!(
        core::mem::offset_of!(RootInfo, services)
            == core::mem::offset_of!(RootInfo, case_insensitive) + 8
    );
    assert!(
        core::mem::offset_of!(RootInfo, services_refreshed_at_unix_nanos)
            == core::mem::offset_of!(RootInfo, services) + 16
    );
    assert!(
        core::mem::offset_of!(RootInfo, flags)
            == core::mem::offset_of!(RootInfo, services_refreshed_at_unix_nanos) + 8
    );
    assert!(
        core::mem::offset_of!(RootInfo, owning_target)
            == core::mem::offset_of!(RootInfo, user_metadata)
                + core::mem::size_of::<UserMetadata>()
    );
    assert!(
        core::mem::offset_of!(RootInfo, case_insensitive)
            == core::mem::offset_of!(RootInfo, owning_target) + 24
    );
    assert!(
        core::mem::size_of::<RootInfo>() == core::mem::offset_of!(RootInfo, owning_target) + 64
    );
};

unsafe impl Send for RootInfo {}

/// Release the nested allocations of a [`RootInfo`] in place, written by
/// the `root_info_for` out-pointer (caller-owned storage). Safe with
/// NULL. The `RootInfo` storage itself is not released.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`RootInfo`] produced by an ovstorage call. Double-freeing is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_root_info_free(value: *mut RootInfo) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// Complete snapshot of the roots reachable through a Layer, returned
/// by `list_address_roots`. `updates` mirrors whether the slot also
/// produced a [`RootInfoChangeStream`]; the host consults it to decide
/// whether to drain a follow-on stream.
#[repr(C)]
pub struct RootInfoSnapshot {
    pub roots: List<RootInfo>,
    pub updates: bool,
}

unsafe impl Send for RootInfoSnapshot {}

/// Release the nested allocations of a [`RootInfoSnapshot`] in place
/// (caller-owned `out_snapshot` storage). Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`RootInfoSnapshot`] produced by an ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_root_info_snapshot_free(value: *mut RootInfoSnapshot) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// Tag for [`RootInfoChange`]. Mirrors `ovstorage_layer::RootInfoChange`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RootInfoChangeTag {
    Snapshot = 0,
    Added = 1,
    Removed = 2,
    Updated = 3,
}

abi_discriminant!(RootInfoChangeTag: u32 { Snapshot, Added, Removed, Updated });

/// One frame in a [`RootInfoChangeStream`]. All variants carry the same
/// payload shape — a list of roots — so a single discriminated struct
/// suffices.
#[repr(C)]
pub struct RootInfoChange {
    /// A [`RootInfoChangeTag`] discriminant.
    pub tag: u32,
    pub roots: List<RootInfo>,
}

unsafe impl Send for RootInfoChange {}

/// Drop a [`RootInfoChange`] in place. Safe with NULL. The pointee is
/// caller-owned `out_item` storage.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`RootInfoChange`] produced by an ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_root_info_change_free(value: *mut RootInfoChange) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// `next_fn` signature for [`RootInfoChangeStream`].
pub type RootInfoChangeNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut RootInfoChange,
    out_error: *mut Error,
) -> u32;

/// Plugin-emitted iterator over `Result<RootInfoChange>` — the
/// `list_address_roots` update channel. Same `(state, next_fn, drop_fn)`
/// pull shape as [`BackendChangeStream`].
#[repr(C)]
pub struct RootInfoChangeStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: RootInfoChangeNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for RootInfoChangeStream {}

impl Drop for RootInfoChangeStream {
    fn drop(&mut self) {
        // SAFETY: `drop_fn` is valid for the lifetime of `state`.
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// Reclaim a heap-allocated [`RootInfoChangeStream`]. Drives `drop_fn`
/// exactly once before releasing the outer allocation. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an
/// ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_root_info_change_stream_free(
    value: *mut RootInfoChangeStream,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------
// Connection introspection (`list_connections`)
// ---------------------------------------------------------------------

/// Complete snapshot of the connections owned beneath a Layer, returned
/// by `list_connections`. Reuses the existing [`Connection`] shadow.
#[repr(C)]
pub struct ConnectionSnapshot {
    pub connections: List<Connection>,
    pub updates: bool,
}

unsafe impl Send for ConnectionSnapshot {}

/// Release the nested allocations of a [`ConnectionSnapshot`] in place
/// (caller-owned `out_snapshot` storage). Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`ConnectionSnapshot`] produced by an ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_connection_snapshot_free(value: *mut ConnectionSnapshot) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// Tag for [`ConnectionChange`]. Mirrors
/// `ovstorage_layer::ConnectionChange`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConnectionChangeTag {
    Added = 0,
    Removed = 1,
    Updated = 2,
    Snapshot = 3,
}

abi_discriminant!(ConnectionChangeTag: u32 { Added, Removed, Updated, Snapshot });

/// One frame in a [`ConnectionChangeStream`]. `Added` / `Updated` carry
/// a single connection in `connection`; `Snapshot` carries the full set
/// in `connections`; `Removed` carries only `removed_id`.
#[repr(C)]
pub struct ConnectionChange {
    /// A [`ConnectionChangeTag`] discriminant.
    pub tag: u32,
    pub connection: Optional<Connection>,
    pub connections: List<Connection>,
    pub removed_id: Optional<ConnectionId>,
}

unsafe impl Send for ConnectionChange {}

/// Drop a [`ConnectionChange`] in place. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must point at a valid, properly aligned
/// [`ConnectionChange`] produced by an ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_connection_change_free(value: *mut ConnectionChange) {
    unsafe {
        if value.is_null() {
            return;
        }
        std::ptr::drop_in_place(value);
    }
}

/// `next_fn` signature for [`ConnectionChangeStream`].
pub type ConnectionChangeNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut ConnectionChange,
    out_error: *mut Error,
) -> u32;

/// Plugin-emitted iterator over `Result<ConnectionChange>` — the
/// `list_connections` update channel.
#[repr(C)]
pub struct ConnectionChangeStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: ConnectionChangeNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for ConnectionChangeStream {}

impl Drop for ConnectionChangeStream {
    fn drop(&mut self) {
        // SAFETY: `drop_fn` is valid for the lifetime of `state`.
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// Reclaim a heap-allocated [`ConnectionChangeStream`]. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an
/// ovstorage call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_connection_change_stream_free(
    value: *mut ConnectionChangeStream,
) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------
// Streamed object results (`list_stream`, `list_versions`)
// ---------------------------------------------------------------------

/// `next_fn` signature for [`ListEntryStream`].
pub type ListEntryNextFn = unsafe extern "C" fn(
    state: *mut core::ffi::c_void,
    out_item: *mut ObjectInfo,
    out_error: *mut Error,
) -> u32;

/// Plugin-emitted iterator over `Result<ObjectInfo>` from `list_stream` and
/// `list_versions`. No continuation token crosses this surface: a plugin that
/// enumerates in pages fetches the next page inside `next_fn` when the
/// current one is exhausted.
///
/// **Cancellation contract:** `next_fn` takes no cancel argument by
/// design — cancellation flows through the token the host passed to
/// `list_stream` at open, which is guaranteed live for the stream's whole
/// lifetime (the host retains its `CancelTokenHandle` and the plugin retains
/// the matching `CancelTokenLocal` guard in the stream state, rather than
/// dropping them when the open returns). A plugin list stream therefore MUST
/// poll that open-time token between blocking waits so a host cancel can
/// interrupt a parked `next()`; a `next()` that blocks without polling its
/// token cannot be preempted (inherent to a pull iterator). Dropping the
/// stream runs `drop_fn`, which tears down the listing walk.
#[repr(C)]
pub struct ListEntryStream {
    pub state: *mut core::ffi::c_void,
    pub next_fn: ListEntryNextFn,
    pub drop_fn: StreamDropFn,
}

unsafe impl Send for ListEntryStream {}

impl Drop for ListEntryStream {
    fn drop(&mut self) {
        // SAFETY: `drop_fn` is valid for the lifetime of `state`.
        unsafe { (self.drop_fn)(self.state) }
    }
}

/// Reclaim a heap-allocated [`ListEntryStream`]. Drives `drop_fn` exactly
/// once before releasing the outer allocation. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be a heap pointer produced by an ovstorage
/// call. Passing a non-heap pointer is UB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_list_entry_stream_free(value: *mut ListEntryStream) {
    unsafe {
        if value.is_null() {
            return;
        }
        crate::ffi::abi_alloc::abi_box_free(value);
    }
}

// ---------------------------------------------------------------------
// Connection-management request payloads
// ---------------------------------------------------------------------

/// `(target, id)` connection identity. `target` names the owning Layer;
/// `id` is unique within it. Mirrors `ovstorage_layer::ConnectionKey`.
#[repr(C)]
pub struct ConnectionKey {
    pub target: Str,
    pub id: Str,
}

unsafe impl Send for ConnectionKey {}

/// Request to create or probe a connection on a specific Layer. `target`
/// names the owning Layer; the embedded [`ConnectionRequest`] carries
/// the kind-specific config + credentials. Mirrors
/// `ovstorage_layer::LayerConnectionRequest`.
#[repr(C)]
pub struct LayerConnectionRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub target: Str,
    pub connection: ConnectionRequest,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for LayerConnectionRequest {}

/// Request payload for the `remove_connection` slot: the standard
/// `{struct_size, extensions}` request prefix around the `(target, id)`
/// [`ConnectionKey`], so producer-stamped extensions cross this slot like
/// every other Layer operation. Mirrors
/// `Request<ovstorage_layer::ConnectionKey>`.
#[repr(C)]
pub struct RemoveConnectionRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub key: ConnectionKey,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for RemoveConnectionRequest {}

/// Independently-optional patch applied by `update_connection_attributes`
/// (absent field = leave unchanged). Mirrors
/// `ovstorage_layer::AttributePatch`. Credentials never appear here; they
/// flow only through `update_connection_credentials`.
#[repr(C)]
pub struct AttributePatch {
    pub display_name: Optional<Str>,
    pub access_mode: Optional<Str>,
    pub visible: Optional<bool>,
    /// Keys to set or overwrite.
    pub set_user_metadata: KeyValueList,
    /// Keys to delete.
    pub remove_user_metadata: List<Str>,
}

unsafe impl Send for AttributePatch {}

/// Request payload for the `authenticate_connection` slot. Mirrors
/// `ovstorage_layer::AuthenticateRequest`.
#[repr(C)]
pub struct AuthenticateRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub key: ConnectionKey,
    pub capability: InteractiveAuthCapabilityV1,
    pub auto_open_browser: bool,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for AuthenticateRequest {}

/// Request payload for the `update_connection_credentials` slot. Mirrors
/// `ovstorage_layer::UpdateConnectionCredentialsRequest`.
#[repr(C)]
pub struct UpdateConnectionCredentialsRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub key: ConnectionKey,
    pub credentials: SecretBundle,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for UpdateConnectionCredentialsRequest {}

/// Request payload for the `update_connection_attributes` slot. Mirrors
/// `ovstorage_layer::UpdateConnectionAttributesRequest`.
#[repr(C)]
pub struct UpdateConnectionAttributesRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub key: ConnectionKey,
    pub patch: AttributePatch,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for UpdateConnectionAttributesRequest {}

/// Request payload for the `replace_connection` slot. Mirrors
/// `ovstorage_layer::ReplaceConnectionRequest`.
#[repr(C)]
pub struct ReplaceConnectionRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    /// Identity of the incumbent connection.
    pub key: ConnectionKey,
    /// Configuration and credentials for the successor connection.
    pub connection: ConnectionRequest,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for ReplaceConnectionRequest {}

/// Request payload for the `current_access_token` slot: the standard
/// `{struct_size, extensions}` request prefix around the `(target, id)`
/// [`ConnectionKey`]. Mirrors `Request<ovstorage_layer::ConnectionKey>`.
#[repr(C)]
pub struct CurrentAccessTokenRequest {
    pub struct_size: usize,
    pub extensions: *const Extensions,
    pub key: ConnectionKey,
    pub _reserved: [*mut core::ffi::c_void; 8],
}

unsafe impl Send for CurrentAccessTokenRequest {}

/// Result payload of the `current_access_token` slot. Mirrors
/// `ovstorage_layer::AccessToken`.
///
/// `access_token` is secret: the receiver never logs it and releases the
/// payload with [`ovstorage_plugin_access_token_free`], which zeroes the
/// token bytes before freeing them. `expires_at_unix_nanos` is 0 when the
/// token does not expire. `generation` is the connection's token generation
/// (see `HostCallbacks::token_rotated`). Readers check `struct_size` before
/// reading a field appended later.
#[repr(C)]
pub struct AccessToken {
    pub struct_size: usize,
    pub access_token: Str,
    pub expires_at_unix_nanos: u64,
    pub generation: u64,
    pub _reserved: [*mut core::ffi::c_void; 4],
}

unsafe impl Send for AccessToken {}

/// Zero and release an [`AccessToken`] result payload: the token bytes, then
/// the envelope. Safe with NULL.
///
/// # Safety
///
/// `value`, when non-null, must be an [`AccessToken`] envelope minted through
/// the ABI allocator by a `current_access_token` slot and not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ovstorage_plugin_access_token_free(value: *mut AccessToken) {
    if value.is_null() {
        return;
    }
    // SAFETY: the caller hands over a live, ABI-allocated envelope.
    unsafe {
        let token = &mut (*value).access_token;
        if !token.ptr.is_null() {
            core::ptr::write_bytes(token.ptr, 0, token.len);
        }
        drop(crate::ffi::abi_alloc::abi_unbox(value));
    }
}

#[cfg(test)]
mod tests {
    use crate::ffi::{ConnectionKey, ConnectionRequest, Extensions, ReplaceConnectionRequest};
    use core::ffi::c_void;
    use core::mem::{offset_of, size_of};

    #[test]
    fn replace_connection_request_layout() {
        assert_eq!(offset_of!(ReplaceConnectionRequest, struct_size), 0);
        assert_eq!(
            offset_of!(ReplaceConnectionRequest, extensions),
            size_of::<usize>()
        );
        let key_offset = size_of::<usize>() + size_of::<*const Extensions>();
        assert_eq!(offset_of!(ReplaceConnectionRequest, key), key_offset);
        let connection_offset = key_offset + size_of::<ConnectionKey>();
        assert_eq!(
            offset_of!(ReplaceConnectionRequest, connection),
            connection_offset
        );
        let reserved_offset = connection_offset + size_of::<ConnectionRequest>();
        assert_eq!(
            offset_of!(ReplaceConnectionRequest, _reserved),
            reserved_offset
        );
        assert_eq!(
            size_of::<ReplaceConnectionRequest>(),
            reserved_offset + size_of::<[*mut c_void; 8]>()
        );

        fn assert_send<T: Send>() {}
        assert_send::<ReplaceConnectionRequest>();
    }
}
