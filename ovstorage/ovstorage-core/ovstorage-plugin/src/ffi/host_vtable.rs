// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

// Host callbacks
// ---------------------------------------------------------------------

/// Composite key for `HostCallbacks::secret_*` (
/// `(backend_kind, connection_id, field) → SecretBytes`).
#[repr(C)]
#[derive(Debug)]
pub struct SecretKey {
    pub backend_kind: Str,
    pub connection_id: ConnectionId,
    pub field: Str,
}

unsafe impl Send for SecretKey {}

/// `secret_get` callback. Writes `Optional::some(value)` on hit,
/// `Optional::none()` on miss; returns a non-null `Error` on
/// host-side secret-store failure.
pub type HostSecretGetFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    key: *const SecretKey,
    out_value: *mut Optional<SecretBytes>,
) -> *mut Error;

/// `secret_put` callback.
pub type HostSecretPutFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    key: *const SecretKey,
    value: *const SecretBytes,
) -> *mut Error;

/// `secret_delete` callback.
pub type HostSecretDeleteFn =
    unsafe extern "C" fn(host_state: *mut core::ffi::c_void, key: *const SecretKey) -> *mut Error;

/// Function the host calls (at most once) under the per-
/// `(backend_kind, connection_id)` lock inside either auth-refresh callback.
pub type HostRefreshFn = unsafe extern "C" fn(refresh_state: *mut core::ffi::c_void) -> *mut Error;

/// `auth_refresh_lock_with_refresh` callback. The host acquires the
/// per-`(backend_kind, connection_id)` lock, re-checks freshness
/// against `freshness_window_ms`, and invokes `refresh_fn` only when
/// the snapshot is stale. This legacy callback preserves serialization and
/// may wait indefinitely; its ABI guarantees no acquisition bound. The Rust
/// wrapper prefers `auth_refresh_lock_try_with_refresh` when present and
/// otherwise delegates to this serialized callback. The acquisition timeout
/// applies only when the bounded slot is present.
pub type HostAuthRefreshLockFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    backend_kind: *const Str,
    connection_id: *const ConnectionId,
    freshness_window_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: HostRefreshFn,
) -> *mut Error;

/// `auth_refresh_lock_try_with_refresh` callback. The host waits at most
/// `lock_timeout_ms` for the per-`(backend_kind, connection_id)` lock.
/// If it is still held elsewhere, the host writes false to `out_acquired`,
/// does not call `refresh_fn`, and returns null. Otherwise it writes true
/// and behaves like `auth_refresh_lock_with_refresh`: it re-checks freshness
/// against `freshness_window_ms` and invokes `refresh_fn` at most once.
/// `out_acquired` is meaningful only when the callback returns null; on
/// failure the returned `Error` takes precedence over the output value.
pub type HostAuthRefreshTryLockFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    backend_kind: *const Str,
    connection_id: *const ConnectionId,
    freshness_window_ms: u64,
    lock_timeout_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: HostRefreshFn,
    out_acquired: *mut bool,
) -> *mut Error;

/// Severity of a plugin-emitted log event. Matches the canonical
/// `tracing` ordering so a Rust `tracing::Level` casts directly.
/// Unknown future values map to `Info` host-side.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LogLevelV1 {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

/// Typed shadow of span kind bytes. Unknown values map to `Internal` host-side.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpanKindV1 {
    Internal = 0,
    Server = 1,
    Client = 2,
    Producer = 3,
    Consumer = 4,
}

/// Typed shadow of span status bytes. Unknown values map to `Unset` host-side.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpanStatusV1 {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

/// Typed shadow of attribute kind bytes. The host drops attributes with unknown kinds.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpanAttributeKindV1 {
    Str = 0,
    Int = 1,
    Bool = 2,
    Float = 3,
}

/// One span attribute. Strings are borrowed for the callback's duration; the
/// host copies any data it retains. Only the value selected by `kind` is read.
/// The layout and array stride are frozen. New kinds must use the existing
/// payload fields; additional fields require new versioned types and callbacks.
#[repr(C)]
pub struct SpanAttribute {
    pub key: Str,
    /// A `SpanAttributeKindV1` value, carried as a byte for forward compatibility.
    pub kind: u8,
    pub str_value: Str,
    pub int_value: i64,
    pub float_value: f64,
    pub bool_value: bool,
}

/// Opaque host-owned context. Release with `trace_context_destroy`.
pub struct TraceContext {
    _private: [u8; 0],
}

/// Opaque host-owned span. Release with `span_end`. Span handles are not
/// thread-safe; the plugin serializes all calls using a given handle.
pub struct TraceSpan {
    _private: [u8; 0],
}

/// Link to a related context. All pointed-at data is borrowed for the call.
/// `attrs` may be null only when `attr_count` is zero.
#[repr(C)]
pub struct SpanLinkV1 {
    pub struct_size: usize,
    pub context: *const TraceContext,
    pub attrs: *const SpanAttribute,
    pub attr_count: usize,
}

/// Span creation parameters, borrowed for the call. A null `parent` creates
/// a root span. `attrs` and `links` may be null only when their counts are zero.
#[repr(C)]
pub struct SpanStartRequestV1 {
    pub struct_size: usize,
    pub name: Str,
    /// A `SpanKindV1` value, carried as a byte for forward compatibility.
    pub kind: u8,
    pub parent: *const TraceContext,
    pub attrs: *const SpanAttribute,
    pub attr_count: usize,
    pub links: *const SpanLinkV1,
    pub link_count: usize,
}

/// W3C trace-context headers. The strings are host-owned borrowed views valid
/// until `trace_context_destroy` releases the source context. Callers must not
/// free the backing buffers; copy the bytes to retain them beyond that lifetime.
#[repr(C)]
pub struct TraceHeadersV1 {
    pub struct_size: usize,
    pub traceparent: Str,
    pub tracestate: Str,
}

/// Start a span, copying any retained request data. May return null when tracing
/// is disabled. A non-null result must be released exactly once by `span_end`.
pub type HostSpanStartFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    request: *const SpanStartRequestV1,
) -> *mut TraceSpan;

/// Capture a span's context. A non-null result is owned by the caller and must
/// be released with `trace_context_destroy`; it may outlive the span.
pub type HostSpanContextFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    span: *mut TraceSpan,
) -> *mut TraceContext;

/// Capture the host's current context, or return null if none is active.
/// Release a non-null result with `trace_context_destroy`.
pub type HostCurrentContextFn =
    unsafe extern "C" fn(host_state: *mut core::ffi::c_void) -> *mut TraceContext;

/// Add an event. Name and attributes are borrowed for the call; `attrs` may be
/// null only when `attr_count` is zero. The host copies any retained data.
pub type HostSpanAddEventFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    span: *mut TraceSpan,
    name: *const Str,
    attrs: *const SpanAttribute,
    attr_count: usize,
);

/// Set one attribute, borrowed for the call. The host copies any retained data.
pub type HostSpanSetAttributeFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    span: *mut TraceSpan,
    attr: *const SpanAttribute,
);

/// Set the outcome at most once before `span_end`. The description is borrowed
/// for the call; null or empty means no description. `status` carries a
/// `SpanStatusV1` value as a byte for forward compatibility.
pub type HostSpanSetStatusFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    span: *mut TraceSpan,
    status: u8,
    description: *const Str,
);

/// End and release a span. Subsequent use of the handle is invalid.
pub type HostSpanEndFn =
    unsafe extern "C" fn(host_state: *mut core::ffi::c_void, span: *mut TraceSpan);

/// Write borrowed header views into a caller-provided output whose `struct_size`
/// is initialized. Returns false when no valid trace context can be injected.
pub type HostInjectTraceContextFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    context: *const TraceContext,
    headers: *mut TraceHeadersV1,
) -> bool;

/// Extract W3C headers borrowed for the call. Null header pointers mean absent
/// headers. Returns null for an invalid or absent context; release a non-null
/// result with `trace_context_destroy`.
pub type HostExtractTraceContextFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    traceparent: *const Str,
    tracestate: *const Str,
) -> *mut TraceContext;

/// Release a context and invalidate its borrowed header views.
pub type HostTraceContextDestroyFn =
    unsafe extern "C" fn(host_state: *mut core::ffi::c_void, context: *mut TraceContext);

/// Optional host tracing sink. The table is immutable and lives as long as the
/// host callbacks. Every slot receives `HostCallbacks::host_state`; callbacks
/// must not unwind. Read slots only when covered by `struct_size`.
/// Span handles are not thread-safe: plugins serialize calls on each handle.
#[repr(C)]
pub struct HostTracerV1 {
    pub struct_size: usize,
    pub span_start: HostSpanStartFn,
    pub span_context: HostSpanContextFn,
    pub current_context: HostCurrentContextFn,
    pub span_add_event: HostSpanAddEventFn,
    pub span_set_attribute: HostSpanSetAttributeFn,
    pub span_set_status: HostSpanSetStatusFn,
    pub span_end: HostSpanEndFn,
    pub inject_trace_context: HostInjectTraceContextFn,
    pub extract_trace_context: HostExtractTraceContextFn,
    pub trace_context_destroy: HostTraceContextDestroyFn,
}

// SAFETY: the immutable table contains only a size and function pointers;
// synchronization of individual span handles is the caller's responsibility.
unsafe impl Sync for HostTracerV1 {}

/// Plugin-to-host log forwarding. Plugins (in any language) call this
/// to emit one log event into the host's logging pipeline; the host
/// applies its own filter/format/sink. `target` typically names the
/// emitting subsystem (e.g. `"ovstorage_plugin_nucleus::handshake"`);
/// `message` is the rendered text. Both strings borrowed for the call.
pub type HostLogFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    level: u8,
    target: *const Str,
    message: *const Str,
);

/// Kind of a synchronous metric instrument registered through
/// [`HostMetricsSinkV1::register_instrument`]. Carried as `u32` on the
/// wire; hosts reject values they do not recognize.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum InstrumentKindV1 {
    /// Monotonic sum; `add` rejects negative values.
    Counter = 0,
    /// Sum that may move in either direction; `add` takes any sign.
    UpDownCounter = 1,
    /// Distribution fed by `observe`.
    Histogram = 2,
    /// Last-value instrument fed by `set`.
    Gauge = 3,
}

/// Bucket-boundary advice for a histogram instrument: `count` ascending,
/// finite boundaries producing `count + 1` buckets. Per RFC-0066 the
/// advice is the default schema and a View the host configured for the
/// instrument overrides it.
///
/// `struct_size` is the size the emitter built against; hosts read only
/// the fields it covers, so later versions can append fields.
#[repr(C)]
pub struct HistogramAdviceV1 {
    pub struct_size: usize,
    pub boundaries: *const f64,
    pub count: usize,
}

/// Instrument description passed to
/// [`HostMetricsSinkV1::register_instrument`]. Every pointer-backed field
/// is borrowed for the call; the host copies what it keeps.
///
/// `name` follows the emitting crate's metric naming; `unit` is a UCUM
/// code (`s`, `By`, `{request}`) or empty; `description` is the
/// human-readable help text. `histogram_advice` is ignored for
/// non-histogram kinds and may be null.
#[repr(C)]
pub struct InstrumentDescriptorV1 {
    pub struct_size: usize,
    pub name: Str,
    /// [`InstrumentKindV1`] discriminant.
    pub kind: u32,
    pub unit: Str,
    pub description: Str,
    pub histogram_advice: *const HistogramAdviceV1,
}

/// One `key=value` metric label, borrowed for the call that carries it.
/// Label cardinality is the emitter's responsibility.
#[repr(C)]
pub struct MetricLabelV1 {
    pub key: Str,
    pub value: Str,
}

/// One counter label. Both strings are borrowed for the callback's duration.
/// Used by the legacy [`HostCounterFn`] counter sink; the RFC-0066 metrics
/// sink carries [`MetricLabelV1`] instead.
#[repr(C)]
pub struct MetricLabel {
    pub key: Str,
    pub value: Str,
}

/// Plugin-to-host metrics sink. Plugins register each instrument once,
/// then emit against the returned handle: `add` for counter and
/// up-down-counter handles, `observe` for histograms, `set` for gauges.
/// A null slot means the host does not accept metrics; plugins then drop
/// them.
///
/// Every pointer argument is borrowed for the call: the host copies what
/// it keeps (including descriptor strings and histogram advice) before
/// returning, so plugins may build arguments on the stack.
///
/// [`HostCallbacks`] points to this immutable table, which lives as long
/// as the callbacks. Its own `struct_size` gates slots independently of
/// the host table, so appending sink slots preserves host field offsets.
///
/// `add` and `observe` take an optional `trace_context` so an
/// observation can carry the span it belongs to as an OTel exemplar
/// (RFC-0066). The metrics recorder passes null and the host metrics
/// adapter ignores this argument; exemplar export is not implemented.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct HostMetricsSinkV1 {
    /// Size of the table the host built against; plugins read only the
    /// slots it covers.
    pub struct_size: usize,
    /// Register a synchronous instrument. On success writes a non-zero
    /// handle to `out_instrument` and returns null. Idempotent on
    /// `(name, kind)`: a matching repeat returns the same handle; a
    /// repeat whose kind, unit, description, or effective boundaries differ
    /// returns an error.
    pub register_instrument: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            descriptor: *const InstrumentDescriptorV1,
            out_instrument: *mut u64,
        ) -> *mut Error,
    >,
    /// Counter and up-down-counter add: record `value` against a handle
    /// from `register_instrument`, with `label_count` labels at `labels`
    /// (null when zero). The host ignores unknown handles, handles of
    /// another kind, and negative values for counter handles. Counter
    /// totals are integral: the host keeps the fraction of the adds so far
    /// that is not yet a whole number and records whole units as they
    /// accumulate, so four adds of 0.25 record one unit. Up-down counters
    /// keep the full `f64` sum per label set. `trace_context` is the optional exemplar
    /// context; pass null.
    pub add: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            instrument: u64,
            value: f64,
            labels: *const MetricLabelV1,
            label_count: usize,
            trace_context: *const core::ffi::c_void,
        ),
    >,
    /// Histogram observation; same argument contract as `add`, including
    /// the optional exemplar `trace_context`.
    pub observe: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            instrument: u64,
            value: f64,
            labels: *const MetricLabelV1,
            label_count: usize,
            trace_context: *const core::ffi::c_void,
        ),
    >,
    /// Gauge set; same argument contract as `add`, without a trace
    /// context (gauges carry no exemplars).
    pub set: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            instrument: u64,
            value: f64,
            labels: *const MetricLabelV1,
            label_count: usize,
        ),
    >,
}

impl HostMetricsSinkV1 {
    /// A sink with every slot null, for hosts that discard plugin metrics.
    /// cbindgen:ignore
    pub const NONE: Self = Self {
        struct_size: core::mem::size_of::<Self>(),
        register_instrument: None,
        add: None,
        observe: None,
        set: None,
    };
}

/// Increment a counter in the host's metrics recorder. The name, label array,
/// and label strings are borrowed for this call; the host must copy any data
/// it retains. `labels` may be null only when `label_count` is zero. The host
/// must not unwind across this callback. Plugin authors keep metric names and
/// label values bounded and exclude credentials and object addresses.
///
/// Predates the RFC-0066 [`HostMetricsSinkV1`]; plugins forward counters
/// through it only to hosts whose metrics sink cannot accept counter
/// increments (no sink, or no `add` slot).
pub type HostCounterFn = unsafe extern "C" fn(
    host_state: *mut core::ffi::c_void,
    name: *const Str,
    labels: *const MetricLabel,
    label_count: usize,
    value: u64,
);

/// Function-pointer table the host hands the plugin once at load
/// time. `host_state` is opaque context the plugin threads verbatim
/// through every callback. Future additions append after the current
/// fields and bump `struct_size`; plugins refuse callbacks beyond
/// the host's declared surface.
#[repr(C)]
pub struct HostCallbacks {
    pub struct_size: usize,
    pub host_state: *mut core::ffi::c_void,
    pub secret_get: HostSecretGetFn,
    pub secret_put: HostSecretPutFn,
    pub secret_delete: HostSecretDeleteFn,
    pub auth_refresh_lock_with_refresh: HostAuthRefreshLockFn,
    /// Identifies the kind of host loading the plugin. Plugins with
    /// configurations unsafe in multi-tenant deployments (e.g.
    /// `file://` rooted at `/`) inspect this and may return
    /// `ErrorCode::Unsupported` from `instantiate`.
    ///
    /// Encoded as `u32` (not an enum) so unknown future values can
    /// be treated as "newer host kind" rather than an error.
    /// Values: 0 = direct in-process host, 1 = broker. See [`HostKindV1`].
    pub host_kind: u32,
    /// Forwards a single log event from the plugin into the host's
    /// logging pipeline. Plugins compiled against an older header
    /// where this field doesn't exist must check `struct_size` before
    /// reading it.
    pub log: HostLogFn,
    /// Optional plugin-to-host counter forwarding, predating the
    /// [`HostMetricsSinkV1`] below; plugins use it only when the host's
    /// metrics sink cannot accept counter increments (no sink, or no `add`
    /// slot). Read this field only when `struct_size` covers it; null means
    /// the host has no counter sink.
    // Spell the signature inline so cbindgen emits a nullable function pointer;
    // Option<HostCounterFn> is rendered as an opaque generic type.
    pub counter: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            name: *const Str,
            labels: *const MetricLabel,
            label_count: usize,
            value: u64,
        ),
    >,
    /// Optional plugin-to-host tracing. Read this field only when `struct_size`
    /// covers it; null means the host has no tracer.
    pub tracer: *const HostTracerV1,
    /// Optional bounded auth-refresh lock attempt. Read this field only when
    /// `struct_size` covers it; a missing or null slot provides no bounded attempt.
    /// The Rust wrapper delegates to the serialized legacy callback when this
    /// slot is absent and reports acquisition on success. The legacy wait is
    /// not bounded by the requested timeout.
    // Spell the signature inline so cbindgen emits a nullable function pointer;
    // Option<HostAuthRefreshTryLockFn> is rendered as an opaque generic type.
    pub auth_refresh_lock_try_with_refresh: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            backend_kind: *const Str,
            connection_id: *const ConnectionId,
            freshness_window_ms: u64,
            lock_timeout_ms: u64,
            refresh_state: *mut core::ffi::c_void,
            refresh_fn: HostRefreshFn,
            out_acquired: *mut bool,
        ) -> *mut Error,
    >,
    /// Forwards plugin-emitted metrics into the host's metrics pipeline.
    /// Appended after `auth_refresh_lock_try_with_refresh` so every earlier
    /// field keeps its offset.
    /// Plugins check `struct_size` before reading it, so they still load
    /// against hosts built before this field existed. Null disables metrics.
    /// The immutable table lives as long as the host callbacks and carries
    /// its own `struct_size`, so slots appended to it later are gated
    /// individually instead of growing this field as a whole.
    pub metrics: *const HostMetricsSinkV1,
    /// Reports that the access token of connection `key` changed. Appended
    /// after `metrics`; plugins read it only when `struct_size` covers it,
    /// and null means the host does not watch tokens.
    ///
    /// Carries no token bytes. `generation` is the connection's token
    /// generation after the change: per connection key and process lifetime,
    /// 1 for the first token, plus one for every later rotation or revocation,
    /// continuing across a re-add of the same key and from an incumbent to its
    /// `replace_connection` successor. `expires_at_unix_nanos` is the new
    /// token's expiry (0 when it does not expire, and for a revocation).
    /// `reason` is a [`TokenChangeReasonV1`] value. `realm` is the normalized
    /// realm of the connection the change belongs to (the incumbent's for its
    /// revocation), or NULL when it names none: a host attributes the change
    /// with it rather than with a later listing, which may already show a
    /// successor. A connection's realm is fixed for its id; a connection that
    /// signs in to another realm is another connection, with a fresh id, and
    /// reports under its own key. `key` and `realm` are borrowed
    /// for the call. The plugin calls it outside its own locks; the host fans
    /// it out to its token watchers and must not call back into the plugin
    /// from it.
    // Spell the signature inline so cbindgen emits a nullable function pointer.
    pub token_rotated: Option<
        unsafe extern "C" fn(
            host_state: *mut core::ffi::c_void,
            key: *const ConnectionKey,
            realm: *const Str,
            generation: u64,
            expires_at_unix_nanos: u64,
            reason: u32,
        ),
    >,
}

/// Typed shadow of the `reason` argument of `HostCallbacks::token_rotated`.
/// Carried as `u32`; hosts treat an unknown value as `Revoked`.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TokenChangeReasonV1 {
    /// The connection holds a new access token.
    Rotated = 0,
    /// The connection no longer holds an access token.
    Revoked = 1,
}

/// Typed shadow of [`HostCallbacks::host_kind`].
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostKindV1 {
    /// In-process direct host — single-tenant, full filesystem access
    /// allowed.
    Library = 0,
    /// Multi-tenant broker daemon — plugins should refuse
    /// cross-tenant-leaky configurations.
    Broker = 1,
}

unsafe impl Send for HostCallbacks {}
unsafe impl Sync for HostCallbacks {}

/// Synchronous lifecycle slot shared by Layer handles and plugin factories.
pub type VTableDropFn = unsafe extern "C" fn(state: *mut core::ffi::c_void);

/// Per-root address and capability advertisement carried by root-change
/// stream payloads.
#[repr(C)]
pub struct AddressRootEntry {
    pub address: Str,
    pub capabilities: Capabilities,
}

unsafe impl Send for AddressRootEntry {}
