// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Marshalling between crate-root Rust types and their `ffi::T`
//! shadow types.
//!
//! Conversions consume their input in both directions so each
//! `ffi::T` allocation has exactly one ownership home — preventing
//! double-frees by construction.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::{Duration, SystemTime};

use crate::ffi;
use crate::{
    AccessDecision, AccessOps, AccessToken, AddressRoot, AddressVisibility, AuthAttempt, AuthEvent,
    AuthReason, BackendChangeEvent, BackendId, BackendItemInfo, Body, BodyStream, ByteRange,
    Capabilities, ChangeKind, ChangeKindSet, ChecksumAlgorithm, ChecksumSet, ConfigField,
    ConfigFieldKind, ConfigLayer, ConfigValue, Connection, ConnectionAuthState, ConnectionId,
    ConnectionRequest, ConnectionSource, CopyOptions, CreateDirectoryOptions, CredentialField,
    CredentialMethod, DeleteDirectoryOptions, DeleteOptions, EffectivePermissions, EnumSource,
    Error, ErrorCode, ErrorContext, HttpRequest, IfDestExists, ListOptions, ListVersionsOptions,
    LocalDelegate, MtimeFormat, ObjectInfo, ObjectKind, PartialStage, ReadOptions, ReadRedirect,
    ReadResult, ReadStream, RedirectBodySource, RedirectCredential, RedirectResult,
    RedirectResultBatch, RedirectScope, RenameOptions, ResolvedTarget, ResponseParsing,
    ResultCapture, RollbackEffect, RouteSource, SecretBundle, SecretBytes, SecretValue,
    StageOutcome, StatOptions, StorageBackendKindDescriptor, SystemMetadata, UpdateMetadataOptions,
    Url, UserMetadata, VersionListOrder, WatchDirectoryOptions, WriteOptions, WriteRedirect,
    WriteRedirectBatch, WriteResult, WriteStep,
};

pub mod access;
pub mod address;
pub mod auth;
pub mod capabilities;
pub mod change;
pub mod connection;
pub mod descriptor;
pub mod error;
pub mod factory;
pub mod identity;
pub mod metadata;
pub mod options;
pub mod payload;
pub mod primitive;
pub mod redirect;

/// Checked conversion of a raw discriminant read from ABI memory. A value no
/// variant of `T` carries is an [`ErrorCode::Internal`] error naming the type
/// and the value; it is never read as the enum.
pub fn discriminant<T: ffi::AbiDiscriminant>(raw: T::Raw) -> Result<T, Error> {
    T::from_raw(raw).ok_or_else(|| unknown_discriminant::<T>(raw))
}

/// The error for a raw discriminant no variant of `T` carries.
pub fn unknown_discriminant<T: ffi::AbiDiscriminant>(raw: T::Raw) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("unknown {} discriminant {raw} on the plugin ABI", T::NAME),
    )
}

// ---------------------------------------------------------------------
// Plugin SPI traits + host-callback wrapper
// ---------------------------------------------------------------------

/// Host identity bound to this mapped image, which several runtime copies can
/// reach. Identity includes host state and callback code: even with null state,
/// separate runtime copies have different callback addresses. A Rust host's
/// Library and Broker tables can share one identity.
///
/// Equivalent tables replace the pointer, preserving the latest table's host
/// kind and optional callbacks within that host. This is an internal atomic
/// slot, not a C ABI symbol.
/// cbindgen:ignore
static REGISTERED_HOST: AtomicPtr<ffi::HostCallbacks> = AtomicPtr::new(std::ptr::null_mut());

/// Outcome of binding a callback table to this image's host identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRegistration {
    /// The image accepted its first non-null callback table.
    Bound,
    /// The table belongs to the bound host, or the supplied pointer is null.
    AlreadyBound,
    /// The table belongs to another host; the bound table stays in force.
    Conflict { bound: *const ffi::HostCallbacks },
}

unsafe fn bind_once(
    slot: &AtomicPtr<ffi::HostCallbacks>,
    ptr: *const ffi::HostCallbacks,
) -> HostRegistration {
    if ptr.is_null() {
        return HostRegistration::AlreadyBound;
    }
    match slot.compare_exchange(
        std::ptr::null_mut(),
        ptr.cast_mut(),
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        Ok(_) => HostRegistration::Bound,
        // SAFETY: the slot and candidate contain live callback tables.
        Err(bound) if unsafe { same_host(bound, ptr) } => {
            slot.store(ptr.cast_mut(), Ordering::SeqCst);
            HostRegistration::AlreadyBound
        }
        Err(bound) => HostRegistration::Conflict { bound },
    }
}

/// Bind this image to a host identity, accepting and re-storing equivalent
/// tables while refusing another runtime copy's callbacks.
///
/// # Safety
///
/// `ptr`, when non-null, must satisfy [`HostCallbacks::from_raw`]'s table
/// contract. The table, host state, and callback code must remain valid for
/// the image's lifetime, including after an equivalent table replaces it
/// and for the lifetime of any derived tracer handles.
pub unsafe fn try_register_host(ptr: *const ffi::HostCallbacks) -> HostRegistration {
    // SAFETY: the caller guarantees the table's validity and lifetime.
    unsafe { bind_once(&REGISTERED_HOST, ptr) }
}

/// Register callbacks for this image's host, discarding the registration
/// outcome. Different host identities are refused; equivalent tables are
/// re-stored so the host's latest Library or Broker kind remains visible.
/// Init thunks use [`try_register_host`] to diagnose conflicts.
///
/// # Safety
///
/// The pointer must satisfy [`try_register_host`]'s lifetime and table contract.
pub unsafe fn register_host(ptr: *const ffi::HostCallbacks) {
    // SAFETY: the caller guarantees the table's validity and lifetime.
    let _ = unsafe { try_register_host(ptr) };
}

/// Borrow the latest equivalent table from this image's bound host identity.
/// Another runtime copy cannot replace it. Returns `None` before a non-null
/// registration or if the bound table's declared prefix is undersized.
pub fn host() -> Option<HostCallbacks<'static>> {
    let ptr = REGISTERED_HOST.load(Ordering::SeqCst) as *const ffi::HostCallbacks;
    // SAFETY: pointer is valid for the cdylib's lifetime per the host's contract.
    unsafe { HostCallbacks::from_raw(ptr) }
}

/// Safe wrapper over `ffi::HostCallbacks`. Plugin code reaches one
/// via [`host`] after init.
///
/// Holds the host's table as a raw pointer rather than a reference: a
/// host built before a `struct_size`-gated field allocates only the
/// prefix it knows, so a `&ffi::HostCallbacks` to the full struct would
/// claim bytes the host never supplied. Fields are read in place through
/// the `host_field!` macro, gated fields only after `struct_size` covers
/// them.
pub struct HostCallbacks<'a> {
    raw: *const ffi::HostCallbacks,
    _host: std::marker::PhantomData<&'a ffi::HostCallbacks>,
}

// SAFETY: the wrapper only reads the host's immutable table, which
// `ffi::HostCallbacks` declares `Send + Sync`.
unsafe impl Send for HostCallbacks<'_> {}
unsafe impl Sync for HostCallbacks<'_> {}

/// Read one field of a [`HostCallbacks`]' table through its raw pointer.
///
/// Every host supplies the fields through `host_kind`; callers read a later
/// field only once `struct_size` shows the host supplied it.
macro_rules! host_field {
    ($host:expr, $field:ident) => {
        // SAFETY: `from_raw` requires a non-null table valid for `'a`. The
        // projection stays inside the host's allocation for every field
        // the host supplied, and callers gate later fields on
        // `struct_size` before reading them.
        unsafe { std::ptr::addr_of!((*$host.raw).$field).read() }
    };
}

unsafe fn same_host(a: *const ffi::HostCallbacks, b: *const ffi::HostCallbacks) -> bool {
    if a == b {
        return true;
    }
    // SAFETY: callers provide live tables. The wrapper validates the required
    // prefix; reads of the optional log slot are gated below.
    let (Some(a), Some(b)) = (unsafe { HostCallbacks::from_raw(a) }, unsafe {
        HostCallbacks::from_raw(b)
    }) else {
        return false;
    };
    let log_end =
        std::mem::offset_of!(ffi::HostCallbacks, log) + std::mem::size_of::<ffi::HostLogFn>();
    host_field!(a, host_state) == host_field!(b, host_state)
        && std::ptr::fn_addr_eq(host_field!(a, secret_get), host_field!(b, secret_get))
        && std::ptr::fn_addr_eq(host_field!(a, secret_put), host_field!(b, secret_put))
        && std::ptr::fn_addr_eq(host_field!(a, secret_delete), host_field!(b, secret_delete))
        && std::ptr::fn_addr_eq(
            host_field!(a, auth_refresh_lock_with_refresh),
            host_field!(b, auth_refresh_lock_with_refresh),
        )
        && (a.struct_size() < log_end
            || b.struct_size() < log_end
            || std::ptr::fn_addr_eq(host_field!(a, log), host_field!(b, log)))
}

/// Default bound for one auth-refresh lock acquisition, shared by host and
/// plugin credential operations. Contention never authorizes an unlocked grant.
/// cbindgen:ignore
pub const REFRESH_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Total bounded acquisitions, including freshness skips, before an expired
/// or missing credential receives a contention error. Queued recoveries share
/// this budget.
/// cbindgen:ignore
pub const REFRESH_LOCK_ATTEMPTS: usize = 2;

/// Outcome of a host auth-refresh lock attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshLockAttempt {
    /// The bounded slot acquired the lock, or the serialized legacy callback
    /// completed successfully.
    Acquired,
    /// The lock remained held elsewhere past the bound; the refresh closure
    /// was not invoked.
    Contended,
}

// Shared callback factory for the legacy and bounded refresh-lock slots.
fn refresh_callback<F>() -> unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut ffi::Error
where
    F: FnOnce() -> Result<(), Error>,
{
    unsafe extern "C" fn invoke<F>(state: *mut core::ffi::c_void) -> *mut ffi::Error
    where
        F: FnOnce() -> Result<(), Error>,
    {
        unsafe {
            let slot = &mut *(state as *mut Option<F>);
            match slot.take() {
                Some(f) => match f() {
                    Ok(()) => std::ptr::null_mut(),
                    Err(error) => crate::ffi::abi_alloc::abi_box(error::to_ffi(&error)),
                },
                None => {
                    let err = Error::new(
                        ErrorCode::Internal,
                        "host invoked the auth-refresh closure twice",
                    );
                    crate::ffi::abi_alloc::abi_box(error::to_ffi(&err))
                }
            }
        }
    }

    invoke::<F>
}

impl<'a> HostCallbacks<'a> {
    /// Wrap a `*const ffi::HostCallbacks`. Returns `None` on null or an undersized prefix;
    /// plugin thunks treat that as `ErrorCode::InvalidArgument`.
    ///
    /// # Safety
    ///
    /// `raw`, when non-null, must point at an `ffi::HostCallbacks` whose
    /// first `struct_size` bytes are readable and whose function-pointer
    /// fields are valid for `'a`. The allocation may end before fields
    /// the host predates; `struct_size` says where.
    ///
    /// A present tracer table and host state remain valid until all derived
    /// tracers, spans, and contexts are dropped; callbacks obey their ownership
    /// and threading contract.
    ///
    /// Returns `None` on null or on a prefix too short to cover the fields
    /// the wrapper reads unconditionally (through `host_kind`); later
    /// fields such as `log`, `counter`, `tracer`, and `metrics` are gated on
    /// `struct_size` at each access.
    pub unsafe fn from_raw(raw: *const ffi::HostCallbacks) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: a non-null table always exposes at least its `struct_size`
        // word per the host/plugin contract, so this read stays in bounds.
        let struct_size = unsafe { std::ptr::addr_of!((*raw).struct_size).read() };
        let minimum =
            std::mem::offset_of!(ffi::HostCallbacks, host_kind) + std::mem::size_of::<u32>();
        if struct_size < minimum {
            return None;
        }
        Some(Self {
            raw,
            _host: std::marker::PhantomData,
        })
    }

    /// The `struct_size` the host declared: how many bytes of
    /// `ffi::HostCallbacks` it supplied.
    pub fn struct_size(&self) -> usize {
        host_field!(self, struct_size)
    }

    /// Return the kind of host loading the plugin. Unknown future values fall
    /// through to the direct-host variant; prefer `is_broker()` for
    /// forward-compatibility.
    pub fn host_kind(&self) -> ffi::HostKindV1 {
        match host_field!(self, host_kind) {
            x if x == ffi::HostKindV1::Broker as u32 => ffi::HostKindV1::Broker,
            _ => ffi::HostKindV1::Library,
        }
    }

    /// `true` when the plugin is loaded inside a broker daemon.
    pub fn is_broker(&self) -> bool {
        host_field!(self, host_kind) == ffi::HostKindV1::Broker as u32
    }

    /// Forward a single log event to the host. Silently no-ops if the
    /// host is too old to expose the `log` field (older `struct_size`),
    /// so plugins compiled against a newer header still load against
    /// older hosts.
    pub fn log(&self, level: ffi::LogLevelV1, target: &str, message: &str) {
        // Forward-compat: only call into the slot when the host
        // declared a `struct_size` that covers it.
        let required =
            std::mem::offset_of!(ffi::HostCallbacks, log) + std::mem::size_of::<ffi::HostLogFn>();
        if self.struct_size() < required {
            return;
        }
        // ffi::Str's Drop reclaims its buffer as a Vec — correct for owned
        // values but UB for these views over borrowed `&str` slices. Wrap
        // each in ManuallyDrop so the destructor never fires; the
        // borrowed bytes belong to the caller.
        let target_ffi = std::mem::ManuallyDrop::new(ffi::Str {
            ptr: target.as_ptr() as *mut std::os::raw::c_char,
            len: target.len(),
        });
        let message_ffi = std::mem::ManuallyDrop::new(ffi::Str {
            ptr: message.as_ptr() as *mut std::os::raw::c_char,
            len: message.len(),
        });
        // SAFETY: `target` and `message` outlive the call (they're
        // borrows held until this returns); the host treats them as
        // borrowed strings and copies before freeing.
        let log = host_field!(self, log);
        let host_state = host_field!(self, host_state);
        unsafe {
            log(host_state, level as u8, &*target_ffi, &*message_ffi);
        }
    }

    /// Whether the host watches token changes: its `struct_size` covers the
    /// `token_rotated` slot and the slot is non-null.
    pub fn watches_tokens(&self) -> bool {
        self.token_rotated_slot().is_some()
    }

    fn token_rotated_slot(
        &self,
    ) -> Option<
        unsafe extern "C" fn(
            *mut core::ffi::c_void,
            *const ffi::ConnectionKey,
            *const ffi::Str,
            u64,
            u64,
            u32,
        ),
    > {
        let end =
            std::mem::offset_of!(ffi::HostCallbacks, token_rotated) + std::mem::size_of::<usize>();
        if self.struct_size() < end {
            return None;
        }
        host_field!(self, token_rotated)
    }

    /// Report a change of connection `target`/`id`'s access token to the
    /// host, attributed to `realm` (the realm of the connection instance the
    /// change belongs to). Silently does nothing when the host predates the
    /// `token_rotated` slot or leaves it null. Carries no token bytes.
    pub fn token_rotated(
        &self,
        target: &str,
        id: &str,
        realm: Option<&str>,
        generation: u64,
        expires_at_unix_nanos: u64,
        reason: ffi::TokenChangeReasonV1,
    ) {
        let Some(slot) = self.token_rotated_slot() else {
            return;
        };
        // Borrowed views: ManuallyDrop keeps `Str`'s owned-buffer destructor
        // from running on the caller's slices.
        let key = std::mem::ManuallyDrop::new(ffi::ConnectionKey {
            target: borrowed_str(target),
            id: borrowed_str(id),
        });
        let realm = realm.map(|realm| std::mem::ManuallyDrop::new(borrowed_str(realm)));
        let realm_ptr: *const ffi::Str = realm
            .as_ref()
            .map_or(std::ptr::null(), |realm| &**realm as *const ffi::Str);
        let host_state = host_field!(self, host_state);
        // SAFETY: the key's and realm's strings outlive the call; the host
        // copies what it keeps.
        unsafe {
            slot(
                host_state,
                &*key,
                realm_ptr,
                generation,
                expires_at_unix_nanos,
                reason as u32,
            );
        }
    }

    /// The host's metrics sink, or `None` when the host predates the
    /// `metrics` field (older `struct_size`) or leaves
    /// `register_instrument` null.
    ///
    /// The host size gates the pointer; the pointed-at table's own size
    /// independently gates each slot.
    fn metrics_sink(&self) -> Option<ffi::HostMetricsSinkV1> {
        let base = std::mem::offset_of!(ffi::HostCallbacks, metrics);
        if self.struct_size() < base + std::mem::size_of::<*const ffi::HostMetricsSinkV1>() {
            return None;
        }
        // SAFETY: the host size covers the pointer. A non-null sink is
        // immutable and readable for its declared size for the host lifetime.
        let sink = unsafe { std::ptr::addr_of!((*self.raw).metrics).read() };
        if sink.is_null() {
            return None;
        }
        let sink_size = unsafe { std::ptr::addr_of!((*sink).struct_size).read() };
        let available = sink_size;
        macro_rules! slot {
            ($field:ident) => {
                if available
                    >= std::mem::offset_of!(ffi::HostMetricsSinkV1, $field)
                        + std::mem::size_of::<usize>()
                {
                    // SAFETY: the sink size covers this slot (see above).
                    unsafe { std::ptr::addr_of!((*sink).$field).read() }
                } else {
                    None
                }
            };
        }
        let sink = ffi::HostMetricsSinkV1 {
            struct_size: sink_size,
            register_instrument: slot!(register_instrument),
            add: slot!(add),
            observe: slot!(observe),
            set: slot!(set),
        };
        sink.register_instrument.is_some().then_some(sink)
    }

    /// `true` when the host's metrics sink can register instruments and
    /// accept counter increments through its `add` slot, so facade counters
    /// reach it through the plugin recorder.
    pub(crate) fn has_metrics_counter_sink(&self) -> bool {
        self.metrics_sink().is_some_and(|sink| sink.add.is_some())
    }

    /// Register a metric instrument with the host and return its handle.
    /// Returns `Ok(None)` when the host exposes no metrics sink, so
    /// plugins loaded by older hosts drop their metrics instead of
    /// failing.
    pub fn register_instrument(
        &self,
        name: &str,
        kind: ffi::InstrumentKindV1,
        unit: &str,
        description: &str,
        histogram_advice: Option<&[f64]>,
    ) -> Result<Option<u64>, Error> {
        let Some(register) = self
            .metrics_sink()
            .and_then(|sink| sink.register_instrument)
        else {
            return Ok(None);
        };
        let advice = histogram_advice.map(|boundaries| ffi::HistogramAdviceV1 {
            struct_size: std::mem::size_of::<ffi::HistogramAdviceV1>(),
            boundaries: boundaries.as_ptr(),
            count: boundaries.len(),
        });
        // The descriptor's `Str` fields view borrowed slices; ManuallyDrop
        // keeps their owned-buffer destructor from running on them.
        let descriptor = std::mem::ManuallyDrop::new(ffi::InstrumentDescriptorV1 {
            struct_size: std::mem::size_of::<ffi::InstrumentDescriptorV1>(),
            name: borrowed_str(name),
            kind: kind as u32,
            unit: borrowed_str(unit),
            description: borrowed_str(description),
            histogram_advice: advice.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
        });
        let mut instrument = 0_u64;
        // SAFETY: the descriptor, its strings, and the advice array outlive
        // the call; the host copies what it keeps before returning.
        let host_state = host_field!(self, host_state);
        let err_ptr = unsafe { register(host_state, &*descriptor, &mut instrument) };
        Self::check_error(err_ptr)?;
        if instrument == 0 {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("host returned no instrument handle for metric `{name}`"),
            ));
        }
        Ok(Some(instrument))
    }

    /// Record `value` against an instrument handle from
    /// [`Self::register_instrument`], through the slot that matches
    /// `kind`. No-ops when the host has no metrics sink. The `add` and
    /// `observe` slots receive a null exemplar trace context; the plugin
    /// recorder does not attach exemplars.
    pub fn record_metric<'l>(
        &self,
        kind: ffi::InstrumentKindV1,
        instrument: u64,
        value: f64,
        labels: impl IntoIterator<Item = (&'l str, &'l str)>,
    ) {
        let Some(sink) = self.metrics_sink() else {
            return;
        };
        let (with_context, set) = match kind {
            ffi::InstrumentKindV1::Counter | ffi::InstrumentKindV1::UpDownCounter => {
                (sink.add, None)
            }
            ffi::InstrumentKindV1::Histogram => (sink.observe, None),
            ffi::InstrumentKindV1::Gauge => (None, sink.set),
        };
        if with_context.is_none() && set.is_none() {
            return;
        }
        let labels: Vec<std::mem::ManuallyDrop<ffi::MetricLabelV1>> = labels
            .into_iter()
            .map(|(key, value)| {
                std::mem::ManuallyDrop::new(ffi::MetricLabelV1 {
                    key: borrowed_str(key),
                    value: borrowed_str(value),
                })
            })
            .collect();
        // SAFETY: `ManuallyDrop` is `repr(transparent)`, so the vector is a
        // contiguous `MetricLabelV1` array; it and the label strings outlive
        // the call.
        let host_state = host_field!(self, host_state);
        let label_ptr = labels.as_ptr().cast::<ffi::MetricLabelV1>();
        unsafe {
            if let Some(record) = with_context {
                record(
                    host_state,
                    instrument,
                    value,
                    label_ptr,
                    labels.len(),
                    std::ptr::null(),
                );
            } else if let Some(record) = set {
                record(host_state, instrument, value, label_ptr, labels.len());
            }
        }
    }

    /// Increment a host counter. Returns `false` when the host does not expose
    /// a counter sink, so a caller can fall back to its local recorder.
    ///
    /// The slot is read in place and gated on `struct_size`: a host built
    /// before the `counter` field (older `struct_size`) or one that leaves
    /// the slot null drops the increment and returns `false`.
    pub fn counter(&self, name: &str, labels: &[(&str, &str)], value: u64) -> bool {
        let required = std::mem::offset_of!(ffi::HostCallbacks, counter)
            + std::mem::size_of::<Option<ffi::HostCounterFn>>();
        if self.struct_size() < required {
            return false;
        }
        let Some(counter) = host_field!(self, counter) else {
            return false;
        };
        let borrowed = |text: &str| ffi::Str {
            ptr: text.as_ptr() as *mut std::os::raw::c_char,
            len: text.len(),
        };
        // Each ffi::Str normally owns its buffer. These are borrowed views,
        // so suppress their destructors while retaining ownership of the Vec.
        let name = std::mem::ManuallyDrop::new(borrowed(name));
        let labels: Vec<_> = labels
            .iter()
            .map(|(key, value)| {
                std::mem::ManuallyDrop::new(ffi::MetricLabel {
                    key: borrowed(key),
                    value: borrowed(value),
                })
            })
            .collect();
        // SAFETY: the slot was size-checked above. All borrowed strings and
        // the contiguous label array remain valid until return;
        // ManuallyDrop<T> has the same layout as T.
        let host_state = host_field!(self, host_state);
        unsafe {
            counter(
                host_state,
                &*name,
                labels.as_ptr().cast(),
                labels.len(),
                value,
            );
        }
        true
    }

    /// Return the optional host tracer. Null tables and tables whose
    /// `struct_size` is smaller than `size_of::<ffi::HostTracerV1>()` yield
    /// `None`; the bridge requires every callback in the current sub-table.
    pub fn tracer(&self) -> Option<crate::tracer::HostTracer> {
        let required = std::mem::offset_of!(ffi::HostCallbacks, tracer)
            + std::mem::size_of::<*const ffi::HostTracerV1>();
        if self.struct_size() < required {
            return None;
        }
        let tracer = host_field!(self, tracer);
        let host_state = host_field!(self, host_state);
        // SAFETY: the size check covers the pointer slot; from_raw requires
        // the table and state to remain valid for all derived handles.
        unsafe { crate::tracer::HostTracer::from_raw(tracer, host_state) }
    }

    /// Read a secret from the host's secret store.
    pub fn secret_get(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        field: &str,
    ) -> Result<Option<SecretBytes>, Error> {
        let key = self.build_key(backend_kind, connection_id, field);
        let mut out_value = ffi::Optional::<ffi::SecretBytes>::none();
        // SAFETY: `key` and `out_value` are stack-locals valid for the call.
        let secret_get = host_field!(self, secret_get);
        let host_state = host_field!(self, host_state);
        let err_ptr = unsafe { secret_get(host_state, &key, &mut out_value) };
        drop(key);
        Self::check_error(err_ptr)?;
        // SAFETY: host populated `out_value` on success.
        let opt = unsafe {
            primitive::optional_from_ffi::<ffi::SecretBytes, SecretBytes, Error>(out_value, |sb| {
                Ok(descriptor::secret_bytes_from_ffi(sb))
            })
        }?;
        Ok(opt)
    }

    /// Write a secret into the host's secret store.
    pub fn secret_put(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        field: &str,
        value: &SecretBytes,
    ) -> Result<(), Error> {
        let key = self.build_key(backend_kind, connection_id, field);
        let value_ffi = descriptor::secret_bytes_to_ffi(value.clone());
        // SAFETY: see `secret_get`.
        let secret_put = host_field!(self, secret_put);
        let host_state = host_field!(self, host_state);
        let err_ptr = unsafe { secret_put(host_state, &key, &value_ffi) };
        drop(key);
        drop(value_ffi);
        Self::check_error(err_ptr)
    }

    /// Remove a secret from the host's secret store.
    pub fn secret_delete(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        field: &str,
    ) -> Result<(), Error> {
        let key = self.build_key(backend_kind, connection_id, field);
        // SAFETY: see `secret_get`.
        let secret_delete = host_field!(self, secret_delete);
        let host_state = host_field!(self, host_state);
        let err_ptr = unsafe { secret_delete(host_state, &key) };
        drop(key);
        Self::check_error(err_ptr)
    }

    /// Drive the host's per-`(backend_kind, connection_id)` refresh
    /// lock. `refresh_fn` runs at most once — skipped when the
    /// snapshot is fresh inside the critical section.
    pub fn auth_refresh_lock_with_refresh<F>(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        freshness_window: std::time::Duration,
        refresh_fn: F,
    ) -> Result<(), Error>
    where
        F: FnOnce() -> Result<(), Error>,
    {
        let backend_kind_ffi = primitive::str_ref_to_ffi(backend_kind);
        let connection_id_ffi = connection::connection_id_to_ffi(connection_id.clone());
        let mut state: Option<F> = Some(refresh_fn);
        let freshness_window_ms = clamp_duration_to_ms(freshness_window);

        // SAFETY: callback callable for `self.raw`'s lifetime; `state`
        // is a stack-local `Option<F>` valid across the call.
        let refresh_lock = host_field!(self, auth_refresh_lock_with_refresh);
        let host_state = host_field!(self, host_state);
        let err_ptr = unsafe {
            refresh_lock(
                host_state,
                &backend_kind_ffi,
                &connection_id_ffi,
                freshness_window_ms,
                &mut state as *mut _ as *mut core::ffi::c_void,
                refresh_callback::<F>(),
            )
        };
        drop(backend_kind_ffi);
        drop(connection_id_ffi);
        Self::check_error(err_ptr)
    }

    /// Attempt the host's per-`(backend_kind, connection_id)` refresh lock,
    /// waiting at most `lock_timeout` when the bounded slot is present.
    /// On `Contended`, the closure was not invoked.
    /// On `Acquired`, it ran at most once, subject to the host's freshness check.
    /// Hosts without this slot use `auth_refresh_lock_with_refresh` and report
    /// `Acquired` on success; legacy callback errors propagate. That serialized
    /// compatibility path may wait indefinitely, so `lock_timeout` does not apply.
    pub fn auth_refresh_lock_try_with_refresh<F>(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        freshness_window: Duration,
        lock_timeout: Duration,
        refresh_fn: F,
    ) -> Result<RefreshLockAttempt, Error>
    where
        F: FnOnce() -> Result<(), Error>,
    {
        let slot_end = std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh)
            + std::mem::size_of::<Option<ffi::HostAuthRefreshTryLockFn>>();
        let try_refresh = if self.struct_size() >= slot_end {
            host_field!(self, auth_refresh_lock_try_with_refresh)
        } else {
            None
        };
        let Some(try_refresh) = try_refresh else {
            self.auth_refresh_lock_with_refresh(
                backend_kind,
                connection_id,
                freshness_window,
                refresh_fn,
            )?;
            return Ok(RefreshLockAttempt::Acquired);
        };
        let backend_kind_ffi = primitive::str_ref_to_ffi(backend_kind);
        let connection_id_ffi = connection::connection_id_to_ffi(connection_id.clone());
        let mut state: Option<F> = Some(refresh_fn);
        let mut acquired = false;
        let host_state = host_field!(self, host_state);
        // SAFETY: the slot is size-checked above. The callback and host state
        // remain valid; arguments and closure state live until the call returns.
        let err_ptr = unsafe {
            try_refresh(
                host_state,
                &backend_kind_ffi,
                &connection_id_ffi,
                clamp_duration_to_ms(freshness_window),
                clamp_duration_to_ms(lock_timeout),
                &mut state as *mut _ as *mut core::ffi::c_void,
                refresh_callback::<F>(),
                &mut acquired,
            )
        };
        drop(backend_kind_ffi);
        drop(connection_id_ffi);
        Self::check_error(err_ptr)?;
        if !acquired && state.is_none() {
            return Err(Error::new(
                ErrorCode::Internal,
                "host reported auth-refresh lock contention after invoking the closure",
            ));
        }
        Ok(if acquired {
            RefreshLockAttempt::Acquired
        } else {
            RefreshLockAttempt::Contended
        })
    }

    fn build_key(
        &self,
        backend_kind: &str,
        connection_id: &ConnectionId,
        field: &str,
    ) -> ffi::SecretKey {
        ffi::SecretKey {
            backend_kind: primitive::str_ref_to_ffi(backend_kind),
            connection_id: connection::connection_id_to_ffi(connection_id.clone()),
            field: primitive::str_ref_to_ffi(field),
        }
    }

    /// Consume an `*mut ffi::Error` returned by a host callback.
    /// Null maps to `Ok(())`.
    fn check_error(err_ptr: *mut ffi::Error) -> Result<(), Error> {
        if err_ptr.is_null() {
            return Ok(());
        }
        // SAFETY: non-null `*mut ffi::Error` from a callback is an ABI
        // heap pointer per host/plugin contract.
        let inner = unsafe { crate::ffi::abi_alloc::abi_unbox(err_ptr) };
        Err(unsafe { error::from_ffi(inner) })
    }
}

/// View a borrowed `&str` as an `ffi::Str` for the duration of one host
/// call. Callers wrap the result (or the struct holding it) in
/// `ManuallyDrop`: `ffi::Str`'s destructor frees an owned ABI buffer.
fn borrowed_str(value: &str) -> ffi::Str {
    ffi::Str {
        ptr: value.as_ptr() as *mut std::os::raw::c_char,
        len: value.len(),
    }
}

fn clamp_duration_to_ms(duration: std::time::Duration) -> u64 {
    let ms = duration.as_millis();
    if ms > u64::MAX as u128 {
        u64::MAX
    } else {
        ms as u64
    }
}

#[cfg(test)]
mod tests;
