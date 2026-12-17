// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Plugin-side bridge from the `metrics` facade to the host's metrics
//! sink (`HostCallbacks::metrics`). The metrics counterpart of
//! [`crate::log_layer`].
//!
//! The `metrics` recorder is a per-binary global, and a cdylib does not
//! share statics with the host binary, so a counter incremented inside a
//! loaded plugin would otherwise reach the plugin's own no-op recorder.
//! [`HostMetricsRecorder`] is installed as that recorder at plugin init:
//! it registers each instrument with the host once, caches one handle per
//! metric key (name plus labels), and forwards every update through the
//! host's `add` / `observe` / `set` slots.
//!
//! Facade primitives map onto host instrument kinds as follows:
//!
//! - `counter!` → counter. `absolute` forwards the increase over the
//!   largest value seen so far for that key.
//! - `gauge!` → gauge. `increment` / `decrement` apply to the value this
//!   plugin last set for that key and forward the result through `set`.
//! - `histogram!` → histogram, with bucket advice chosen by
//!   [`histogram_advice`]: the unit given to `describe_histogram!`, or
//!   failing that the metric name's `_seconds` / `_bytes` suffix, selects
//!   [`LATENCY_SECONDS_BOUNDARIES`] or [`BYTE_SIZE_BOUNDARIES`]; other
//!   histograms carry no advice and rely on a host-configured View.
//!
//! A `describe_*!` call only reaches the host when it precedes the
//! metric's first use in this plugin; the host registers each instrument
//! once. A registration the host refuses is cached as refused for the
//! plugin's lifetime: every later update to that metric is dropped
//! without another `register_instrument` call, so a rejected instrument
//! costs one warning rather than a host round trip per update.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use parking_lot::Mutex;

use crate::ffi::InstrumentKindV1;
use crate::marshal;

/// Default bucket advice, in seconds, for latency histograms.
/// cbindgen:ignore
pub const LATENCY_SECONDS_BOUNDARIES: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

/// Default bucket advice, in bytes, for size histograms: powers of four
/// from 256 B to 1 GiB.
/// cbindgen:ignore
pub const BYTE_SIZE_BOUNDARIES: &[f64] = &[
    256.0,
    1024.0,
    4096.0,
    16384.0,
    65536.0,
    262_144.0,
    1_048_576.0,
    4_194_304.0,
    16_777_216.0,
    67_108_864.0,
    268_435_456.0,
    1_073_741_824.0,
];

/// UCUM code for a `metrics` facade unit, as carried in
/// `InstrumentDescriptorV1::unit`.
pub fn unit_to_ucum(unit: Unit) -> &'static str {
    match unit {
        Unit::Count => "{count}",
        Unit::Percent => "%",
        Unit::Seconds => "s",
        Unit::Milliseconds => "ms",
        Unit::Microseconds => "us",
        Unit::Nanoseconds => "ns",
        Unit::Tebibytes => "TiBy",
        Unit::Gibibytes => "GiBy",
        Unit::Mebibytes => "MiBy",
        Unit::Kibibytes => "KiBy",
        Unit::Bytes => "By",
        Unit::TerabitsPerSecond => "Tbit/s",
        Unit::GigabitsPerSecond => "Gbit/s",
        Unit::MegabitsPerSecond => "Mbit/s",
        Unit::KilobitsPerSecond => "kbit/s",
        Unit::BitsPerSecond => "bit/s",
        Unit::CountPerSecond => "{count}/s",
    }
}

/// Inverse of [`unit_to_ucum`]. Returns `None` for codes without a
/// facade equivalent; the instrument is then described without a unit.
pub fn unit_from_ucum(code: &str) -> Option<Unit> {
    [
        Unit::Count,
        Unit::Percent,
        Unit::Seconds,
        Unit::Milliseconds,
        Unit::Microseconds,
        Unit::Nanoseconds,
        Unit::Tebibytes,
        Unit::Gibibytes,
        Unit::Mebibytes,
        Unit::Kibibytes,
        Unit::Bytes,
        Unit::TerabitsPerSecond,
        Unit::GigabitsPerSecond,
        Unit::MegabitsPerSecond,
        Unit::KilobitsPerSecond,
        Unit::BitsPerSecond,
        Unit::CountPerSecond,
    ]
    .into_iter()
    .find(|unit| unit_to_ucum(*unit) == code)
}

/// Bucket advice for a histogram named `name`: the SRD's latency buckets
/// for a histogram described in seconds or named `*_seconds`, its
/// byte-size buckets for one described in bytes or named `*_bytes`, and
/// `None` otherwise. The unit from `describe_histogram!` takes precedence
/// over the name suffix when both are present and disagree.
pub fn histogram_advice(name: &str, unit: Option<Unit>) -> Option<&'static [f64]> {
    match unit {
        Some(Unit::Seconds) => Some(LATENCY_SECONDS_BOUNDARIES),
        Some(Unit::Bytes) => Some(BYTE_SIZE_BOUNDARIES),
        Some(_) => None,
        None if name.ends_with("_seconds") => Some(LATENCY_SECONDS_BOUNDARIES),
        None if name.ends_with("_bytes") => Some(BYTE_SIZE_BOUNDARIES),
        None => None,
    }
}

/// Source of the host callbacks a recorder forwards through.
type HostSource = fn() -> Option<marshal::HostCallbacks<'static>>;

/// `metrics::Recorder` that forwards to the host's metrics sink. Install
/// once at plugin init via [`install`].
pub struct HostMetricsRecorder {
    host: HostSource,
    state: Mutex<RecorderState>,
}

impl Default for HostMetricsRecorder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct RecorderState {
    /// `describe_*!` data by metric name.
    descriptions: HashMap<String, (Option<Unit>, String)>,
    /// Host handle per `(name, kind)`; `None` once the host has no sink
    /// or refused the registration.
    instruments: HashMap<(String, InstrumentKindV1), Option<u64>>,
    counters: HashMap<Key, Counter>,
    gauges: HashMap<Key, Gauge>,
    histograms: HashMap<Key, Histogram>,
}

impl HostMetricsRecorder {
    /// A recorder forwarding through the host registered by the plugin's
    /// init thunk ([`marshal::host`]).
    pub fn new() -> Self {
        Self::with_host_source(marshal::host)
    }

    fn with_host_source(host: HostSource) -> Self {
        Self {
            host,
            state: Mutex::default(),
        }
    }

    fn describe(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.state
            .lock()
            .descriptions
            .insert(key.as_str().to_string(), (unit, description.into_owned()));
    }

    /// Resolve the host handle for `key`'s name and `kind`, registering
    /// it on first use. Returns `None` when metrics cannot reach the host.
    fn instrument(
        &self,
        state: &mut RecorderState,
        key: &Key,
        kind: InstrumentKindV1,
    ) -> Option<HostInstrument> {
        let name = key.name();
        let handle = match state.instruments.get(&(name.to_string(), kind)) {
            Some(handle) => *handle,
            None => {
                // Pre-init or null host: nothing to register with yet, so
                // leave the slot unresolved rather than caching a miss.
                let host = (self.host)()?;
                let (unit, description) = state
                    .descriptions
                    .get(name)
                    .map(|(unit, description)| (*unit, description.as_str()))
                    .unwrap_or((None, ""));
                let advice = match kind {
                    InstrumentKindV1::Histogram => histogram_advice(name, unit),
                    _ => None,
                };
                let ucum = unit.map_or("", unit_to_ucum);
                let handle = match host.register_instrument(name, kind, ucum, description, advice) {
                    Ok(handle) => handle,
                    Err(error) => {
                        tracing::warn!(
                            metric = name,
                            error = %error,
                            "host refused metric instrument; dropping its values"
                        );
                        None
                    }
                };
                state.instruments.insert((name.to_string(), kind), handle);
                handle
            }
        }?;
        Some(HostInstrument {
            host: self.host,
            kind,
            handle,
            labels: key
                .labels()
                .map(|label| (label.key().to_string(), label.value().to_string()))
                .collect(),
        })
    }
}

impl Recorder for HostMetricsRecorder {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(key, unit, description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(key, unit, description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(key, unit, description);
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        let mut state = self.state.lock();
        if let Some(counter) = state.counters.get(key) {
            return counter.clone();
        }
        let Some(instrument) = self.instrument(&mut state, key, InstrumentKindV1::Counter) else {
            return Counter::noop();
        };
        let counter = Counter::from_arc(Arc::new(HostCounter {
            instrument,
            total: AtomicU64::new(0),
            forwarded: AtomicBool::new(false),
        }));
        state.counters.insert(key.clone(), counter.clone());
        counter
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        let mut state = self.state.lock();
        if let Some(gauge) = state.gauges.get(key) {
            return gauge.clone();
        }
        let Some(instrument) = self.instrument(&mut state, key, InstrumentKindV1::Gauge) else {
            return Gauge::noop();
        };
        let gauge = Gauge::from_arc(Arc::new(HostGauge {
            instrument,
            value: Mutex::new(0.0),
        }));
        state.gauges.insert(key.clone(), gauge.clone());
        gauge
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        let mut state = self.state.lock();
        if let Some(histogram) = state.histograms.get(key) {
            return histogram.clone();
        }
        let Some(instrument) = self.instrument(&mut state, key, InstrumentKindV1::Histogram) else {
            return Histogram::noop();
        };
        let histogram = Histogram::from_arc(Arc::new(HostHistogram { instrument }));
        state.histograms.insert(key.clone(), histogram.clone());
        histogram
    }
}

/// One registered instrument plus the label set of the facade key it
/// serves.
struct HostInstrument {
    host: HostSource,
    kind: InstrumentKindV1,
    handle: u64,
    labels: Vec<(String, String)>,
}

impl HostInstrument {
    fn record(&self, value: f64) {
        if let Some(host) = (self.host)() {
            host.record_metric(
                self.kind,
                self.handle,
                value,
                self.labels
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            );
        }
    }
}

struct HostCounter {
    instrument: HostInstrument,
    /// Running total, so `absolute` can forward only the increase.
    total: AtomicU64,
    /// Whether any update has reached the host. The first `absolute` forwards
    /// even a zero increase so the series exists there, as it would in-process.
    forwarded: AtomicBool,
}

impl CounterFn for HostCounter {
    fn increment(&self, value: u64) {
        self.forwarded.store(true, Ordering::Relaxed);
        self.total.fetch_add(value, Ordering::Relaxed);
        self.instrument.record(value as f64);
    }

    fn absolute(&self, value: u64) {
        let previous = self.total.fetch_max(value, Ordering::Relaxed);
        let first = !self.forwarded.swap(true, Ordering::Relaxed);
        if value > previous {
            self.instrument.record((value - previous) as f64);
        } else if first {
            self.instrument.record(0.0);
        }
    }
}

struct HostGauge {
    instrument: HostInstrument,
    /// Last value set; held across the forward so concurrent updates
    /// reach the host in the order they were applied.
    value: Mutex<f64>,
}

impl HostGauge {
    fn update(&self, apply: impl FnOnce(f64) -> f64) {
        let mut value = self.value.lock();
        *value = apply(*value);
        self.instrument.record(*value);
    }
}

impl GaugeFn for HostGauge {
    fn increment(&self, value: f64) {
        self.update(|current| current + value);
    }

    fn decrement(&self, value: f64) {
        self.update(|current| current - value);
    }

    fn set(&self, value: f64) {
        self.update(|_| value);
    }
}

struct HostHistogram {
    instrument: HostInstrument,
}

impl HistogramFn for HostHistogram {
    fn record(&self, value: f64) {
        self.instrument.record(value);
    }
}

/// Install [`HostMetricsRecorder`] as the plugin's process-wide `metrics`
/// recorder. Idempotent — a second call finds a recorder already set and
/// is a no-op. Call from the plugin's init thunk after the host callbacks
/// are registered.
pub fn install() {
    let _ = metrics::set_global_recorder(HostMetricsRecorder::new());
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::ffi;

    /// One host-side metrics callback, as the stub host saw it.
    #[derive(Clone, Debug, PartialEq)]
    enum Call {
        Register {
            name: String,
            kind: u32,
            unit: String,
            description: String,
            advice: Option<Vec<f64>>,
        },
        Record {
            slot: &'static str,
            instrument: u64,
            value: f64,
            labels: Vec<(String, String)>,
        },
        Counter {
            name: String,
            labels: Vec<(String, String)>,
            value: u64,
        },
    }

    thread_local! {
        static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
        static HOST: RefCell<*const ffi::HostCallbacks> = const { RefCell::new(std::ptr::null()) };
    }

    unsafe fn read(value: &ffi::Str) -> String {
        let bytes = unsafe { std::slice::from_raw_parts(value.ptr as *const u8, value.len) };
        std::str::from_utf8(bytes).unwrap().to_owned()
    }

    unsafe extern "C" fn stub_register(
        _state: *mut core::ffi::c_void,
        descriptor: *const ffi::InstrumentDescriptorV1,
        out_instrument: *mut u64,
    ) -> *mut ffi::Error {
        unsafe {
            let descriptor = &*descriptor;
            assert_eq!(
                descriptor.struct_size,
                std::mem::size_of::<ffi::InstrumentDescriptorV1>()
            );
            let advice = descriptor.histogram_advice.as_ref().map(|advice| {
                assert_eq!(
                    advice.struct_size,
                    std::mem::size_of::<ffi::HistogramAdviceV1>()
                );
                std::slice::from_raw_parts(advice.boundaries, advice.count).to_vec()
            });
            let call = Call::Register {
                name: read(&descriptor.name),
                kind: descriptor.kind,
                unit: read(&descriptor.unit),
                description: read(&descriptor.description),
                advice,
            };
            let handle = CALLS.with_borrow_mut(|calls| {
                calls.push(call);
                calls.len() as u64
            });
            out_instrument.write(handle);
        }
        std::ptr::null_mut()
    }

    unsafe fn stub_record(
        slot: &'static str,
        instrument: u64,
        value: f64,
        labels: *const ffi::MetricLabelV1,
        label_count: usize,
    ) {
        let labels = if label_count == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(labels, label_count) }
                .iter()
                .map(|label| unsafe { (read(&label.key), read(&label.value)) })
                .collect()
        };
        CALLS.with_borrow_mut(|calls| {
            calls.push(Call::Record {
                slot,
                instrument,
                value,
                labels,
            })
        });
    }

    unsafe extern "C" fn stub_add(
        _state: *mut core::ffi::c_void,
        instrument: u64,
        value: f64,
        labels: *const ffi::MetricLabelV1,
        label_count: usize,
        trace_context: *const core::ffi::c_void,
    ) {
        assert!(
            trace_context.is_null(),
            "plugins pass no exemplar context yet"
        );
        unsafe { stub_record("add", instrument, value, labels, label_count) }
    }

    unsafe extern "C" fn stub_observe(
        _state: *mut core::ffi::c_void,
        instrument: u64,
        value: f64,
        labels: *const ffi::MetricLabelV1,
        label_count: usize,
        trace_context: *const core::ffi::c_void,
    ) {
        assert!(
            trace_context.is_null(),
            "plugins pass no exemplar context yet"
        );
        unsafe { stub_record("observe", instrument, value, labels, label_count) }
    }

    unsafe extern "C" fn stub_set(
        _state: *mut core::ffi::c_void,
        instrument: u64,
        value: f64,
        labels: *const ffi::MetricLabelV1,
        label_count: usize,
    ) {
        unsafe { stub_record("set", instrument, value, labels, label_count) }
    }

    unsafe extern "C" fn stub_secret_get(
        _: *mut core::ffi::c_void,
        _: *const ffi::SecretKey,
        _: *mut ffi::Optional<ffi::SecretBytes>,
    ) -> *mut ffi::Error {
        unreachable!()
    }

    unsafe extern "C" fn stub_secret_put(
        _: *mut core::ffi::c_void,
        _: *const ffi::SecretKey,
        _: *const ffi::SecretBytes,
    ) -> *mut ffi::Error {
        unreachable!()
    }

    unsafe extern "C" fn stub_secret_delete(
        _: *mut core::ffi::c_void,
        _: *const ffi::SecretKey,
    ) -> *mut ffi::Error {
        unreachable!()
    }

    unsafe extern "C" fn stub_refresh(
        _: *mut core::ffi::c_void,
        _: *const ffi::Str,
        _: *const ffi::ConnectionId,
        _: u64,
        _: *mut core::ffi::c_void,
        _: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        unreachable!()
    }

    unsafe extern "C" fn stub_log(
        _: *mut core::ffi::c_void,
        _: u8,
        _: *const ffi::Str,
        _: *const ffi::Str,
    ) {
    }

    unsafe extern "C" fn stub_counter(
        _: *mut core::ffi::c_void,
        name: *const ffi::Str,
        labels: *const ffi::MetricLabel,
        label_count: usize,
        value: u64,
    ) {
        let labels = if label_count == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(labels, label_count) }
                .iter()
                .map(|label| unsafe { (read(&label.key), read(&label.value)) })
                .collect()
        };
        let name = unsafe { read(&*name) };
        CALLS.with_borrow_mut(|calls| {
            calls.push(Call::Counter {
                name,
                labels,
                value,
            })
        });
    }

    /// `register_instrument` of a host that refuses every instrument.
    unsafe extern "C" fn stub_register_refused(
        _state: *mut core::ffi::c_void,
        descriptor: *const ffi::InstrumentDescriptorV1,
        _out_instrument: *mut u64,
    ) -> *mut ffi::Error {
        let name = unsafe { read(&(*descriptor).name) };
        CALLS.with_borrow_mut(|calls| {
            calls.push(Call::Register {
                name,
                kind: unsafe { (*descriptor).kind },
                unit: String::new(),
                description: String::new(),
                advice: None,
            })
        });
        ffi::abi_alloc::abi_box(marshal::error::to_ffi(&crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            "refused by the stub host",
        )))
    }

    /// `register_instrument` of a host that reports success but writes
    /// no handle.
    unsafe extern "C" fn stub_register_no_handle(
        _state: *mut core::ffi::c_void,
        descriptor: *const ffi::InstrumentDescriptorV1,
        out_instrument: *mut u64,
    ) -> *mut ffi::Error {
        let name = unsafe { read(&(*descriptor).name) };
        CALLS.with_borrow_mut(|calls| {
            calls.push(Call::Register {
                name,
                kind: unsafe { (*descriptor).kind },
                unit: String::new(),
                description: String::new(),
                advice: None,
            })
        });
        unsafe { out_instrument.write(0) };
        std::ptr::null_mut()
    }

    type RegisterFn = unsafe extern "C" fn(
        *mut core::ffi::c_void,
        *const ffi::InstrumentDescriptorV1,
        *mut u64,
    ) -> *mut ffi::Error;

    /// Install a leaked stub host on this thread with the full table.
    fn install_stub_host(register: RegisterFn) {
        install_stub_host_with_sink_size(register, std::mem::size_of::<ffi::HostMetricsSinkV1>());
    }

    /// Install a leaked stub host whose metrics sink declares
    /// `sink_struct_size`, as a host built against a shorter sink would.
    fn install_stub_host_with_sink_size(register: RegisterFn, sink_struct_size: usize) {
        let callbacks: &'static ffi::HostCallbacks = Box::leak(Box::new(ffi::HostCallbacks {
            struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
            host_state: std::ptr::null_mut(),
            secret_get: stub_secret_get,
            secret_put: stub_secret_put,
            secret_delete: stub_secret_delete,
            auth_refresh_lock_with_refresh: stub_refresh,
            host_kind: ffi::HostKindV1::Library as u32,
            log: stub_log,
            metrics: Box::leak(Box::new(ffi::HostMetricsSinkV1 {
                struct_size: sink_struct_size,
                register_instrument: Some(register),
                add: Some(stub_add),
                observe: Some(stub_observe),
                set: Some(stub_set),
            })),
            auth_refresh_lock_try_with_refresh: None,
            counter: Some(stub_counter),
            tracer: std::ptr::null(),
            token_rotated: None,
        }));
        HOST.with_borrow_mut(|host| *host = std::ptr::from_ref(callbacks));
        CALLS.with_borrow_mut(Vec::clear);
    }

    /// `ffi::HostCallbacks` as a host built before the `metrics` field
    /// lays it out: the same prefix, and nothing after `log`.
    #[repr(C)]
    struct LogEraHostCallbacks {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
        log: ffi::HostLogFn,
    }

    /// Install a leaked stub host on this thread whose allocation really
    /// ends at `log`, as a host built before the `metrics` field supplies.
    fn install_log_era_stub_host() {
        let callbacks: &'static LogEraHostCallbacks = Box::leak(Box::new(LogEraHostCallbacks {
            struct_size: std::mem::size_of::<LogEraHostCallbacks>(),
            host_state: std::ptr::null_mut(),
            secret_get: stub_secret_get,
            secret_put: stub_secret_put,
            secret_delete: stub_secret_delete,
            auth_refresh_lock_with_refresh: stub_refresh,
            host_kind: ffi::HostKindV1::Broker as u32,
            log: stub_log,
        }));
        // A pointer to the shorter prefix struct is what a log-era host
        // hands over; the wrapper reads fields in place and gates
        // `metrics` on `struct_size`, so it never touches the bytes past
        // `log` that this allocation lacks.
        let raw = std::ptr::from_ref(callbacks).cast::<ffi::HostCallbacks>();
        HOST.with_borrow_mut(|host| *host = raw);
        CALLS.with_borrow_mut(Vec::clear);
    }

    /// `ffi::HostCallbacks` as a host built before the metrics sink lays it
    /// out: the shipped prefix through `counter`, and nothing after.
    #[repr(C)]
    struct CounterEraHostCallbacks {
        struct_size: usize,
        host_state: *mut core::ffi::c_void,
        secret_get: ffi::HostSecretGetFn,
        secret_put: ffi::HostSecretPutFn,
        secret_delete: ffi::HostSecretDeleteFn,
        auth_refresh_lock_with_refresh: ffi::HostAuthRefreshLockFn,
        host_kind: u32,
        log: ffi::HostLogFn,
        counter: Option<ffi::HostCounterFn>,
    }

    /// Install a leaked stub host on this thread whose allocation really
    /// ends at `counter`, as a host built before the metrics sink supplies.
    fn install_counter_era_stub_host() {
        let callbacks: &'static CounterEraHostCallbacks =
            Box::leak(Box::new(CounterEraHostCallbacks {
                struct_size: std::mem::size_of::<CounterEraHostCallbacks>(),
                host_state: std::ptr::null_mut(),
                secret_get: stub_secret_get,
                secret_put: stub_secret_put,
                secret_delete: stub_secret_delete,
                auth_refresh_lock_with_refresh: stub_refresh,
                host_kind: ffi::HostKindV1::Library as u32,
                log: stub_log,
                counter: Some(stub_counter),
            }));
        let raw = std::ptr::from_ref(callbacks).cast::<ffi::HostCallbacks>();
        HOST.with_borrow_mut(|host| *host = raw);
        CALLS.with_borrow_mut(Vec::clear);
    }

    fn stub_host() -> Option<marshal::HostCallbacks<'static>> {
        let raw = HOST.with_borrow(|host| *host);
        // SAFETY: leaked for the process lifetime; `struct_size` bounds
        // what the wrapper reads.
        unsafe { marshal::HostCallbacks::from_raw(raw) }
    }

    fn calls() -> Vec<Call> {
        CALLS.with_borrow(Clone::clone)
    }

    fn record(slot: &'static str, instrument: u64, value: f64, labels: &[(&str, &str)]) -> Call {
        Call::Record {
            slot,
            instrument,
            value,
            labels: labels
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        }
    }

    /// Size a host built before the `metrics` field declares.
    fn log_era_struct_size() -> usize {
        std::mem::offset_of!(ffi::HostCallbacks, log) + std::mem::size_of::<ffi::HostLogFn>()
    }

    /// Size a host built before the metrics sink declares: through `counter`.
    fn counter_era_struct_size() -> usize {
        std::mem::offset_of!(ffi::HostCallbacks, counter)
            + std::mem::size_of::<Option<ffi::HostCounterFn>>()
    }

    #[test]
    fn facade_counters_register_once_and_forward_through_add() {
        install_stub_host(stub_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::describe_counter!("plugin_requests_total", "Requests seen.");
            metrics::counter!("plugin_requests_total", "outcome" => "hit").increment(2);
            metrics::counter!("plugin_requests_total", "outcome" => "miss").increment(1);
            metrics::counter!("plugin_requests_total", "outcome" => "hit").absolute(5);
            // An absolute value below the running total forwards nothing.
            metrics::counter!("plugin_requests_total", "outcome" => "hit").absolute(4);
        });
        assert_eq!(
            calls(),
            vec![
                Call::Register {
                    name: "plugin_requests_total".into(),
                    kind: ffi::InstrumentKindV1::Counter as u32,
                    unit: String::new(),
                    description: "Requests seen.".into(),
                    advice: None,
                },
                record("add", 1, 2.0, &[("outcome", "hit")]),
                record("add", 1, 1.0, &[("outcome", "miss")]),
                record("add", 1, 3.0, &[("outcome", "hit")]),
            ]
        );
    }

    #[test]
    fn a_zero_absolute_counter_materializes_its_series() {
        install_stub_host(stub_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("plugin_zero_total", "outcome" => "hit").absolute(0);
            // Later absolute values that do not increase forward nothing.
            metrics::counter!("plugin_zero_total", "outcome" => "hit").absolute(0);
        });
        assert_eq!(
            calls(),
            vec![
                Call::Register {
                    name: "plugin_zero_total".into(),
                    kind: ffi::InstrumentKindV1::Counter as u32,
                    unit: String::new(),
                    description: String::new(),
                    advice: None,
                },
                record("add", 1, 0.0, &[("outcome", "hit")]),
            ]
        );
    }

    #[test]
    fn facade_gauges_forward_their_running_value_through_set() {
        install_stub_host(stub_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::gauge!("plugin_inflight").increment(3.0);
            metrics::gauge!("plugin_inflight").decrement(1.0);
            metrics::gauge!("plugin_inflight").set(7.5);
        });
        let calls = calls();
        assert!(matches!(
            &calls[0],
            Call::Register { kind, .. } if *kind == ffi::InstrumentKindV1::Gauge as u32
        ));
        assert_eq!(
            calls[1..],
            [
                record("set", 1, 3.0, &[]),
                record("set", 1, 2.0, &[]),
                record("set", 1, 7.5, &[]),
            ]
        );
    }

    #[test]
    fn facade_histograms_carry_unit_and_bucket_advice() {
        install_stub_host(stub_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::describe_histogram!("plugin_latency_seconds", Unit::Seconds, "Latency.");
            metrics::describe_histogram!("plugin_read_bytes", Unit::Bytes, "Read sizes.");
            metrics::histogram!("plugin_latency_seconds", "op" => "read").record(0.25);
            metrics::histogram!("plugin_read_bytes").record(4096.0);
            metrics::histogram!("plugin_ratio").record(0.5);
            // Described nowhere in the plugin: advice follows the name.
            metrics::histogram!("plugin_lookup_duration_seconds").record(0.01);
            metrics::histogram!("plugin_fill_bytes").record(512.0);
        });
        let calls = calls();
        assert_eq!(
            calls[0],
            Call::Register {
                name: "plugin_latency_seconds".into(),
                kind: ffi::InstrumentKindV1::Histogram as u32,
                unit: "s".into(),
                description: "Latency.".into(),
                advice: Some(LATENCY_SECONDS_BOUNDARIES.to_vec()),
            }
        );
        assert_eq!(calls[1], record("observe", 1, 0.25, &[("op", "read")]));
        assert!(matches!(
            &calls[2],
            Call::Register { unit, advice: Some(advice), .. }
                if unit == "By" && advice == BYTE_SIZE_BOUNDARIES
        ));
        assert!(matches!(
            &calls[4],
            Call::Register { unit, advice: None, .. } if unit.is_empty()
        ));
        assert!(matches!(
            &calls[6],
            Call::Register { unit, advice: Some(advice), .. }
                if unit.is_empty() && advice == LATENCY_SECONDS_BOUNDARIES
        ));
        assert!(matches!(
            &calls[8],
            Call::Register { unit, advice: Some(advice), .. }
                if unit.is_empty() && advice == BYTE_SIZE_BOUNDARIES
        ));
    }

    #[test]
    fn histogram_advice_follows_unit_then_name_suffix() {
        assert_eq!(
            histogram_advice("plugin_ratio", Some(Unit::Seconds)),
            Some(LATENCY_SECONDS_BOUNDARIES)
        );
        assert_eq!(
            histogram_advice("plugin_lookup_duration_seconds", None),
            Some(LATENCY_SECONDS_BOUNDARIES)
        );
        assert_eq!(
            histogram_advice("plugin_fill_bytes", None),
            Some(BYTE_SIZE_BOUNDARIES)
        );
        // An explicit unit wins over the name.
        assert_eq!(
            histogram_advice("plugin_fill_bytes", Some(Unit::Seconds)),
            Some(LATENCY_SECONDS_BOUNDARIES)
        );
        assert_eq!(
            histogram_advice("plugin_wait_seconds", Some(Unit::Milliseconds)),
            None
        );
        assert_eq!(histogram_advice("plugin_ratio", None), None);
    }

    #[test]
    fn a_refused_registration_is_attempted_once_and_its_values_dropped() {
        for register in [
            stub_register_refused as RegisterFn,
            stub_register_no_handle as RegisterFn,
        ] {
            install_stub_host(register);
            let recorder = HostMetricsRecorder::with_host_source(stub_host);
            metrics::with_local_recorder(&recorder, || {
                for _ in 0..3 {
                    metrics::counter!("plugin_refused_total", "outcome" => "hit").increment(1);
                    metrics::counter!("plugin_refused_total", "outcome" => "miss").increment(1);
                    metrics::histogram!("plugin_refused_seconds").record(0.5);
                }
            });
            // One `register_instrument` per (name, kind), none per update,
            // and no `add` / `observe` for a handle the host never issued.
            assert_eq!(
                calls(),
                vec![
                    Call::Register {
                        name: "plugin_refused_total".into(),
                        kind: ffi::InstrumentKindV1::Counter as u32,
                        unit: String::new(),
                        description: String::new(),
                        advice: None,
                    },
                    Call::Register {
                        name: "plugin_refused_seconds".into(),
                        kind: ffi::InstrumentKindV1::Histogram as u32,
                        unit: String::new(),
                        description: String::new(),
                        advice: None,
                    },
                ]
            );
        }
    }

    #[test]
    fn hosts_without_the_metrics_field_receive_no_metric_calls() {
        // A plugin built with the metrics sink, loaded by a host whose
        // allocation and `struct_size` end at `log`.
        install_log_era_stub_host();
        let host = stub_host().unwrap();
        assert_eq!(host.struct_size(), log_era_struct_size());
        // The prefix fields are still read in place through the pointer.
        assert!(host.is_broker());
        host.log(ffi::LogLevelV1::Info, "test", "reaches the log-era slot");
        assert_eq!(
            host.register_instrument(
                "old_host_total",
                ffi::InstrumentKindV1::Counter,
                "",
                "",
                None
            )
            .unwrap(),
            None
        );
        host.record_metric(ffi::InstrumentKindV1::Counter, 1, 1.0, []);

        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("old_host_total").increment(1);
            metrics::histogram!("old_host_seconds").record(1.0);
        });
        assert!(calls().is_empty(), "{:?}", calls());
    }

    #[test]
    fn sink_pointer_supports_null_and_independent_growth() {
        install_stub_host(stub_register);
        // SAFETY: the stub points to a full, immutable callback table.
        let mut callbacks = unsafe { std::ptr::read(HOST.with_borrow(|host| *host)) };
        callbacks.metrics = std::ptr::null();
        // SAFETY: callbacks and its pointed-at data outlive each use below.
        let host = unsafe { crate::marshal::HostCallbacks::from_raw(&callbacks) }.unwrap();
        assert_eq!(
            host.register_instrument("null_sink", ffi::InstrumentKindV1::Counter, "", "", None)
                .unwrap(),
            None
        );

        #[repr(C)]
        struct ExtendedSink {
            prefix: ffi::HostMetricsSinkV1,
            extra: usize,
        }
        #[repr(C)]
        struct ExtendedCallbacks {
            prefix: ffi::HostCallbacks,
            next_callback: usize,
        }
        let sink = ExtendedSink {
            prefix: ffi::HostMetricsSinkV1 {
                struct_size: std::mem::size_of::<ExtendedSink>(),
                register_instrument: Some(stub_register),
                add: Some(stub_add),
                observe: Some(stub_observe),
                set: Some(stub_set),
            },
            extra: 42,
        };
        callbacks.metrics = &sink.prefix;
        callbacks.struct_size = std::mem::size_of::<ExtendedCallbacks>();
        let extended = ExtendedCallbacks {
            prefix: callbacks,
            next_callback: 123,
        };
        assert_eq!(
            std::mem::offset_of!(ExtendedCallbacks, next_callback),
            std::mem::size_of::<ffi::HostCallbacks>()
        );
        // SAFETY: both complete tables remain alive throughout these calls.
        let host = unsafe { crate::marshal::HostCallbacks::from_raw(&extended.prefix) }.unwrap();
        let handle = host
            .register_instrument(
                "extended_sink",
                ffi::InstrumentKindV1::Counter,
                "",
                "",
                None,
            )
            .unwrap()
            .unwrap();
        host.record_metric(ffi::InstrumentKindV1::Counter, handle, 1.0, []);
        assert_eq!(calls().last(), Some(&record("add", handle, 1.0, &[])));
        assert_eq!(extended.next_callback, 123);
    }

    #[test]
    fn sink_slots_are_gated_by_the_sink_struct_size() {
        // A host built against a sink that ends at `add` presents
        // `register_instrument` and `add`; `observe` and `set` read as
        // absent even though this allocation happens to hold them.
        let through_add =
            std::mem::offset_of!(ffi::HostMetricsSinkV1, add) + std::mem::size_of::<usize>();
        install_stub_host_with_sink_size(stub_register, through_add);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("short_sink_total").increment(1);
            metrics::histogram!("short_sink_seconds").record(0.5);
            metrics::gauge!("short_sink_depth").set(3.0);
        });
        assert_eq!(
            calls(),
            vec![
                Call::Register {
                    name: "short_sink_total".into(),
                    kind: ffi::InstrumentKindV1::Counter as u32,
                    unit: String::new(),
                    description: String::new(),
                    advice: None,
                },
                record("add", 1, 1.0, &[]),
                Call::Register {
                    name: "short_sink_seconds".into(),
                    kind: ffi::InstrumentKindV1::Histogram as u32,
                    unit: String::new(),
                    description: String::new(),
                    advice: Some(LATENCY_SECONDS_BOUNDARIES.to_vec()),
                },
                Call::Register {
                    name: "short_sink_depth".into(),
                    kind: ffi::InstrumentKindV1::Gauge as u32,
                    unit: String::new(),
                    description: String::new(),
                    advice: None,
                },
            ]
        );

        // A sink too short to hold `register_instrument` is no sink.
        install_stub_host_with_sink_size(stub_register, std::mem::size_of::<usize>());
        let host = stub_host().unwrap();
        assert_eq!(
            host.register_instrument(
                "no_sink_total",
                ffi::InstrumentKindV1::Counter,
                "",
                "",
                None
            )
            .unwrap(),
            None
        );
        assert!(calls().is_empty(), "{:?}", calls());
    }

    #[test]
    fn metrics_field_appends_after_the_counter_era_prefix() {
        // Plugins built before the metrics sink read the shipped prefix
        // through `counter`, so a newer host must keep every one of those
        // fields at its existing offset.
        use std::mem::offset_of;
        assert_eq!(
            offset_of!(ffi::HostCallbacks, struct_size),
            offset_of!(CounterEraHostCallbacks, struct_size)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, host_state),
            offset_of!(CounterEraHostCallbacks, host_state)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, secret_get),
            offset_of!(CounterEraHostCallbacks, secret_get)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, secret_put),
            offset_of!(CounterEraHostCallbacks, secret_put)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, secret_delete),
            offset_of!(CounterEraHostCallbacks, secret_delete)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, auth_refresh_lock_with_refresh),
            offset_of!(CounterEraHostCallbacks, auth_refresh_lock_with_refresh)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, host_kind),
            offset_of!(CounterEraHostCallbacks, host_kind)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, log),
            offset_of!(CounterEraHostCallbacks, log)
        );
        assert_eq!(
            offset_of!(ffi::HostCallbacks, counter),
            offset_of!(CounterEraHostCallbacks, counter)
        );
        assert_eq!(
            counter_era_struct_size(),
            std::mem::size_of::<CounterEraHostCallbacks>()
        );
        assert!(offset_of!(ffi::HostCallbacks, metrics) >= counter_era_struct_size());
    }

    #[test]
    fn counter_forwarding_works_across_the_metrics_layout_change() {
        // A host built before the metrics sink forwards counters and
        // declares no sink: the plugin reads `counter` in place and gates
        // `metrics` on `struct_size`.
        install_counter_era_stub_host();
        let host = stub_host().unwrap();
        assert_eq!(host.struct_size(), counter_era_struct_size());
        assert!(host.counter("counter_era_total", &[("route", "http")], 3));
        assert_eq!(
            calls(),
            vec![Call::Counter {
                name: "counter_era_total".into(),
                labels: vec![("route".into(), "http".into())],
                value: 3,
            }]
        );
        assert_eq!(
            host.register_instrument(
                "counter_era_sink_total",
                ffi::InstrumentKindV1::Counter,
                "",
                "",
                None
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn current_host_forwards_counters_through_the_unchanged_slot() {
        // A current host's counter slot sits where the shipped plugins read it.
        install_stub_host(stub_register);
        let host = stub_host().unwrap();
        assert!(host.counter("current_total", &[], 2));
        assert_eq!(
            calls(),
            vec![Call::Counter {
                name: "current_total".into(),
                labels: Vec::new(),
                value: 2,
            }]
        );
    }

    #[test]
    fn ucum_codes_round_trip_through_facade_units() {
        for unit in [Unit::Seconds, Unit::Bytes, Unit::Count, Unit::BitsPerSecond] {
            assert_eq!(unit_from_ucum(unit_to_ucum(unit)), Some(unit));
        }
        assert_eq!(unit_from_ucum("{request}"), None);
        assert_eq!(unit_from_ucum(""), None);
    }

    fn cache_hit() -> crate::content_cache::CacheStatus {
        crate::content_cache::CacheStatus {
            status: Some("HIT".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn content_cache_counter_reaches_a_sink_host_through_the_sink() {
        // The host also offers `counter`; a sink takes precedence over it.
        install_stub_host(stub_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            cache_hit().record_metric_through(stub_host(), crate::content_cache::route_label::S3);
        });
        assert_eq!(
            calls(),
            vec![
                Call::Register {
                    name: "ovstorage_content_cache_responses_total".into(),
                    kind: InstrumentKindV1::Counter as u32,
                    unit: String::new(),
                    description: String::new(),
                    advice: None,
                },
                record("add", 1, 1.0, &[("status", "hit"), ("route", "s3")]),
            ]
        );
    }

    #[test]
    fn content_cache_counter_reaches_a_sink_host_without_add_through_counter() {
        // The sink registers instruments but its size stops short of `add`.
        let through_register = std::mem::offset_of!(ffi::HostMetricsSinkV1, register_instrument)
            + std::mem::size_of::<usize>();
        install_stub_host_with_sink_size(stub_register, through_register);
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            cache_hit().record_metric_through(stub_host(), crate::content_cache::route_label::S3);
        });
        assert_eq!(
            calls(),
            vec![Call::Counter {
                name: "ovstorage_content_cache_responses_total".into(),
                labels: vec![
                    ("status".into(), "hit".into()),
                    ("route".into(), "s3".into()),
                ],
                value: 1,
            }]
        );
    }

    #[test]
    fn content_cache_counter_reaches_a_pre_sink_host_through_counter() {
        install_counter_era_stub_host();
        let recorder = HostMetricsRecorder::with_host_source(stub_host);
        metrics::with_local_recorder(&recorder, || {
            cache_hit().record_metric_through(stub_host(), crate::content_cache::route_label::S3);
        });
        assert_eq!(
            calls(),
            vec![Call::Counter {
                name: "ovstorage_content_cache_responses_total".into(),
                labels: vec![
                    ("status".into(), "hit".into()),
                    ("route".into(), "s3".into()),
                ],
                value: 1,
            }]
        );
    }
}
