// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Host side of the plugin metrics sink (`HostCallbacks::metrics`).
//!
//! Loaded plugins forward their `metrics` facade traffic through
//! `ovstorage_plugin::metrics_recorder`; this adapter replays it into the
//! host binary's own `metrics` recorder (the broker's Prometheus/OTLP
//! fan-out, or whatever an embedder installed), next to the metrics the
//! host emits itself and describes in [`crate::metrics::describe_metrics`].
//!
//! Instruments live in one process-wide registry, so a handle stays valid
//! for every plugin and every `HostCallbacks` table in the process. Names
//! form one namespace shared with the host's own metrics: the first
//! registration of a name fixes its kind and unit, and a later plugin
//! registering the same name feeds the same instrument. Plugins run
//! in-process and are trusted, so this is a documented property rather
//! than a boundary. Each registration is described to the current
//! recorder once, when it is first seen. Kinds map onto the facade as
//! counter → `counter!` increments (the facade counter is integral, so
//! fractions carry over between adds), up-down counter → `gauge!` set to the running
//! total per label set, histogram → `histogram!`, and gauge → `gauge!`
//! sets.
//!
//! The host recorder's instrument for each `(handle, label set)` is
//! registered on first update and retained, so later updates record
//! against the retained instrument instead of registering again (RFC-0066
//! rules out per-call ad-hoc instrument creation). Install the recorder
//! before loading plugins: a retained instrument binds to the recorder
//! current when it is first used.
//!
//! Histogram bucket schema follows RFC-0066: every histogram must have a
//! defined set of boundaries, either the plugin's `histogram_advice` or a
//! host-configured View ([`configure_histogram_view`],
//! [`configure_histogram_suffix_view`], [`configure_histogram_fallback_view`]).
//! Advice is the default and any matching View overrides it (exact name,
//! then suffix, then fallback); a histogram with neither is a
//! registration error. The host copies and retains the effective
//! boundaries, and a host histogram-configuration adapter — the broker's
//! OTel bridge, which builds each instrument on first use — applies them
//! through [`histogram_boundaries`]. The `metrics` facade itself has no
//! per-instrument bucket hook, so an exporter configured only at build
//! time mirrors its exact-name, suffix, and fallback bucket configuration
//! into the View registry.
//!
//! The `add` and `observe` slots accept an optional exemplar trace
//! context, which this adapter ignores until the tracer sink gives it a
//! type.

use std::collections::HashMap;
use std::sync::{Mutex, RwLock};

use metrics::{Key, KeyName, Label, Level, Metadata, SharedString};
use ovstorage_plugin::ffi::{self, InstrumentKindV1};
use ovstorage_plugin::metrics_recorder::unit_from_ucum;
use ovstorage_plugin::{Error, ErrorCode, Result, marshal};

/// Slot table placed in every `HostCallbacks` this host hands out.
pub(crate) static SINK: ffi::HostMetricsSinkV1 = ffi::HostMetricsSinkV1 {
    struct_size: std::mem::size_of::<ffi::HostMetricsSinkV1>(),
    register_instrument: Some(host_metrics_register_instrument),
    add: Some(host_metrics_add),
    observe: Some(host_metrics_observe),
    set: Some(host_metrics_set),
};

struct Instrument {
    /// Leaked once per registration; the registry lives for the process.
    name: &'static str,
    kind: InstrumentKindV1,
    unit: String,
    description: String,
    /// Effective histogram bucket boundaries — the configured View if one
    /// matches, otherwise the plugin's advice. `None` for non-histogram
    /// instruments. Retained so a host histogram-configuration adapter can
    /// apply it via [`histogram_boundaries`].
    boundaries: Option<Vec<f64>>,
}

/// Registered instruments; a handle is its index plus one.
static INSTRUMENTS: RwLock<Vec<Instrument>> = RwLock::new(Vec::new());

/// Host recorder instruments retained per `(instrument index, label
/// set)`. Each is registered with the recorder on the first update that
/// names it and reused for every later one.
static RETAINED: Mutex<Option<RetainedInstruments>> = Mutex::new(None);

/// Retained instruments by `(instrument index, label set)`.
type RetainedInstruments = HashMap<(usize, Vec<Label>), Retained>;

/// One retained host recorder instrument.
enum Retained {
    Counter {
        counter: metrics::Counter,
        /// Fraction of the adds so far that has not yet been emitted.
        pending: f64,
    },
    /// The facade has no up-down primitive, so the running total is kept
    /// here and forwarded as a gauge value; exporters that take a gauge
    /// update as the last value (the OTel bridge) then report the sum
    /// rather than the delta.
    UpDown {
        gauge: metrics::Gauge,
        total: f64,
    },
    Histogram(metrics::Histogram),
    Gauge(metrics::Gauge),
}

/// A configured histogram View: the bucket boundaries the host's recorder
/// aggregates matching histograms into.
struct View {
    matcher: ViewMatcher,
    boundaries: Vec<f64>,
}

/// Which histogram names a [`View`] covers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ViewMatcher {
    /// Exactly `name`.
    Full(String),
    /// Every name ending in the suffix.
    Suffix(String),
}

/// Host-configured Views, declared by the embedder via
/// [`configure_histogram_view`] and [`configure_histogram_suffix_view`].
static VIEWS: RwLock<Vec<View>> = RwLock::new(Vec::new());

/// Bucket boundaries used by the host recorder for every histogram that
/// has no exact-name View.
static FALLBACK_VIEW: RwLock<Option<Vec<f64>>> = RwLock::new(None);

/// Declare the bucket boundaries the host's recorder aggregates `name`
/// into — a configured View in RFC-0066 terms. A View overrides a
/// plugin's bucket advice and satisfies the requirement that a histogram
/// registered without advice match a configured View. Call before loading
/// plugins, mirroring the exporter's own bucket configuration (e.g. the
/// broker's Prometheus `set_buckets_for_metric`).
///
/// Boundaries must be non-empty, finite, and strictly ascending.
/// Re-declaring a name replaces its boundaries.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] when `boundaries` is empty or
/// not a finite, strictly ascending sequence.
pub fn configure_histogram_view(name: impl Into<String>, boundaries: &[f64]) -> Result<()> {
    let name = name.into();
    if boundaries.is_empty() || !boundaries_valid(boundaries) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("histogram View `{name}` boundaries must be finite and strictly ascending"),
        ));
    }
    upsert_view(ViewMatcher::Full(name), boundaries);
    Ok(())
}

/// Declare the bucket boundaries the host's recorder aggregates every
/// histogram whose name ends in `suffix` into, unless an exact-name View
/// covers it. This mirrors a suffix bucket rule in the exporter (the
/// broker's Prometheus `Matcher::Suffix`), so a plugin's byte-size
/// histogram can carry the SRD's byte-size buckets while latency
/// histograms keep the latency schema. A suffix View overrides advice
/// that differs from it, logged at `debug`.
///
/// Boundaries must be non-empty, finite, and strictly ascending.
/// Re-declaring a suffix replaces its boundaries. Suffixes are matched in
/// declaration order.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] when `suffix` is empty or
/// `boundaries` is empty or not a finite, strictly ascending sequence.
pub fn configure_histogram_suffix_view(
    suffix: impl Into<String>,
    boundaries: &[f64],
) -> Result<()> {
    let suffix = suffix.into();
    if suffix.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "histogram suffix View needs a non-empty suffix",
        ));
    }
    if boundaries.is_empty() || !boundaries_valid(boundaries) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "histogram suffix View `*{suffix}` boundaries must be finite and strictly ascending"
            ),
        ));
    }
    upsert_view(ViewMatcher::Suffix(suffix), boundaries);
    Ok(())
}

fn upsert_view(matcher: ViewMatcher, boundaries: &[f64]) {
    let mut views = VIEWS.write().unwrap_or_else(|e| e.into_inner());
    match views.iter_mut().find(|view| view.matcher == matcher) {
        Some(view) => view.boundaries = boundaries.to_vec(),
        None => views.push(View {
            matcher,
            boundaries: boundaries.to_vec(),
        }),
    }
}

/// Declare the bucket boundaries the host recorder uses for histograms
/// without an exact-name View.
///
/// This is a catch-all configured View for recorders such as the broker's
/// Prometheus exporter, whose buckets are fixed when the recorder is built.
/// Plugin advice that differs from these boundaries is overridden, as with
/// any View, logged at `debug`. An exact-name View configured with
/// [`configure_histogram_view`] takes precedence over the fallback.
///
/// Boundaries must be non-empty, finite, and strictly ascending.
/// Reconfiguring the fallback replaces its boundaries.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] when `boundaries` is empty or
/// not a finite, strictly ascending sequence.
pub fn configure_histogram_fallback_view(boundaries: &[f64]) -> Result<()> {
    if boundaries.is_empty() || !boundaries_valid(boundaries) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "histogram fallback View boundaries must be finite and strictly ascending",
        ));
    }
    *FALLBACK_VIEW.write().unwrap_or_else(|e| e.into_inner()) = Some(boundaries.to_vec());
    Ok(())
}

/// Effective histogram bucket boundaries for `name`: its exact-name View,
/// a suffix View, the host's fallback View, or the retained advice of a
/// registered instrument, in that order. A host adapter that builds histogram
/// instruments (the OTel bridge) applies these so the exporter and plugin
/// sink agree. Returns `None` when no schema covers `name`.
pub fn histogram_boundaries(name: &str) -> Option<Vec<f64>> {
    if let Some(boundaries) = exact_view(name)
        .or_else(|| suffix_view(name))
        .or_else(matching_fallback_view)
    {
        return Some(boundaries);
    }
    let instruments = INSTRUMENTS.read().unwrap_or_else(|e| e.into_inner());
    instruments
        .iter()
        .find(|instrument| instrument.name == name)
        .and_then(|instrument| instrument.boundaries.clone())
}

/// The boundaries of the exact-name View for `name`, if one is configured.
fn exact_view(name: &str) -> Option<Vec<f64>> {
    let views = VIEWS.read().unwrap_or_else(|e| e.into_inner());
    views
        .iter()
        .find(|view| view.matcher == ViewMatcher::Full(name.to_owned()))
        .map(|view| view.boundaries.clone())
}

/// The boundaries of the first declared suffix View that fits `name`.
fn suffix_view(name: &str) -> Option<Vec<f64>> {
    let views = VIEWS.read().unwrap_or_else(|e| e.into_inner());
    views
        .iter()
        .find(|view| match &view.matcher {
            ViewMatcher::Suffix(suffix) => name.ends_with(suffix.as_str()),
            ViewMatcher::Full(_) => false,
        })
        .map(|view| view.boundaries.clone())
}

/// The host recorder's catch-all histogram boundaries, if configured.
fn matching_fallback_view() -> Option<Vec<f64>> {
    FALLBACK_VIEW
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// A boundary array is finite and strictly ascending.
fn boundaries_valid(boundaries: &[f64]) -> bool {
    boundaries.iter().all(|b| b.is_finite()) && boundaries.windows(2).all(|pair| pair[0] < pair[1])
}

/// Register the instrument `descriptor` names, or return the handle of a
/// matching earlier registration. The caller has checked the descriptor's
/// `struct_size` covers every field read here.
fn register(descriptor: &ffi::InstrumentDescriptorV1) -> Result<u64> {
    // SAFETY: the plugin vouches the descriptor's strings and advice are
    // valid for this call.
    let (name, unit, description) = unsafe {
        (
            marshal::primitive::str_borrow(&descriptor.name)?,
            marshal::primitive::str_borrow(&descriptor.unit)?,
            marshal::primitive::str_borrow(&descriptor.description)?,
        )
    };
    if name.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "metric instrument name is empty",
        ));
    }
    let kind = match descriptor.kind {
        x if x == InstrumentKindV1::Counter as u32 => InstrumentKindV1::Counter,
        x if x == InstrumentKindV1::UpDownCounter as u32 => InstrumentKindV1::UpDownCounter,
        x if x == InstrumentKindV1::Histogram as u32 => InstrumentKindV1::Histogram,
        x if x == InstrumentKindV1::Gauge as u32 => InstrumentKindV1::Gauge,
        other => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("metric `{name}` has unknown instrument kind {other}"),
            ));
        }
    };
    // Resolve the histogram bucket schema. RFC-0066: a configured View
    // overrides the plugin's advice and also satisfies the requirement
    // when the plugin supplied none; a histogram with neither is a
    // registration error.
    let boundaries = if kind == InstrumentKindV1::Histogram {
        // SAFETY: non-null advice is valid for this call.
        let advice = unsafe { read_advice(descriptor.histogram_advice, name)? };
        Some(resolve_histogram_boundaries(
            name,
            advice,
            exact_view(name)
                .or_else(|| suffix_view(name))
                .or_else(matching_fallback_view),
        )?)
    } else {
        None
    };

    let mut instruments = INSTRUMENTS.write().unwrap_or_else(|e| e.into_inner());
    if let Some(index) = instruments.iter().position(|i| i.name == name) {
        let existing = &instruments[index];
        if existing.kind != kind
            || existing.unit != unit
            || existing.description != description
            || existing.boundaries != boundaries
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "metric `{name}` is already registered as {:?} with unit `{}`",
                    existing.kind, existing.unit
                ),
            ));
        }
        return Ok(index as u64 + 1);
    }
    let name: &'static str = Box::leak(name.to_owned().into_boxed_str());
    describe(name, kind, unit, description);
    instruments.push(Instrument {
        name,
        kind,
        unit: unit.to_owned(),
        description: description.to_owned(),
        boundaries,
    });
    Ok(instruments.len() as u64)
}

/// Pick a histogram's schema: the configured `view` that matches the
/// name overrides any advice (RFC-0066's instrument-advisory rule);
/// otherwise the advice stands alone.
fn resolve_histogram_boundaries(
    name: &str,
    advice: Option<Vec<f64>>,
    view: Option<Vec<f64>>,
) -> Result<Vec<f64>> {
    if let Some(boundaries) = view {
        if advice.as_ref().is_some_and(|advice| advice != &boundaries) {
            tracing::debug!(
                target: "ovstorage.plugin_metrics",
                metric = name,
                "host histogram View overrides the plugin's bucket advice"
            );
        }
        return Ok(boundaries);
    }
    advice.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "histogram `{name}` has neither bucket advice nor a configured View; \
                 set histogram_advice or configure a View"
            ),
        )
    })
}

fn describe(name: &'static str, kind: InstrumentKindV1, unit: &str, description: &str) {
    let unit = unit_from_ucum(unit);
    if unit.is_none() && description.is_empty() {
        return;
    }
    let description = SharedString::from(description.to_owned());
    metrics::with_recorder(|recorder| {
        let key = KeyName::from_const_str(name);
        match kind {
            InstrumentKindV1::Counter => recorder.describe_counter(key, unit, description),
            InstrumentKindV1::UpDownCounter | InstrumentKindV1::Gauge => {
                recorder.describe_gauge(key, unit, description)
            }
            InstrumentKindV1::Histogram => recorder.describe_histogram(key, unit, description),
        }
    });
}

/// Copy and validate the plugin's histogram advice. Null advice or an
/// empty boundary array reads as "no usable advice" (`None`), so the
/// registration falls back to a configured View. Non-empty boundaries
/// must be finite and strictly ascending.
///
/// # Safety
///
/// A non-null `advice` must start with a readable `struct_size` and be
/// readable for that many bytes.
unsafe fn read_advice(
    advice: *const ffi::HistogramAdviceV1,
    name: &str,
) -> Result<Option<Vec<f64>>> {
    if advice.is_null() {
        return Ok(None);
    }
    // SAFETY: only the leading `struct_size` is read before the size is
    // checked, so a shorter allocation is rejected without touching bytes
    // past it.
    let struct_size = unsafe { std::ptr::addr_of!((*advice).struct_size).read() };
    if struct_size < std::mem::size_of::<ffi::HistogramAdviceV1>() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("metric `{name}` histogram advice struct_size is too small"),
        ));
    }
    // SAFETY: the size check above covers every V1 field.
    let advice = unsafe { &*advice };
    if advice.count == 0 {
        return Ok(None);
    }
    if advice.boundaries.is_null() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("metric `{name}` histogram advice has a null boundary array"),
        ));
    }
    // SAFETY: the plugin vouches for `count` boundaries.
    let boundaries = unsafe { std::slice::from_raw_parts(advice.boundaries, advice.count) };
    if !boundaries_valid(boundaries) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("metric `{name}` histogram advice must be finite and strictly ascending"),
        ));
    }
    Ok(Some(boundaries.to_vec()))
}

/// Replay one plugin update into the host recorder through the retained
/// instrument for the handle and label set. Unknown handles, slots that
/// do not match the instrument kind, unreadable labels, and values the
/// kind cannot take are dropped.
///
/// # Safety
///
/// `labels` must point at `label_count` valid entries when non-zero.
unsafe fn record(
    slot: InstrumentKindV1,
    instrument: u64,
    value: f64,
    labels: *const ffi::MetricLabelV1,
    label_count: usize,
) {
    let Some((index, name, kind)) = usize::try_from(instrument)
        .ok()
        .and_then(|handle| handle.checked_sub(1))
        .and_then(|index| {
            let instruments = INSTRUMENTS.read().unwrap_or_else(|e| e.into_inner());
            instruments.get(index).map(|i| (index, i.name, i.kind))
        })
    else {
        return;
    };
    let slot_matches = match slot {
        InstrumentKindV1::Counter => {
            matches!(
                kind,
                InstrumentKindV1::Counter | InstrumentKindV1::UpDownCounter
            )
        }
        other => other == kind,
    };
    if !slot_matches || !value.is_finite() {
        return;
    }
    // SAFETY: forwarded caller contract.
    let Some(labels) = (unsafe { read_labels(labels, label_count) }) else {
        return;
    };
    if kind == InstrumentKindV1::Counter && value < 0.0 {
        return;
    }
    // Resolve the retained instrument under the lock, then record outside
    // it so a slow exporter never holds up other plugins' updates. An
    // up-down total is published under the lock instead: concurrent adds to
    // one label set must reach the gauge in the order their totals were
    // computed, or the exporter keeps a stale total.
    let update = {
        let mut retained = RETAINED.lock().unwrap_or_else(|e| e.into_inner());
        let retained = retained
            .get_or_insert_with(HashMap::new)
            .entry((index, labels))
            .or_insert_with_key(|(_, labels)| retain(name, kind, labels.clone()));
        match retained {
            // The facade counter is integral. The fraction of each add that
            // is not yet a whole unit carries into the next add, so a run of
            // fractional adds reaches the exporter in whole units.
            Retained::Counter { counter, pending } => {
                *pending += value;
                let whole = pending.trunc();
                *pending -= whole;
                Update::Counter(counter.clone(), whole as u64)
            }
            Retained::UpDown { gauge, total } => {
                *total += value;
                gauge.set(*total);
                return;
            }
            Retained::Histogram(histogram) => Update::Histogram(histogram.clone(), value),
            Retained::Gauge(gauge) => Update::Gauge(gauge.clone(), value),
        }
    };
    match update {
        Update::Counter(counter, value) => counter.increment(value),
        Update::Gauge(gauge, value) => gauge.set(value),
        Update::Histogram(histogram, value) => histogram.record(value),
    }
}

/// One update to apply to a cloned retained instrument.
enum Update {
    Counter(metrics::Counter, u64),
    Gauge(metrics::Gauge, f64),
    Histogram(metrics::Histogram, f64),
}

/// Register `name` with `labels` against the current host recorder once,
/// as the instrument `kind` maps onto the facade.
fn retain(name: &'static str, kind: InstrumentKindV1, labels: Vec<Label>) -> Retained {
    let key = Key::from_parts(name, labels);
    let metadata = Metadata::new(module_path!(), Level::INFO, Some(module_path!()));
    metrics::with_recorder(|recorder| match kind {
        InstrumentKindV1::Counter => Retained::Counter {
            counter: recorder.register_counter(&key, &metadata),
            pending: 0.0,
        },
        InstrumentKindV1::UpDownCounter => Retained::UpDown {
            gauge: recorder.register_gauge(&key, &metadata),
            total: 0.0,
        },
        InstrumentKindV1::Histogram => {
            Retained::Histogram(recorder.register_histogram(&key, &metadata))
        }
        InstrumentKindV1::Gauge => Retained::Gauge(recorder.register_gauge(&key, &metadata)),
    })
}

unsafe fn read_labels(labels: *const ffi::MetricLabelV1, count: usize) -> Option<Vec<Label>> {
    if count == 0 {
        return Some(Vec::new());
    }
    if labels.is_null() {
        return None;
    }
    // SAFETY: caller vouches for `count` entries.
    let labels = unsafe { std::slice::from_raw_parts(labels, count) };
    let mut labels: Vec<Label> = labels
        .iter()
        .map(|label| {
            // SAFETY: label strings are valid for this call.
            let (key, value) = unsafe {
                (
                    marshal::primitive::str_borrow(&label.key).ok()?,
                    marshal::primitive::str_borrow(&label.value).ok()?,
                )
            };
            Some(Label::new(key.to_owned(), value.to_owned()))
        })
        .collect::<Option<_>>()?;
    // A label set has one retained accumulator regardless of caller order.
    labels.sort_unstable_by(|a, b| (a.key(), a.value()).cmp(&(b.key(), b.value())));
    Some(labels)
}

// Each slot contains recorder panics, which would otherwise unwind through
// the plugin ABI. An update is dropped; a registration returns `Internal`.

unsafe extern "C" fn host_metrics_register_instrument(
    _state: *mut core::ffi::c_void,
    descriptor: *const ffi::InstrumentDescriptorV1,
    out_instrument: *mut u64,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    std::panic::catch_unwind(|| {
        // SAFETY: forwarded from the ABI slot's caller contract.
        unsafe { register_instrument_slot(descriptor, out_instrument) }
    })
    .unwrap_or_else(|_| {
        error_into_raw(Error::new(
            ErrorCode::Internal,
            "metrics recorder panicked while registering an instrument",
        ))
    })
}

/// Body of [`host_metrics_register_instrument`], run inside its
/// panic guard.
///
/// # Safety
///
/// `descriptor` and `out_instrument`, when non-null, follow the
/// `register_instrument` slot's caller contract.
unsafe fn register_instrument_slot(
    descriptor: *const ffi::InstrumentDescriptorV1,
    out_instrument: *mut u64,
) -> *mut ffi::Error {
    if descriptor.is_null() || out_instrument.is_null() {
        return error_into_raw(Error::new(
            ErrorCode::InvalidArgument,
            "register_instrument requires a descriptor and an output handle",
        ));
    }
    // SAFETY: a non-null descriptor starts with `struct_size`, which is
    // all that is read before the size is checked, so a descriptor
    // shorter than V1 is rejected without reading past its allocation.
    let struct_size = unsafe { std::ptr::addr_of!((*descriptor).struct_size).read() };
    if struct_size < std::mem::size_of::<ffi::InstrumentDescriptorV1>() {
        return error_into_raw(Error::new(
            ErrorCode::InvalidArgument,
            "metric instrument descriptor struct_size is too small",
        ));
    }
    // SAFETY: the size check above covers every V1 field.
    match register(unsafe { &*descriptor }) {
        Ok(handle) => {
            // SAFETY: non-null output slot owned by the caller.
            unsafe { out_instrument.write(handle) };
            std::ptr::null_mut()
        }
        Err(error) => error_into_raw(error),
    }
}

unsafe extern "C" fn host_metrics_add(
    _state: *mut core::ffi::c_void,
    instrument: u64,
    value: f64,
    labels: *const ffi::MetricLabelV1,
    label_count: usize,
    _trace_context: *const core::ffi::c_void,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    // SAFETY: label array valid for this call per the ABI.
    let _ = std::panic::catch_unwind(|| unsafe {
        record(
            InstrumentKindV1::Counter,
            instrument,
            value,
            labels,
            label_count,
        )
    });
}

unsafe extern "C" fn host_metrics_observe(
    _state: *mut core::ffi::c_void,
    instrument: u64,
    value: f64,
    labels: *const ffi::MetricLabelV1,
    label_count: usize,
    _trace_context: *const core::ffi::c_void,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    // SAFETY: label array valid for this call per the ABI.
    let _ = std::panic::catch_unwind(|| unsafe {
        record(
            InstrumentKindV1::Histogram,
            instrument,
            value,
            labels,
            label_count,
        )
    });
}

unsafe extern "C" fn host_metrics_set(
    _state: *mut core::ffi::c_void,
    instrument: u64,
    value: f64,
    labels: *const ffi::MetricLabelV1,
    label_count: usize,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    // SAFETY: label array valid for this call per the ABI.
    let _ = std::panic::catch_unwind(|| unsafe {
        record(
            InstrumentKindV1::Gauge,
            instrument,
            value,
            labels,
            label_count,
        )
    });
}

fn error_into_raw(error: Error) -> *mut ffi::Error {
    ffi::abi_alloc::abi_box(marshal::error::to_ffi(&error))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use metrics::{
        Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, Metadata, Recorder, Unit,
    };

    use super::*;

    /// Updates and descriptions a [`Capture`] recorder received, rendered
    /// as `kind name{labels} op value` lines.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<String>>>);

    struct Handle {
        line: String,
        out: Capture,
    }

    impl Handle {
        fn push(&self, op: &str, value: f64) {
            self.out
                .0
                .lock()
                .unwrap()
                .push(format!("{} {op} {value}", self.line));
        }
    }

    impl CounterFn for Handle {
        fn increment(&self, value: u64) {
            self.push("increment", value as f64);
        }
        fn absolute(&self, value: u64) {
            self.push("absolute", value as f64);
        }
    }

    impl GaugeFn for Handle {
        fn increment(&self, value: f64) {
            self.push("increment", value);
        }
        fn decrement(&self, value: f64) {
            self.push("decrement", value);
        }
        fn set(&self, value: f64) {
            self.push("set", value);
        }
    }

    impl HistogramFn for Handle {
        fn record(&self, value: f64) {
            self.push("record", value);
        }
    }

    impl Capture {
        fn handle(&self, kind: &str, key: &Key) -> Arc<Handle> {
            let labels: Vec<String> = key
                .labels()
                .map(|label| format!("{}={}", label.key(), label.value()))
                .collect();
            Arc::new(Handle {
                line: format!("{kind} {}{{{}}}", key.name(), labels.join(",")),
                out: self.clone(),
            })
        }

        fn describe(
            &self,
            kind: &str,
            key: KeyName,
            unit: Option<Unit>,
            description: SharedString,
        ) {
            self.0.lock().unwrap().push(format!(
                "describe {kind} {} {unit:?} {description}",
                key.as_str()
            ));
        }

        fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Recorder for Capture {
        fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
            self.describe("counter", key, unit, description);
        }
        fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
            self.describe("gauge", key, unit, description);
        }
        fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
            self.describe("histogram", key, unit, description);
        }
        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            Counter::from_arc(self.handle("counter", key))
        }
        fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::from_arc(self.handle("gauge", key))
        }
        fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::from_arc(self.handle("histogram", key))
        }
    }

    fn view(value: &str) -> std::mem::ManuallyDrop<ffi::Str> {
        std::mem::ManuallyDrop::new(ffi::Str {
            ptr: value.as_ptr() as *mut std::os::raw::c_char,
            len: value.len(),
        })
    }

    /// Call the sink's `register_instrument` slot the way a plugin would.
    fn register_via_sink(
        name: &str,
        kind: u32,
        unit: &str,
        description: &str,
        advice: Option<&[f64]>,
    ) -> Result<u64> {
        let advice = advice.map(|boundaries| ffi::HistogramAdviceV1 {
            struct_size: std::mem::size_of::<ffi::HistogramAdviceV1>(),
            boundaries: boundaries.as_ptr(),
            count: boundaries.len(),
        });
        let descriptor = std::mem::ManuallyDrop::new(ffi::InstrumentDescriptorV1 {
            struct_size: std::mem::size_of::<ffi::InstrumentDescriptorV1>(),
            name: std::mem::ManuallyDrop::into_inner(view(name)),
            kind,
            unit: std::mem::ManuallyDrop::into_inner(view(unit)),
            description: std::mem::ManuallyDrop::into_inner(view(description)),
            histogram_advice: advice.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
        });
        let mut handle = 0;
        let register = SINK.register_instrument.unwrap();
        // SAFETY: every argument outlives the call.
        let error = unsafe { register(std::ptr::null_mut(), &*descriptor, &mut handle) };
        if error.is_null() {
            Ok(handle)
        } else {
            // SAFETY: the host boxed the error on the ABI heap.
            Err(unsafe { marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(error)) })
        }
    }

    fn labels(
        pairs: &[(&'static str, &'static str)],
    ) -> Vec<std::mem::ManuallyDrop<ffi::MetricLabelV1>> {
        pairs
            .iter()
            .map(|(key, value)| {
                std::mem::ManuallyDrop::new(ffi::MetricLabelV1 {
                    key: std::mem::ManuallyDrop::into_inner(view(key)),
                    value: std::mem::ManuallyDrop::into_inner(view(value)),
                })
            })
            .collect()
    }

    /// `add` / `observe` slot shape: value, labels, and an optional
    /// exemplar trace context.
    type RecordSlot = unsafe extern "C" fn(
        *mut core::ffi::c_void,
        u64,
        f64,
        *const ffi::MetricLabelV1,
        usize,
        *const core::ffi::c_void,
    );

    /// `set` slot shape: no trace context.
    type SetSlot =
        unsafe extern "C" fn(*mut core::ffi::c_void, u64, f64, *const ffi::MetricLabelV1, usize);

    fn emit(
        slot: Option<RecordSlot>,
        handle: u64,
        value: f64,
        pairs: &[(&'static str, &'static str)],
    ) {
        let labels = labels(pairs);
        // SAFETY: the label views outlive the call; the trace context is
        // optional and null here.
        unsafe {
            slot.unwrap()(
                std::ptr::null_mut(),
                handle,
                value,
                labels.as_ptr().cast(),
                labels.len(),
                std::ptr::null(),
            )
        };
    }

    fn emit_set(slot: Option<SetSlot>, handle: u64, value: f64) {
        // SAFETY: no labels are passed.
        unsafe { slot.unwrap()(std::ptr::null_mut(), handle, value, std::ptr::null(), 0) };
    }

    #[test]
    fn plugin_updates_replay_into_the_host_recorder_by_kind() {
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let counter = register_via_sink(
                "sink_test_requests_total",
                InstrumentKindV1::Counter as u32,
                "",
                "Requests.",
                None,
            )
            .unwrap();
            let up_down = register_via_sink(
                "sink_test_inflight",
                InstrumentKindV1::UpDownCounter as u32,
                "{request}",
                "",
                None,
            )
            .unwrap();
            let histogram = register_via_sink(
                "sink_test_latency_seconds",
                InstrumentKindV1::Histogram as u32,
                "s",
                "Latency.",
                Some(&[0.1, 1.0]),
            )
            .unwrap();
            let gauge = register_via_sink(
                "sink_test_depth",
                InstrumentKindV1::Gauge as u32,
                "By",
                "Depth.",
                None,
            )
            .unwrap();

            emit(SINK.add, counter, 2.0, &[("outcome", "hit")]);
            emit(SINK.add, up_down, -1.0, &[]);
            emit(SINK.observe, histogram, 0.5, &[("op", "read")]);
            emit_set(SINK.set, gauge, 64.0);
        });
        assert_eq!(
            capture.lines(),
            [
                "describe counter sink_test_requests_total None Requests.",
                "describe histogram sink_test_latency_seconds Some(Seconds) Latency.",
                "describe gauge sink_test_depth Some(Bytes) Depth.",
                "counter sink_test_requests_total{outcome=hit} increment 2",
                "gauge sink_test_inflight{} set -1",
                "histogram sink_test_latency_seconds{op=read} record 0.5",
                "gauge sink_test_depth{} set 64",
            ]
        );
    }

    #[test]
    fn up_down_counters_forward_their_running_total_per_label_set() {
        // A gauge `set` of the cumulative sum reads the same through an
        // exporter that keeps the last value (OTel bridge) and one that
        // stores the gauge directly (Prometheus): +2 then -1 is 1, not -1.
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let up_down = register_via_sink(
                "sink_test_cumulative_inflight",
                InstrumentKindV1::UpDownCounter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            emit(SINK.add, up_down, 2.0, &[("op", "read")]);
            emit(SINK.add, up_down, -1.0, &[("op", "read")]);
            emit(SINK.add, up_down, 5.0, &[("op", "write")]);
            emit(SINK.add, up_down, -0.5, &[("op", "read")]);
        });
        assert_eq!(
            capture.lines(),
            [
                "gauge sink_test_cumulative_inflight{op=read} set 2",
                "gauge sink_test_cumulative_inflight{op=read} set 1",
                "gauge sink_test_cumulative_inflight{op=write} set 5",
                "gauge sink_test_cumulative_inflight{op=read} set 0.5",
            ]
        );
    }

    #[test]
    fn concurrent_up_down_adds_publish_totals_in_computed_order() {
        // Each +1 add computes a new total and publishes it. Because the
        // publish happens under the retained lock, the gauge sees 2, 3, ...
        // in order; a publish after the lock is released could reorder them.
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let up_down = register_via_sink(
                "sink_test_concurrent_inflight",
                InstrumentKindV1::UpDownCounter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            // The first add retains the instrument on this thread's recorder;
            // the threads below reuse that retained handle.
            emit(SINK.add, up_down, 1.0, &[]);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        for _ in 0..200 {
                            emit(SINK.add, up_down, 1.0, &[]);
                        }
                    });
                }
            });
        });
        let totals: Vec<f64> = capture
            .lines()
            .iter()
            .filter_map(|line| line.strip_prefix("gauge sink_test_concurrent_inflight{} set "))
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(totals.len(), 1601);
        assert!(
            totals.windows(2).all(|pair| pair[0] < pair[1]),
            "published totals reordered: {totals:?}"
        );
        assert_eq!(totals.last(), Some(&1601.0));
    }

    #[test]
    fn counter_fractions_carry_across_adds() {
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let counter = register_via_sink(
                "sink_test_carry_total",
                InstrumentKindV1::Counter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            for _ in 0..4 {
                emit(SINK.add, counter, 0.25, &[]);
            }
            emit(SINK.add, counter, 1.5, &[]);
        });
        assert_eq!(
            capture.lines(),
            [
                "counter sink_test_carry_total{} increment 0",
                "counter sink_test_carry_total{} increment 0",
                "counter sink_test_carry_total{} increment 0",
                "counter sink_test_carry_total{} increment 1",
                "counter sink_test_carry_total{} increment 1",
            ]
        );
    }

    #[test]
    fn reordered_labels_share_retained_totals_and_counter_fractions() {
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let up_down = register_via_sink(
                "sink_test_reordered_inflight",
                InstrumentKindV1::UpDownCounter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            let counter = register_via_sink(
                "sink_test_reordered_total",
                InstrumentKindV1::Counter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            let forward = &[("op", "read"), ("backend", "http")];
            let reversed = &[("backend", "http"), ("op", "read")];
            emit(SINK.add, up_down, 2.0, forward);
            emit(SINK.add, up_down, -1.0, reversed);
            emit(SINK.add, counter, 0.25, forward);
            emit(SINK.add, counter, 0.75, reversed);
        });
        assert_eq!(
            capture.lines(),
            [
                "gauge sink_test_reordered_inflight{backend=http,op=read} set 2",
                "gauge sink_test_reordered_inflight{backend=http,op=read} set 1",
                "counter sink_test_reordered_total{backend=http,op=read} increment 0",
                "counter sink_test_reordered_total{backend=http,op=read} increment 1",
            ]
        );
    }

    #[test]
    fn registration_is_idempotent_and_rejects_conflicts() {
        let first = register_via_sink(
            "sink_test_idempotent_total",
            InstrumentKindV1::Counter as u32,
            "",
            "Once.",
            None,
        )
        .unwrap();
        let again = register_via_sink(
            "sink_test_idempotent_total",
            InstrumentKindV1::Counter as u32,
            "",
            "Once.",
            None,
        )
        .unwrap();
        assert_eq!(first, again);

        for (kind, unit, description) in [
            (InstrumentKindV1::Gauge as u32, "", "Once."),
            (InstrumentKindV1::Counter as u32, "s", "Once."),
            (InstrumentKindV1::Counter as u32, "", "Different."),
            (InstrumentKindV1::Counter as u32, "", ""),
        ] {
            let error =
                register_via_sink("sink_test_idempotent_total", kind, unit, description, None)
                    .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        }
    }

    #[test]
    fn registration_copies_description_before_returning() {
        let mut description = String::from("Completed reads");
        let handle = register_via_sink(
            "sink_test_owned_description",
            InstrumentKindV1::Counter as u32,
            "",
            &description,
            None,
        )
        .unwrap();
        description.clear();
        description.push_str("Failed writes");
        assert_eq!(
            register_via_sink(
                "sink_test_owned_description",
                InstrumentKindV1::Counter as u32,
                "",
                "Completed reads",
                None,
            )
            .unwrap(),
            handle
        );
        assert_eq!(
            register_via_sink(
                "sink_test_owned_description",
                InstrumentKindV1::Counter as u32,
                "",
                &description,
                None,
            )
            .unwrap_err()
            .code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn malformed_registrations_are_rejected() {
        let cases: [(&str, u32, Option<&[f64]>); 4] = [
            ("", InstrumentKindV1::Counter as u32, None),
            ("sink_test_bad_kind", 99, None),
            (
                "sink_test_bad_advice",
                InstrumentKindV1::Histogram as u32,
                Some(&[1.0, 0.5]),
            ),
            (
                "sink_test_nan_advice",
                InstrumentKindV1::Histogram as u32,
                Some(&[f64::NAN]),
            ),
        ];
        for (name, kind, advice) in cases {
            let error = register_via_sink(name, kind, "", "", advice).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{name}: {error}");
        }
    }

    #[test]
    fn histogram_without_advice_or_view_is_rejected() {
        // RFC-0066: a histogram with neither advice nor a configured View
        // is a registration error — null advice and empty advice alike.
        for advice in [None, Some(&[][..])] {
            let error = register_via_sink(
                "sink_test_schemaless_latency",
                InstrumentKindV1::Histogram as u32,
                "",
                "",
                advice,
            )
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        }
    }

    #[test]
    fn advice_is_retained_and_exposed_for_adapters() {
        let mut advice = vec![0.1, 0.5, 1.0];
        register_via_sink(
            "sink_test_retained_latency_seconds",
            InstrumentKindV1::Histogram as u32,
            "s",
            "Latency.",
            Some(&advice),
        )
        .unwrap();
        advice.fill(99.0);
        drop(advice);
        // The host copied the boundaries and exposes them so an adapter
        // (the OTel bridge) can apply them.
        assert_eq!(
            histogram_boundaries("sink_test_retained_latency_seconds"),
            Some(vec![0.1, 0.5, 1.0])
        );
        // Re-registering with different boundaries is a conflict.
        let error = register_via_sink(
            "sink_test_retained_latency_seconds",
            InstrumentKindV1::Histogram as u32,
            "s",
            "",
            Some(&[0.2, 0.5, 1.0]),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    }

    #[test]
    fn configured_view_satisfies_and_overrides_advice() {
        // A configured View lets an advice-less histogram register...
        configure_histogram_view("sink_test_viewed_latency", &[0.25, 0.75]).unwrap();
        register_via_sink(
            "sink_test_viewed_latency",
            InstrumentKindV1::Histogram as u32,
            "",
            "",
            None,
        )
        .unwrap();
        assert_eq!(
            histogram_boundaries("sink_test_viewed_latency"),
            Some(vec![0.25, 0.75])
        );

        // ...and overrides advice when both are present.
        configure_histogram_view("sink_test_override_latency_seconds", &[1.0, 2.0]).unwrap();
        register_via_sink(
            "sink_test_override_latency_seconds",
            InstrumentKindV1::Histogram as u32,
            "s",
            "",
            Some(&[0.1, 0.2]),
        )
        .unwrap();
        assert_eq!(
            histogram_boundaries("sink_test_override_latency_seconds"),
            Some(vec![1.0, 2.0])
        );
    }

    #[test]
    fn a_configured_view_overrides_differing_advice() {
        // RFC-0066: advice is the default boundaries and a configured View
        // overrides, so advice that differs from the View is not an error.
        let view = vec![0.1, 0.5, 1.0];
        assert_eq!(
            resolve_histogram_boundaries(
                "sink_test_matching_view",
                Some(view.clone()),
                Some(view.clone())
            )
            .unwrap(),
            view
        );
        assert_eq!(
            resolve_histogram_boundaries(
                "sink_test_mismatched_view",
                Some(vec![0.25, 0.75]),
                Some(view.clone())
            )
            .unwrap(),
            view
        );
        assert_eq!(
            resolve_histogram_boundaries("sink_test_advice_only", Some(vec![0.25, 0.75]), None)
                .unwrap(),
            vec![0.25, 0.75]
        );
        let error = resolve_histogram_boundaries("sink_test_schemaless", None, None).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    }

    #[test]
    fn configure_histogram_view_rejects_bad_boundaries() {
        for boundaries in [&[][..], &[1.0, 0.5][..], &[f64::INFINITY][..]] {
            let error = configure_histogram_view("sink_test_bad_view", boundaries).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
            let error = configure_histogram_suffix_view("_sink_test_bad", boundaries).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        }
        let error = configure_histogram_suffix_view("", &[1.0]).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    }

    #[test]
    fn suffix_views_cover_matching_names_below_exact_views() {
        configure_histogram_suffix_view("_sink_test_suffix_bytes", &[256.0, 1024.0]).unwrap();
        // Matching advice registers under the suffix View...
        register_via_sink(
            "sink_test_fill_sink_test_suffix_bytes",
            InstrumentKindV1::Histogram as u32,
            "By",
            "",
            Some(&[256.0, 1024.0]),
        )
        .unwrap();
        // ...as does a histogram with no advice at all...
        register_via_sink(
            "sink_test_adviceless_sink_test_suffix_bytes",
            InstrumentKindV1::Histogram as u32,
            "",
            "",
            None,
        )
        .unwrap();
        assert_eq!(
            histogram_boundaries("sink_test_adviceless_sink_test_suffix_bytes"),
            Some(vec![256.0, 1024.0])
        );
        // ...and disagreeing advice registers under the suffix View's
        // boundaries, which override it...
        register_via_sink(
            "sink_test_disagreeing_sink_test_suffix_bytes",
            InstrumentKindV1::Histogram as u32,
            "By",
            "",
            Some(&[1.0, 2.0]),
        )
        .unwrap();
        assert_eq!(
            histogram_boundaries("sink_test_disagreeing_sink_test_suffix_bytes"),
            Some(vec![256.0, 1024.0])
        );
        // ...while an exact-name View sits above the suffix View.
        configure_histogram_view("sink_test_exact_sink_test_suffix_bytes", &[1.0, 2.0]).unwrap();
        register_via_sink(
            "sink_test_exact_sink_test_suffix_bytes",
            InstrumentKindV1::Histogram as u32,
            "By",
            "",
            Some(&[256.0, 1024.0]),
        )
        .unwrap();
        assert_eq!(
            histogram_boundaries("sink_test_exact_sink_test_suffix_bytes"),
            Some(vec![1.0, 2.0])
        );
        assert_eq!(histogram_boundaries("sink_test_other_suffix_seconds"), None);
    }

    #[test]
    fn byte_size_histograms_flow_under_the_broker_shaped_views() {
        // The broker mirrors a `_bytes` suffix View next to its latency
        // schema. Byte-size advice on a `_bytes` histogram keeps its
        // byte-size schema; byte-size advice on a name no View covers
        // stands alone. Either way the observations flow.
        let bytes = vec![256.0, 4096.0, 65536.0];
        configure_histogram_suffix_view("_sink_test_fill_bytes", &bytes).unwrap();
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let suffixed = register_via_sink(
                "sink_test_read_sink_test_fill_bytes",
                InstrumentKindV1::Histogram as u32,
                "By",
                "",
                Some(&bytes),
            )
            .unwrap();
            let unsuffixed = register_via_sink(
                "sink_test_read_size",
                InstrumentKindV1::Histogram as u32,
                "By",
                "",
                Some(&bytes),
            )
            .unwrap();
            emit(SINK.observe, suffixed, 4096.0, &[]);
            emit(SINK.observe, unsuffixed, 4096.0, &[]);
        });
        assert_eq!(
            histogram_boundaries("sink_test_read_sink_test_fill_bytes"),
            Some(bytes.clone())
        );
        assert_eq!(histogram_boundaries("sink_test_read_size"), Some(bytes));
        assert_eq!(
            capture.lines(),
            [
                "describe histogram sink_test_read_sink_test_fill_bytes Some(Bytes) ",
                "describe histogram sink_test_read_size Some(Bytes) ",
                "histogram sink_test_read_sink_test_fill_bytes{} record 4096",
                "histogram sink_test_read_size{} record 4096",
            ]
        );
    }

    #[test]
    fn repeated_updates_reuse_one_retained_recorder_instrument() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Counts facade registrations and sums what reaches them.
        #[derive(Default)]
        struct Counting {
            registrations: AtomicUsize,
            total: Arc<AtomicUsize>,
        }

        struct Sum(Arc<AtomicUsize>);

        impl CounterFn for Sum {
            fn increment(&self, value: u64) {
                self.0.fetch_add(value as usize, Ordering::Relaxed);
            }
            fn absolute(&self, _: u64) {}
        }

        impl GaugeFn for Sum {
            fn increment(&self, _: f64) {}
            fn decrement(&self, _: f64) {}
            fn set(&self, value: f64) {
                self.0.store(value as usize, Ordering::Relaxed);
            }
        }

        impl HistogramFn for Sum {
            fn record(&self, value: f64) {
                self.0.fetch_add(value as usize, Ordering::Relaxed);
            }
        }

        impl Recorder for Counting {
            fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn register_counter(&self, _: &Key, _: &Metadata<'_>) -> Counter {
                self.registrations.fetch_add(1, Ordering::Relaxed);
                Counter::from_arc(Arc::new(Sum(self.total.clone())))
            }
            fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
                self.registrations.fetch_add(1, Ordering::Relaxed);
                Gauge::from_arc(Arc::new(Sum(self.total.clone())))
            }
            fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
                self.registrations.fetch_add(1, Ordering::Relaxed);
                Histogram::from_arc(Arc::new(Sum(self.total.clone())))
            }
        }

        let recorder = Counting::default();
        metrics::with_local_recorder(&recorder, || {
            let counter = register_via_sink(
                "sink_test_retained_total",
                InstrumentKindV1::Counter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            for _ in 0..3 {
                emit(SINK.add, counter, 1.0, &[]);
            }
            // A second label set is a second instrument, used once each.
            for _ in 0..3 {
                emit(SINK.add, counter, 1.0, &[("op", "read")]);
            }
            assert_eq!(recorder.total.load(Ordering::Relaxed), 6);
            let histogram = register_via_sink(
                "sink_test_retained_seconds",
                InstrumentKindV1::Histogram as u32,
                "s",
                "",
                Some(&[0.5, 1.0]),
            )
            .unwrap();
            for _ in 0..3 {
                emit(SINK.observe, histogram, 2.0, &[]);
            }
            assert_eq!(recorder.total.load(Ordering::Relaxed), 12);
            let gauge = register_via_sink(
                "sink_test_retained_depth",
                InstrumentKindV1::Gauge as u32,
                "",
                "",
                None,
            )
            .unwrap();
            for value in [1.0, 2.0, 3.0] {
                emit_set(SINK.set, gauge, value);
            }
        });
        assert_eq!(
            recorder.registrations.load(Ordering::Relaxed),
            4,
            "one host recorder instrument per handle and label set"
        );
        assert_eq!(recorder.total.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn descriptors_shorter_than_v1_are_rejected_before_being_read() {
        // Only the leading `struct_size` is read before the size check, so
        // an allocation that holds nothing else is rejected cleanly.
        let short = Box::new(std::mem::size_of::<usize>());
        let register = SINK.register_instrument.unwrap();
        let mut handle = 0;
        // SAFETY: the allocation holds a readable `struct_size`.
        let error = unsafe {
            register(
                std::ptr::null_mut(),
                std::ptr::from_ref(&*short).cast::<ffi::InstrumentDescriptorV1>(),
                &mut handle,
            )
        };
        assert!(!error.is_null());
        // SAFETY: the host boxed the error on the ABI heap.
        let error = unsafe { marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(error)) };
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        assert_eq!(handle, 0);

        // The same gate applies to the histogram advice struct.
        let short_advice = Box::new(std::mem::size_of::<usize>());
        let descriptor = std::mem::ManuallyDrop::new(ffi::InstrumentDescriptorV1 {
            struct_size: std::mem::size_of::<ffi::InstrumentDescriptorV1>(),
            name: std::mem::ManuallyDrop::into_inner(view("sink_test_short_advice_seconds")),
            kind: InstrumentKindV1::Histogram as u32,
            unit: std::mem::ManuallyDrop::into_inner(view("s")),
            description: std::mem::ManuallyDrop::into_inner(view("")),
            histogram_advice: std::ptr::from_ref(&*short_advice).cast::<ffi::HistogramAdviceV1>(),
        });
        // SAFETY: every argument outlives the call.
        let error = unsafe { register(std::ptr::null_mut(), &*descriptor, &mut handle) };
        assert!(!error.is_null());
        // SAFETY: as above.
        let error = unsafe { marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(error)) };
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        assert!(
            error.message().contains("struct_size"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn unusable_updates_are_dropped() {
        let capture = Capture::default();
        metrics::with_local_recorder(&capture, || {
            let counter = register_via_sink(
                "sink_test_dropped_total",
                InstrumentKindV1::Counter as u32,
                "",
                "",
                None,
            )
            .unwrap();
            // Unknown handles, a slot of the wrong kind, a negative
            // counter add, and a non-finite value.
            emit(SINK.add, 0, 1.0, &[]);
            emit(SINK.add, u64::MAX, 1.0, &[]);
            emit_set(SINK.set, counter, 1.0);
            emit(SINK.add, counter, -1.0, &[]);
            emit(SINK.add, counter, f64::INFINITY, &[]);
        });
        assert!(capture.lines().is_empty(), "{:?}", capture.lines());
    }
}
