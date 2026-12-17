// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Host-owned plugin spans exported through the global OpenTelemetry provider.

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::catch_unwind;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::trace::{Link, Span, SpanKind, Status, TraceContextExt, Tracer};
use opentelemetry::{Context, KeyValue, global};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use ovstorage_layer::Extensions;
use ovstorage_plugin::ffi;
use tracing_opentelemetry::OpenTelemetrySpanExt;

struct HostTraceContext {
    context: Context,
    traceparent: String,
    tracestate: String,
}

struct HostSpan {
    span: global::BoxedSpan,
}

static LIVE_TRACE_CONTEXTS: AtomicUsize = AtomicUsize::new(0);
static LIVE_SPANS: AtomicUsize = AtomicUsize::new(0);

/// Number of context handles awaiting release by their plugin owners.
#[doc(hidden)]
pub fn live_trace_contexts() -> usize {
    LIVE_TRACE_CONTEXTS.load(Ordering::Relaxed)
}

/// Number of span handles awaiting release by their plugin owners.
#[doc(hidden)]
pub fn live_spans() -> usize {
    LIVE_SPANS.load(Ordering::Relaxed)
}

pub(crate) static HOST_TRACER_VTABLE: ffi::HostTracerV1 = ffi::HostTracerV1 {
    struct_size: size_of::<ffi::HostTracerV1>(),
    span_start,
    span_context,
    current_context,
    span_add_event,
    span_set_attribute,
    span_set_status,
    span_end,
    inject_trace_context,
    extract_trace_context,
    trace_context_destroy,
};

fn active_context() -> Context {
    let context = tracing::Span::current().context();
    if context.span().span_context().is_valid() {
        context
    } else {
        Context::current()
    }
}

fn context_headers(context: &Context) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    TraceContextPropagator::new().inject_context(context, &mut headers);
    headers
}

/// Capture the active host trace as W3C request extensions.
/// Returns empty extensions when no valid tracing or OpenTelemetry span is active.
pub fn entry_extensions() -> Extensions {
    let mut extensions = Extensions::new();
    let headers = context_headers(&active_context());
    if let Some(parent) = headers.get("traceparent") {
        ovstorage_layer::ext::insert_trace_context(
            &mut extensions,
            parent,
            headers.get("tracestate").map(String::as_str),
        );
    }
    extensions
}

fn new_trace_context(context: Context) -> *mut ffi::TraceContext {
    if !context.span().span_context().is_valid() {
        return ptr::null_mut();
    }
    let mut headers = context_headers(&context);
    let context = Box::new(HostTraceContext {
        context,
        traceparent: headers.remove("traceparent").unwrap_or_default(),
        tracestate: headers.remove("tracestate").unwrap_or_default(),
    });
    LIVE_TRACE_CONTEXTS.fetch_add(1, Ordering::Relaxed);
    Box::into_raw(context).cast()
}

// SAFETY for the callback implementations: callers supply live host handles,
// serialize access to each span, and keep borrowed inputs readable for the call.
// Top-level size prefixes are checked before accessing trailing fields. Link
// arrays contain full-size SpanLinkV1 elements with a fixed stride; their size
// prefixes are sanity checks, not variable-length allocation boundaries.
// Strings, attributes and contexts retained by OpenTelemetry are owned copies.
unsafe fn read_str(value: *const ffi::Str) -> Option<String> {
    unsafe {
        let value = value.as_ref()?;
        if value.len == 0 {
            return Some(String::new());
        }
        let bytes = read_slice(value.ptr.cast::<u8>(), value.len)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }
}

unsafe fn read_slice<'a, T>(values: *const T, count: usize) -> Option<&'a [T]> {
    if count == 0 {
        Some(&[])
    } else if values.is_null() || count > isize::MAX as usize / size_of::<T>() {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(values, count) })
    }
}

unsafe fn attribute(attr: &ffi::SpanAttribute) -> Option<KeyValue> {
    unsafe {
        // Inspect the tag first: unknown kinds do not require valid value fields.
        let value: opentelemetry::Value = match attr.kind {
            0 => read_str(&attr.str_value)?.into(),
            1 => attr.int_value.into(),
            2 => attr.bool_value.into(),
            3 => attr.float_value.into(),
            _ => return None,
        };
        Some(KeyValue::new(read_str(&attr.key)?, value))
    }
}

unsafe fn attributes(attrs: *const ffi::SpanAttribute, count: usize) -> Vec<KeyValue> {
    unsafe {
        read_slice(attrs, count)
            .unwrap_or_default()
            .iter()
            .filter_map(|attr| attribute(attr))
            .collect()
    }
}

unsafe extern "C" fn span_start(
    _state: *mut c_void,
    request: *const ffi::SpanStartRequestV1,
) -> *mut ffi::TraceSpan {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    catch_unwind(|| unsafe {
        if request.is_null() || (*request).struct_size < size_of::<ffi::SpanStartRequestV1>() {
            return ptr::null_mut();
        }
        let request = &*request;
        let Some(name) = read_str(&request.name) else {
            return ptr::null_mut();
        };
        let kind = match request.kind {
            1 => SpanKind::Server,
            2 => SpanKind::Client,
            3 => SpanKind::Producer,
            4 => SpanKind::Consumer,
            _ => SpanKind::Internal,
        };
        // SAFETY: the ABI requires link_count fully allocated SpanLinkV1 records
        // at a fixed size_of::<SpanLinkV1>() stride. The struct_size filter is
        // only a sanity gate; it cannot make physically shorter records safe
        // to borrow as this slice or change the array stride.
        let links = read_slice(request.links, request.link_count)
            .unwrap_or_default()
            .iter()
            .filter(|link| {
                link.struct_size >= size_of::<ffi::SpanLinkV1>() && !link.context.is_null()
            })
            .map(|link| {
                let context = &*link.context.cast::<HostTraceContext>();
                Link::new(
                    context.context.span().span_context().clone(),
                    attributes(link.attrs, link.attr_count),
                    0,
                )
            })
            .collect();
        let parent = if request.parent.is_null() {
            Context::new()
        } else {
            (*request.parent.cast::<HostTraceContext>()).context.clone()
        };
        let tracer = global::tracer("ovstorage-plugin");
        let builder = tracer
            .span_builder(name)
            .with_kind(kind)
            .with_attributes(attributes(request.attrs, request.attr_count))
            .with_links(links);
        let mut span = tracer.build_with_context(builder, &parent);
        // Noop tracers reuse the parent context; unsampled children still have
        // their own span identity and must remain available for propagation.
        if !span.span_context().is_valid()
            || (!span.is_recording() && span.span_context() == parent.span().span_context())
        {
            span.end();
            return ptr::null_mut();
        }
        let span = Box::new(HostSpan { span });
        LIVE_SPANS.fetch_add(1, Ordering::Relaxed);
        Box::into_raw(span).cast()
    })
    .unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn span_context(
    _state: *mut c_void,
    span: *mut ffi::TraceSpan,
) -> *mut ffi::TraceContext {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    catch_unwind(|| unsafe {
        let Some(span) = span.cast::<HostSpan>().as_ref() else {
            return ptr::null_mut();
        };
        new_trace_context(Context::new().with_remote_span_context(span.span.span_context().clone()))
    })
    .unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn current_context(_state: *mut c_void) -> *mut ffi::TraceContext {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    catch_unwind(|| new_trace_context(active_context())).unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn span_add_event(
    _state: *mut c_void,
    span: *mut ffi::TraceSpan,
    name: *const ffi::Str,
    attrs: *const ffi::SpanAttribute,
    attr_count: usize,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = catch_unwind(|| unsafe {
        if let (Some(span), Some(name)) = (span.cast::<HostSpan>().as_mut(), read_str(name)) {
            span.span.add_event(name, attributes(attrs, attr_count));
        }
    });
}

unsafe extern "C" fn span_set_attribute(
    _state: *mut c_void,
    span: *mut ffi::TraceSpan,
    attr: *const ffi::SpanAttribute,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = catch_unwind(|| unsafe {
        if let (Some(span), Some(attr)) = (span.cast::<HostSpan>().as_mut(), attr.as_ref())
            && let Some(attr) = attribute(attr)
        {
            span.span.set_attribute(attr);
        }
    });
}

unsafe extern "C" fn span_set_status(
    _state: *mut c_void,
    span: *mut ffi::TraceSpan,
    status: u8,
    description: *const ffi::Str,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = catch_unwind(|| unsafe {
        if let Some(span) = span.cast::<HostSpan>().as_mut() {
            let status = match status {
                1 => Status::Ok,
                2 => Status::error(read_str(description).unwrap_or_default()),
                _ => Status::Unset,
            };
            span.span.set_status(status);
        }
    });
}

unsafe extern "C" fn span_end(_state: *mut c_void, span: *mut ffi::TraceSpan) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = catch_unwind(|| unsafe {
        if !span.is_null() {
            let mut span = Box::from_raw(span.cast::<HostSpan>());
            // Release accounting even if the provider panics while ending the span.
            LIVE_SPANS.fetch_sub(1, Ordering::Relaxed);
            span.span.end();
        }
    });
}

// Borrowed views must be written without dropping the caller's uninitialized fields.
fn str_view(value: &str) -> ffi::Str {
    ffi::Str {
        ptr: value.as_ptr().cast_mut().cast(),
        len: value.len(),
    }
}

unsafe extern "C" fn inject_trace_context(
    _state: *mut c_void,
    context: *const ffi::TraceContext,
    out: *mut ffi::TraceHeadersV1,
) -> bool {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    catch_unwind(|| unsafe {
        if out.is_null() || (*out).struct_size < size_of::<ffi::TraceHeadersV1>() {
            return false;
        }
        let Some(context) = context.cast::<HostTraceContext>().as_ref() else {
            return false;
        };
        if context.traceparent.is_empty() {
            return false;
        }
        ptr::addr_of_mut!((*out).traceparent).write(str_view(&context.traceparent));
        ptr::addr_of_mut!((*out).tracestate).write(str_view(&context.tracestate));
        true
    })
    .unwrap_or(false)
}

unsafe extern "C" fn extract_trace_context(
    _state: *mut c_void,
    traceparent: *const ffi::Str,
    tracestate: *const ffi::Str,
) -> *mut ffi::TraceContext {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    catch_unwind(|| unsafe {
        let mut headers = HashMap::new();
        if let Some(parent) = read_str(traceparent) {
            headers.insert("traceparent".to_owned(), parent);
        }
        if let Some(state) = read_str(tracestate) {
            headers.insert("tracestate".to_owned(), state);
        }
        // An invalid header must not inherit the calling thread's active context.
        let context = TraceContextPropagator::new().extract_with_context(&Context::new(), &headers);
        new_trace_context(context)
    })
    .unwrap_or(ptr::null_mut())
}

unsafe extern "C" fn trace_context_destroy(_state: *mut c_void, context: *mut ffi::TraceContext) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = catch_unwind(|| unsafe {
        if !context.is_null() {
            let context = Box::from_raw(context.cast::<HostTraceContext>());
            LIVE_TRACE_CONTEXTS.fetch_sub(1, Ordering::Relaxed);
            drop(context);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;
    use std::sync::{Arc, Mutex, OnceLock, atomic::AtomicBool};

    use opentelemetry::trace::{SpanId, TracerProvider};
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider, SpanData, SpanProcessor};
    use ovstorage_plugin::marshal::primitive::str_ref_to_ffi;
    use tracing_subscriber::prelude::*;

    const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[derive(Clone, Debug, Default)]
    struct Collector(Arc<Mutex<Vec<SpanData>>>);

    impl SpanProcessor for Collector {
        fn on_start(&self, _span: &mut opentelemetry_sdk::trace::Span, _context: &Context) {}

        fn on_end(&self, span: SpanData) {
            self.0.lock().unwrap().push(span);
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _timeout: std::time::Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    static PROVIDER: OnceLock<(SdkTracerProvider, Collector)> = OnceLock::new();
    // Serialize handle accounting and temporary provider replacements in panic tests.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn provider() -> &'static (SdkTracerProvider, Collector) {
        PROVIDER.get_or_init(|| {
            let collector = Collector::default();
            let provider = SdkTracerProvider::builder()
                .with_span_processor(collector.clone())
                .build();
            global::set_tracer_provider(provider.clone());
            let subscriber = tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("host-test")));
            tracing::subscriber::set_global_default(subscriber).unwrap();
            (provider, collector)
        })
    }

    #[derive(Clone, Debug, Default)]
    struct Capture {
        spans: Arc<Mutex<Vec<SpanData>>>,
        panic_start: Arc<AtomicBool>,
        panic_end: Arc<AtomicBool>,
    }

    impl SpanProcessor for Capture {
        fn on_start(&self, _span: &mut opentelemetry_sdk::trace::Span, _context: &Context) {
            assert!(!self.panic_start.load(Ordering::Relaxed), "start panic");
        }

        fn on_end(&self, span: SpanData) {
            assert!(!self.panic_end.load(Ordering::Relaxed), "end panic");
            self.spans.lock().unwrap().push(span);
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _timeout: std::time::Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    struct RestoreProvider(global::GlobalTracerProvider);

    impl Drop for RestoreProvider {
        fn drop(&mut self) {
            global::set_tracer_provider(self.0.clone());
        }
    }

    fn request(name: &str) -> ffi::SpanStartRequestV1 {
        ffi::SpanStartRequestV1 {
            struct_size: size_of::<ffi::SpanStartRequestV1>(),
            name: str_ref_to_ffi(name),
            kind: 0,
            parent: ptr::null(),
            attrs: ptr::null(),
            attr_count: 0,
            links: ptr::null(),
            link_count: 0,
        }
    }

    fn attr(kind: u8) -> ffi::SpanAttribute {
        ffi::SpanAttribute {
            key: str_ref_to_ffi(&format!("key{kind}")),
            kind,
            str_value: str_ref_to_ffi("value"),
            int_value: 42,
            float_value: 1.5,
            bool_value: true,
        }
    }

    unsafe fn headers(context: *const ffi::TraceContext) -> (String, String) {
        let mut out = ManuallyDrop::new(ffi::TraceHeadersV1 {
            struct_size: size_of::<ffi::TraceHeadersV1>(),
            traceparent: str_view(""),
            tracestate: str_view(""),
        });
        unsafe {
            assert!((HOST_TRACER_VTABLE.inject_trace_context)(
                ptr::null_mut(),
                context,
                &mut *out
            ));
            (
                read_str(&out.traceparent).unwrap(),
                read_str(&out.tracestate).unwrap(),
            )
        }
    }

    #[test]
    fn host_sink_owns_payloads_and_propagates_context() {
        let _lock = TEST_LOCK.lock().unwrap();
        let (provider, collector) = provider();
        let state = ptr::null_mut();
        let initial_spans = live_spans();
        let initial_contexts = live_trace_contexts();

        // SAFETY: requests own all payloads for each call. Handles are released
        // exactly once; borrowed injected headers are copied before release.
        unsafe {
            assert!(span_start(state, ptr::null()).is_null());
            let mut short = size_of::<usize>();
            assert!(span_start(state, ptr::from_ref(&short).cast()).is_null());
            assert!(!inject_trace_context(
                state,
                ptr::null(),
                ptr::from_mut(&mut short).cast()
            ));
            assert!(span_context(state, ptr::null_mut()).is_null());
            assert!(current_context(state).is_null());
            assert!(entry_extensions().is_empty());
            span_add_event(state, ptr::null_mut(), ptr::null(), ptr::null(), 0);
            span_set_attribute(state, ptr::null_mut(), ptr::null());
            span_set_status(state, ptr::null_mut(), 2, ptr::null());
            span_end(state, ptr::null_mut());
            trace_context_destroy(state, ptr::null_mut());

            let parent = {
                let parent = str_ref_to_ffi(PARENT);
                let vendor = str_ref_to_ffi("vendor=value");
                extract_trace_context(state, &parent, &vendor)
            };
            assert!(!parent.is_null());
            assert_eq!(headers(parent), (PARENT.to_owned(), "vendor=value".into()));
            assert_eq!(live_trace_contexts(), initial_contexts + 1);

            let context = (*parent.cast::<HostTraceContext>()).context.clone();
            let attached = context.attach();
            let current = current_context(state);
            assert_eq!(headers(current), headers(parent));
            trace_context_destroy(state, current);
            let extensions = ovstorage_layer::ext::trace_context(&entry_extensions()).unwrap();
            assert_eq!(extensions.traceparent, PARENT);
            assert_eq!(extensions.tracestate.as_deref(), Some("vendor=value"));
            // Missing and malformed headers must not inherit the attached context.
            assert!(extract_trace_context(state, ptr::null(), ptr::null()).is_null());
            let invalid = str_ref_to_ffi("not-a-traceparent");
            assert!(extract_trace_context(state, &invalid, ptr::null()).is_null());

            let child = {
                let attrs = [attr(0), attr(1), attr(2), attr(3), attr(255)];
                let links = [
                    ffi::SpanLinkV1 {
                        struct_size: size_of::<ffi::SpanLinkV1>(),
                        context: parent,
                        attrs: attrs.as_ptr(),
                        attr_count: 1,
                    },
                    ffi::SpanLinkV1 {
                        struct_size: size_of::<ffi::SpanLinkV1>() - 1,
                        // These pointers must never be dereferenced for a short link.
                        context: ptr::dangling(),
                        attrs: ptr::dangling(),
                        attr_count: usize::MAX,
                    },
                ];
                let mut request = request("host-sink-plugin-child");
                request.kind = 2;
                request.parent = parent;
                request.attrs = attrs.as_ptr();
                request.attr_count = attrs.len();
                request.links = links.as_ptr();
                request.link_count = links.len();
                (HOST_TRACER_VTABLE.span_start)(state, &request)
            };
            assert!(!child.is_null());
            assert_eq!(live_spans(), initial_spans + 1);
            {
                let event = str_ref_to_ffi("completed");
                let event_attr = attr(1);
                span_add_event(state, child, &event, &event_attr, 1);
                let mut span_attr = attr(2);
                span_attr.key = str_ref_to_ffi("updated");
                span_attr.bool_value = false;
                span_set_attribute(state, child, &span_attr);
                let error = str_ref_to_ffi("Internal");
                span_set_status(state, child, 2, &error);
            }
            let child_context = span_context(state, child);
            assert!(!child_context.is_null());
            let child_headers = headers(child_context);
            span_end(state, child);
            // The captured context and its headers outlive the span.
            assert_eq!(headers(child_context), child_headers);
            let mut downstream = request("host-sink-downstream");
            downstream.parent = child_context;
            let downstream_span = span_start(state, &downstream);
            trace_context_destroy(state, child_context);
            span_end(state, downstream_span);

            // A null parent is a root even while an OpenTelemetry context is attached.
            for kind in [0, 1, 3, 4, 255] {
                let mut root = request(&format!("host-sink-root-{kind}"));
                root.kind = kind;
                let span = span_start(state, &root);
                span_set_status(state, span, if kind == 1 { 1 } else { 255 }, ptr::null());
                span_end(state, span);
            }

            // A tracing span takes precedence over a different attached OTel span.
            let subscriber = tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("host-test")));
            tracing::subscriber::with_default(subscriber, || {
                let host = tracing::info_span!(parent: None, "host-sink-host-parent");
                let _entered = host.enter();
                let expected = context_headers(&host.context());
                let current = current_context(state);
                assert_eq!(headers(current).0, expected["traceparent"]);
                let extensions = ovstorage_layer::ext::trace_context(&entry_extensions()).unwrap();
                assert_eq!(extensions.traceparent, expected["traceparent"]);
                trace_context_destroy(state, current);
            });
            drop(attached);
            trace_context_destroy(state, parent);

            assert_eq!(live_spans(), initial_spans);
            assert_eq!(live_trace_contexts(), initial_contexts);
        }

        let spans = collector.0.lock().unwrap();
        let child = spans
            .iter()
            .find(|span| span.name == "host-sink-plugin-child")
            .unwrap();
        assert_eq!(child.instrumentation_scope.name(), "ovstorage-plugin");
        assert_eq!(
            child.parent_span_id,
            SpanId::from_hex("00f067aa0ba902b7").unwrap()
        );
        assert_eq!(child.span_context.trace_id().to_string(), &PARENT[3..35]);
        assert_eq!(child.span_kind, SpanKind::Client);
        assert_eq!(child.status, Status::error("Internal"));
        for expected in [
            KeyValue::new("key0", "value"),
            KeyValue::new("key1", 42_i64),
            KeyValue::new("key2", true),
            KeyValue::new("key3", 1.5_f64),
        ] {
            assert!(child.attributes.contains(&expected));
        }
        assert!(child.attributes.contains(&KeyValue::new("updated", false)));
        assert_eq!(child.attributes.len(), 5);
        assert_eq!(child.events.len(), 1);
        assert_eq!(child.events[0].name, "completed");
        assert_eq!(
            child.events[0].attributes,
            vec![KeyValue::new("key1", 42_i64)]
        );
        assert_eq!(child.links.len(), 1);
        assert_eq!(child.links[0].span_context.span_id(), child.parent_span_id);
        assert_eq!(
            child.links[0].span_context.trace_id(),
            child.span_context.trace_id()
        );
        assert_eq!(
            child.links[0].span_context.trace_state().header(),
            "vendor=value"
        );
        assert_eq!(
            child.links[0].attributes,
            vec![KeyValue::new("key0", "value")]
        );
        let downstream = spans
            .iter()
            .find(|span| span.name == "host-sink-downstream")
            .unwrap();
        assert_eq!(downstream.parent_span_id, child.span_context.span_id());
        assert_eq!(
            downstream.span_context.trace_id(),
            child.span_context.trace_id()
        );
        let roots: Vec<_> = spans
            .iter()
            .filter(|span| span.name.starts_with("host-sink-root-"))
            .collect();
        assert_eq!(roots.len(), 5);
        for (root, expected) in roots.into_iter().zip([
            SpanKind::Internal,
            SpanKind::Server,
            SpanKind::Producer,
            SpanKind::Consumer,
            SpanKind::Internal,
        ]) {
            assert_eq!(root.parent_span_id, SpanId::INVALID);
            assert_eq!(
                root.status,
                if expected == SpanKind::Server {
                    Status::Ok
                } else {
                    Status::Unset
                }
            );
            assert_eq!(root.span_kind, expected);
        }
    }

    #[test]
    fn host_sink_contains_provider_panics_and_handles_disabled_tracing() {
        let _lock = TEST_LOCK.lock().unwrap();
        provider();
        let _restore = RestoreProvider(global::tracer_provider());
        let capture = Capture::default();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(capture.clone())
            .build();
        global::set_tracer_provider(provider);
        let state = ptr::null_mut();
        let initial_spans = live_spans();
        let initial_contexts = live_trace_contexts();
        // SAFETY: requests stay live during callbacks and each returned handle is ended once.
        unsafe {
            capture.panic_start.store(true, Ordering::Relaxed);
            assert!(span_start(state, &request("panic-start")).is_null());
            capture.panic_start.store(false, Ordering::Relaxed);
            let span = span_start(state, &request("panic-end"));
            assert!(!span.is_null());
            capture.panic_end.store(true, Ordering::Relaxed);
            span_end(state, span);
            capture.panic_end.store(false, Ordering::Relaxed);

            global::set_tracer_provider(opentelemetry::trace::noop::NoopTracerProvider::new());
            assert!(span_start(state, &request("disabled")).is_null());
            let parent = extract_trace_context(state, &str_ref_to_ffi(PARENT), ptr::null());
            assert!(!parent.is_null());
            let mut child = request("disabled-with-parent");
            child.parent = parent;
            assert!(span_start(state, &child).is_null());
            assert_eq!(headers(parent), (PARENT.to_owned(), String::new()));
            trace_context_destroy(state, parent);
            assert_eq!(live_spans(), initial_spans);
            assert_eq!(live_trace_contexts(), initial_contexts);
        }
    }

    #[test]
    fn host_sink_preserves_unsampled_child_contexts() {
        let _lock = TEST_LOCK.lock().unwrap();
        provider();
        let _restore = RestoreProvider(global::tracer_provider());
        let collector = Collector::default();
        let provider = SdkTracerProvider::builder()
            .with_sampler(Sampler::AlwaysOff)
            .with_span_processor(collector.clone())
            .build();
        global::set_tracer_provider(provider);
        let state = ptr::null_mut();
        let initial_spans = live_spans();
        let initial_contexts = live_trace_contexts();
        // SAFETY: inputs remain readable through each callback and all returned
        // handles are released exactly once after inspecting their contexts.
        unsafe {
            let parent = extract_trace_context(state, &str_ref_to_ffi(PARENT), ptr::null());
            assert!(!parent.is_null());
            let mut child = request("unsampled-child");
            child.parent = parent;
            let span = span_start(state, &child);
            assert!(!span.is_null());
            assert!(!(*span.cast::<HostSpan>()).span.is_recording());
            assert_eq!(live_spans(), initial_spans + 1);
            let context = span_context(state, span);
            assert!(!context.is_null());
            let parent_context = &(*parent.cast::<HostTraceContext>()).context;
            let child_context = &(*context.cast::<HostTraceContext>()).context;
            assert_eq!(
                child_context.span().span_context().trace_id(),
                parent_context.span().span_context().trace_id()
            );
            assert_ne!(
                child_context.span().span_context().span_id(),
                parent_context.span().span_context().span_id()
            );
            assert!(!child_context.span().span_context().is_sampled());
            trace_context_destroy(state, context);
            trace_context_destroy(state, parent);
            span_end(state, span);
        }
        assert_eq!(live_spans(), initial_spans);
        assert_eq!(live_trace_contexts(), initial_contexts);
        assert!(collector.0.lock().unwrap().is_empty());
    }

    #[test]
    fn span_context_round_trips_w3c_headers_and_balances_handles() {
        let _lock = TEST_LOCK.lock().unwrap();
        provider();
        let state = ptr::null_mut();
        let initial_contexts = live_trace_contexts();
        let initial_spans = live_spans();
        // SAFETY: owned input strings live through extraction, injected views are
        // copied before destruction, and every successful handle is released once.
        unsafe {
            let parent =
                extract_trace_context(state, &str_ref_to_ffi(PARENT), &str_ref_to_ffi("vendor=x"));
            assert!(!parent.is_null());
            let mut request = request("host-sink-round-trip");
            request.parent = parent;
            let span = span_start(state, &request);
            assert!(!span.is_null());
            trace_context_destroy(state, parent);
            let context = span_context(state, span);
            assert!(!context.is_null());
            assert_eq!(live_spans(), initial_spans + 1);
            assert_eq!(live_trace_contexts(), initial_contexts + 1);
            let first = headers(context);
            let fields: Vec<_> = first.0.split('-').collect();
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[0], "00");
            assert_eq!(fields[1], &PARENT[3..35]);
            assert_ne!(SpanId::from_hex(fields[2]).unwrap(), SpanId::INVALID);
            assert_ne!(fields[2], &PARENT[36..52]);
            assert_eq!(fields[3], "01");
            assert_eq!(first.1, "vendor=x");
            let extracted =
                extract_trace_context(state, &str_ref_to_ffi(&first.0), &str_ref_to_ffi(&first.1));
            assert!(!extracted.is_null());
            assert_eq!(live_trace_contexts(), initial_contexts + 2);
            assert_eq!(headers(extracted), first);
            trace_context_destroy(state, extracted);
            trace_context_destroy(state, context);
            span_end(state, span);
        }
        assert_eq!(live_trace_contexts(), initial_contexts);
        assert_eq!(live_spans(), initial_spans);
    }

    #[test]
    fn size_gates_reject_one_byte_short_payloads() {
        let _lock = TEST_LOCK.lock().unwrap();
        provider();
        let state = ptr::null_mut();
        // SAFETY: rejected payloads contain only the readable size prefix. The
        // callbacks must reject them before reading or writing any trailing fields.
        unsafe {
            let short_request = size_of::<ffi::SpanStartRequestV1>() - 1;
            assert!(span_start(state, ptr::from_ref(&short_request).cast()).is_null());
            let parent = extract_trace_context(state, &str_ref_to_ffi(PARENT), ptr::null());
            assert!(!parent.is_null());
            let mut short_headers = size_of::<ffi::TraceHeadersV1>() - 1;
            assert!(!inject_trace_context(
                state,
                parent,
                ptr::from_mut(&mut short_headers).cast(),
            ));
            assert_eq!(short_headers, size_of::<ffi::TraceHeadersV1>() - 1);
            assert_eq!(headers(parent), (PARENT.to_owned(), String::new()));
            trace_context_destroy(state, parent);
        }
    }

    #[test]
    fn entry_extensions_capture_current_tracing_span() {
        let _lock = TEST_LOCK.lock().unwrap();
        let (_, collector) = provider();
        assert!(entry_extensions().is_empty());
        let trace_id;
        {
            let _entered = tracing::info_span!("host.entry").entered();
            trace_id = tracing::Span::current()
                .context()
                .span()
                .span_context()
                .trace_id();
            assert_ne!(trace_id, opentelemetry::trace::TraceId::INVALID);
            let extensions = entry_extensions();
            let parent =
                std::str::from_utf8(extensions.get(ovstorage_layer::ext::TRACE_PARENT).unwrap())
                    .unwrap();
            assert_eq!(&parent[3..35], trace_id.to_string());
            let parsed = TraceContextPropagator::new().extract_with_context(
                &Context::new(),
                &HashMap::from([("traceparent".to_owned(), parent.to_owned())]),
            );
            assert_eq!(
                parsed.span().span_context().span_id(),
                tracing::Span::current()
                    .context()
                    .span()
                    .span_context()
                    .span_id(),
            );
        }
        assert!(entry_extensions().is_empty());
        let spans = collector.0.lock().unwrap();
        let entry = spans.iter().find(|span| span.name == "host.entry").unwrap();
        assert_eq!(entry.span_context.trace_id(), trace_id);
        assert_eq!(entry.parent_span_id, SpanId::INVALID);
    }
}
