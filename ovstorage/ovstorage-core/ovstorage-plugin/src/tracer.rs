// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Owned span and context handles for the host's optional tracing sink.
//!
//! Obtain a tracer with [`current`]. Spans end on drop, including cancellation
//! of a future that owns a span. Attributes and events must exclude object
//! addresses, payload bytes, signed URLs, tokens, and cache keys.

use std::ffi::c_void;
use std::mem::{ManuallyDrop, size_of};
use std::ptr::{self, NonNull};

use ovstorage_layer::{Extensions, ext};

use crate::{ffi, marshal};

/// A borrowed connection to the host's immutable tracing callback table.
#[derive(Clone, Copy)]
pub struct HostTracer {
    table: *const ffi::HostTracerV1,
    host_state: *mut c_void,
}

// SAFETY: the host keeps the immutable table and synchronized state alive for
// all users; individual span handles serialize access through mutable borrows.
unsafe impl Send for HostTracer {}
// SAFETY: shared tracer calls use the host's synchronized state.
unsafe impl Sync for HostTracer {}

/// The role of a span in a distributed trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanKind {
    Internal,
    Server,
    Client,
    Producer,
    Consumer,
}

impl SpanKind {
    fn to_ffi(self) -> u8 {
        match self {
            Self::Internal => ffi::SpanKindV1::Internal as u8,
            Self::Server => ffi::SpanKindV1::Server as u8,
            Self::Client => ffi::SpanKindV1::Client as u8,
            Self::Producer => ffi::SpanKindV1::Producer as u8,
            Self::Consumer => ffi::SpanKindV1::Consumer as u8,
        }
    }
}

/// The outcome of a span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanStatus {
    Unset,
    Ok,
    Error,
}

impl SpanStatus {
    fn to_ffi(self) -> u8 {
        match self {
            Self::Unset => ffi::SpanStatusV1::Unset as u8,
            Self::Ok => ffi::SpanStatusV1::Ok as u8,
            Self::Error => ffi::SpanStatusV1::Error as u8,
        }
    }
}

/// A scalar attribute borrowed only until the callback returns.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AttributeValue<'a> {
    Str(&'a str),
    Int(i64),
    Bool(bool),
    Float(f64),
}

/// A related context and attributes borrowed for span creation.
pub struct SpanLink<'a> {
    pub context: &'a TraceContextHandle,
    pub attrs: &'a [(&'a str, AttributeValue<'a>)],
}

/// An owned host context that can outlive the span from which it was captured.
pub struct TraceContextHandle {
    ptr: NonNull<ffi::TraceContext>,
    tracer: HostTracer,
}

// SAFETY: contexts are immutable host-owned snapshots; the host permits
// concurrent reads and destruction on any thread after the last borrow ends.
unsafe impl Send for TraceContextHandle {}
// SAFETY: shared borrows only read the immutable context.
unsafe impl Sync for TraceContextHandle {}

impl Drop for TraceContextHandle {
    fn drop(&mut self) {
        // SAFETY: this handle owns the context and releases it exactly once.
        unsafe {
            (self.tracer.table().trace_context_destroy)(self.tracer.host_state, self.ptr.as_ptr());
        }
    }
}

/// An owned host span. Dropping it ends and releases it.
///
/// Mutable access serializes callbacks; a span may move between threads or
/// remain owned by a future across an `.await`.
pub struct HostSpan {
    ptr: *mut ffi::TraceSpan,
    tracer: HostTracer,
    ended: bool,
}

// SAFETY: ownership may move between threads, but every operation requires an
// exclusive borrow. HostSpan is not Sync and never exposes its raw handle.
unsafe impl Send for HostSpan {}

impl HostTracer {
    /// Wrap a tracer table, rejecting null or incomplete tables.
    ///
    /// # Safety
    ///
    /// A non-null table must be aligned with a readable `struct_size` and that
    /// many initialized bytes. Its callbacks and host state must remain valid
    /// until every copy of this tracer and every derived handle is dropped.
    /// Callbacks must obey the tracing ABI's ownership and threading contract.
    pub(crate) unsafe fn from_raw(
        table: *const ffi::HostTracerV1,
        host_state: *mut c_void,
    ) -> Option<Self> {
        // SAFETY: only read the size field until the entire table is covered.
        if table.is_null() || unsafe { (*table).struct_size } < size_of::<ffi::HostTracerV1>() {
            return None;
        }
        Some(Self { table, host_state })
    }

    fn table(&self) -> &ffi::HostTracerV1 {
        // SAFETY: construction checked the size; the host guarantees lifetime.
        unsafe { &*self.table }
    }

    fn owns(&self, context: &TraceContextHandle) -> bool {
        self.table == context.tracer.table && self.host_state == context.tracer.host_state
    }

    fn context_handle(&self, ptr: *mut ffi::TraceContext) -> Option<TraceContextHandle> {
        NonNull::new(ptr).map(|ptr| TraceContextHandle { ptr, tracer: *self })
    }

    /// Start a span, or return `None` when tracing is disabled.
    ///
    /// A missing parent creates a root span. Parent and link contexts must
    /// belong to this tracer; a context from another tracer yields `None`.
    pub fn span_start(
        &self,
        name: &str,
        kind: SpanKind,
        parent: Option<&TraceContextHandle>,
        attrs: &[(&str, AttributeValue<'_>)],
        links: &[SpanLink<'_>],
    ) -> Option<HostSpan> {
        if parent.is_some_and(|context| !self.owns(context))
            || links.iter().any(|link| !self.owns(link.context))
        {
            return None;
        }
        let attrs = attributes(attrs);
        let link_attrs: Vec<_> = links.iter().map(|link| attributes(link.attrs)).collect();
        let links: Vec<_> = links
            .iter()
            .zip(&link_attrs)
            .map(|(link, attrs)| ffi::SpanLinkV1 {
                struct_size: size_of::<ffi::SpanLinkV1>(),
                context: link.context.ptr.as_ptr(),
                attrs: attrs.as_ptr().cast(),
                attr_count: attrs.len(),
            })
            .collect();
        let request = ManuallyDrop::new(ffi::SpanStartRequestV1 {
            struct_size: size_of::<ffi::SpanStartRequestV1>(),
            name: ManuallyDrop::into_inner(borrowed(name)),
            kind: kind.to_ffi(),
            parent: parent.map_or(ptr::null(), |context| context.ptr.as_ptr()),
            attrs: attrs.as_ptr().cast(),
            attr_count: attrs.len(),
            links: links.as_ptr(),
            link_count: links.len(),
        });
        // SAFETY: every string, context, and contiguous array (including each
        // link's attributes) lives through the call. The host copies retained
        // data; ManuallyDrop prevents freeing borrowed string buffers.
        let ptr = unsafe { (self.table().span_start)(self.host_state, &*request) };
        if ptr.is_null() {
            return None;
        }
        Some(HostSpan {
            ptr,
            tracer: *self,
            ended: false,
        })
    }

    /// Capture the host's current context, if one is active.
    pub fn current_context(&self) -> Option<TraceContextHandle> {
        // SAFETY: a non-null result transfers ownership to the returned handle.
        self.context_handle(unsafe { (self.table().current_context)(self.host_state) })
    }

    /// Extract a context from W3C headers, returning `None` for invalid input.
    pub fn extract(
        &self,
        traceparent: &str,
        tracestate: Option<&str>,
    ) -> Option<TraceContextHandle> {
        let parent = borrowed(traceparent);
        let state = tracestate.map(borrowed);
        // SAFETY: header views remain borrowed for the call. Non-null results
        // transfer ownership to the returned handle.
        self.context_handle(unsafe {
            (self.table().extract_trace_context)(
                self.host_state,
                &*parent,
                state.as_ref().map_or(ptr::null(), |state| &**state),
            )
        })
    }

    /// Copy a context's W3C headers into owned strings.
    ///
    /// Returns `None` for an invalid context or one from a different tracer.
    pub fn inject(&self, context: &TraceContextHandle) -> Option<(String, Option<String>)> {
        if !self.owns(context) {
            return None;
        }
        let mut headers = ManuallyDrop::new(ffi::TraceHeadersV1 {
            struct_size: size_of::<ffi::TraceHeadersV1>(),
            traceparent: ManuallyDrop::into_inner(borrowed("")),
            tracestate: ManuallyDrop::into_inner(borrowed("")),
        });
        // SAFETY: the output is initialized and the context stays borrowed
        // until its host-owned header views have been copied. Never drop Str.
        unsafe {
            if !(self.table().inject_trace_context)(
                self.host_state,
                context.ptr.as_ptr(),
                &mut *headers,
            ) {
                return None;
            }
            let parent = marshal::primitive::str_borrow(&headers.traceparent).ok()?;
            if parent.is_empty() {
                return None;
            }
            let state = marshal::primitive::str_borrow(&headers.tracestate).ok()?;
            Some((
                parent.to_owned(),
                (!state.is_empty()).then(|| state.to_owned()),
            ))
        }
    }

    /// Extract a parent from the well-known request-extension keys.
    pub fn parent_from_extensions(&self, extensions: &Extensions) -> Option<TraceContextHandle> {
        let headers = ext::trace_context(extensions)?;
        self.extract(&headers.traceparent, headers.tracestate.as_deref())
    }

    /// Stamp a context into request extensions when injection succeeds.
    pub fn stamp_extensions(&self, extensions: &mut Extensions, context: &TraceContextHandle) {
        if let Some((parent, state)) = self.inject(context) {
            ext::insert_trace_context(extensions, &parent, state.as_deref());
        }
    }
}

impl HostSpan {
    /// Capture an independently owned context that may outlive this span.
    pub fn context(&mut self) -> Option<TraceContextHandle> {
        // SAFETY: exclusive access serializes span operations; a non-null
        // result transfers ownership to the returned context handle.
        self.tracer.context_handle(unsafe {
            (self.tracer.table().span_context)(self.tracer.host_state, self.ptr)
        })
    }

    /// Add a named event and its attributes.
    pub fn add_event(&mut self, name: &str, attrs: &[(&str, AttributeValue<'_>)]) {
        let name = borrowed(name);
        let attrs = attributes(attrs);
        // SAFETY: all borrowed views and array storage live through the call.
        unsafe {
            (self.tracer.table().span_add_event)(
                self.tracer.host_state,
                self.ptr,
                &*name,
                attrs.as_ptr().cast(),
                attrs.len(),
            );
        }
    }

    /// Set one span attribute.
    pub fn set_attribute(&mut self, key: &str, value: AttributeValue<'_>) {
        let attr = attribute(key, value);
        // SAFETY: the attribute's borrowed strings live through the call.
        unsafe {
            (self.tracer.table().span_set_attribute)(self.tracer.host_state, self.ptr, &*attr);
        }
    }

    /// Set the span's outcome. Call at most once before ending the span.
    pub fn set_status(&mut self, status: SpanStatus, description: Option<&str>) {
        let description = description.map(borrowed);
        // SAFETY: the optional description remains borrowed for the call.
        unsafe {
            (self.tracer.table().span_set_status)(
                self.tracer.host_state,
                self.ptr,
                status.to_ffi(),
                description.as_ref().map_or(ptr::null(), |text| &**text),
            );
        }
    }

    /// End and release the span immediately, consuming its handle.
    pub fn end(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        if !self.ended {
            self.ended = true;
            // SAFETY: the owned handle is released exactly once, and cannot
            // be used after explicit end or drop.
            unsafe { (self.tracer.table().span_end)(self.tracer.host_state, self.ptr) };
        }
    }
}

impl Drop for HostSpan {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Return the plugin's registered tracer, if the host supplies a complete table.
pub fn current() -> Option<HostTracer> {
    marshal::host()?.tracer()
}

fn borrowed(text: &str) -> ManuallyDrop<ffi::Str> {
    ManuallyDrop::new(ffi::Str {
        ptr: text.as_ptr().cast_mut().cast(),
        len: text.len(),
    })
}

fn attribute(key: &str, value: AttributeValue<'_>) -> ManuallyDrop<ffi::SpanAttribute> {
    let mut attr = ManuallyDrop::new(ffi::SpanAttribute {
        key: ManuallyDrop::into_inner(borrowed(key)),
        kind: ffi::SpanAttributeKindV1::Str as u8,
        str_value: ManuallyDrop::into_inner(borrowed("")),
        int_value: 0,
        float_value: 0.0,
        bool_value: false,
    });
    match value {
        AttributeValue::Str(text) => {
            // Avoid assignment's drop of the previous borrowed Str value.
            attr.str_value.ptr = text.as_ptr().cast_mut().cast();
            attr.str_value.len = text.len();
        }
        AttributeValue::Int(value) => {
            attr.kind = ffi::SpanAttributeKindV1::Int as u8;
            attr.int_value = value;
        }
        AttributeValue::Bool(value) => {
            attr.kind = ffi::SpanAttributeKindV1::Bool as u8;
            attr.bool_value = value;
        }
        AttributeValue::Float(value) => {
            attr.kind = ffi::SpanAttributeKindV1::Float as u8;
            attr.float_value = value;
        }
    }
    attr
}

fn attributes(attrs: &[(&str, AttributeValue<'_>)]) -> Vec<ManuallyDrop<ffi::SpanAttribute>> {
    attrs
        .iter()
        .map(|(key, value)| attribute(key, *value))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const PARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";

    #[derive(Debug, PartialEq)]
    enum Value {
        Str(String),
        Int(i64),
        Bool(bool),
        Float(f64),
    }

    type Attrs = Vec<(String, Value)>;

    struct Started {
        name: String,
        kind: u8,
        has_parent: bool,
        attrs: Attrs,
        links: Vec<Attrs>,
    }

    #[derive(Default)]
    struct Recorder {
        disabled: bool,
        starts: Vec<Started>,
        events: Vec<(String, Attrs)>,
        attributes: Vec<Attrs>,
        statuses: Vec<(u8, Option<String>)>,
        extractions: Vec<(String, Option<String>)>,
        ends: Vec<usize>,
        creates: usize,
        destroys: usize,
        sizes_valid: bool,
    }

    struct Span {
        id: usize,
    }

    struct Context {
        parent: String,
        state: String,
    }

    struct Fixture(Box<Mutex<Recorder>>);

    impl Fixture {
        fn new() -> Self {
            Self(Box::default())
        }

        fn tracer(&self) -> HostTracer {
            // SAFETY: tests drop all handles before the fixture; STUB is static.
            unsafe {
                HostTracer::from_raw(
                    &STUB,
                    (&*self.0 as *const Mutex<Recorder>).cast_mut().cast(),
                )
                .unwrap()
            }
        }
    }

    /// # Safety
    /// `state` points to a live fixture's mutex for the returned borrow.
    unsafe fn calls<'a>(state: *mut c_void) -> &'a Mutex<Recorder> {
        unsafe { &*state.cast() }
    }

    /// # Safety
    /// The view points to readable UTF-8 bytes for this call.
    unsafe fn text(view: &ffi::Str) -> String {
        unsafe { marshal::primitive::str_borrow(view).unwrap().to_owned() }
    }

    /// # Safety
    /// `attrs` points to `count` initialized attributes borrowed for this call.
    unsafe fn read_attrs(attrs: *const ffi::SpanAttribute, count: usize) -> Attrs {
        unsafe {
            std::slice::from_raw_parts(attrs, count)
                .iter()
                .map(|attr| {
                    let value = match attr.kind {
                        0 => Value::Str(text(&attr.str_value)),
                        1 => Value::Int(attr.int_value),
                        2 => Value::Bool(attr.bool_value),
                        3 => Value::Float(attr.float_value),
                        _ => unreachable!(),
                    };
                    (text(&attr.key), value)
                })
                .collect()
        }
    }

    fn context(recorder: &mut Recorder, parent: &str, state: &str) -> *mut ffi::TraceContext {
        recorder.creates += 1;
        Box::into_raw(Box::new(Context {
            parent: parent.into(),
            state: state.into(),
        }))
        .cast()
    }

    /// # Safety
    /// Arguments follow HostSpanStartFn and state points to the fixture.
    unsafe extern "C" fn start(
        state: *mut c_void,
        request: *const ffi::SpanStartRequestV1,
    ) -> *mut ffi::TraceSpan {
        unsafe {
            let request = &*request;
            let links = std::slice::from_raw_parts(request.links, request.link_count);
            let mut calls = calls(state).lock().unwrap();
            calls.sizes_valid = request.struct_size == size_of::<ffi::SpanStartRequestV1>()
                && links.iter().all(|link| {
                    link.struct_size == size_of::<ffi::SpanLinkV1>() && !link.context.is_null()
                });
            calls.starts.push(Started {
                name: text(&request.name),
                kind: request.kind,
                has_parent: !request.parent.is_null(),
                attrs: read_attrs(request.attrs, request.attr_count),
                links: links
                    .iter()
                    .map(|link| read_attrs(link.attrs, link.attr_count))
                    .collect(),
            });
            if calls.disabled {
                ptr::null_mut()
            } else {
                let id = calls.ends.len();
                calls.ends.push(0);
                Box::into_raw(Box::new(Span { id })).cast()
            }
        }
    }

    /// # Safety
    /// State points to the fixture; span is a live handle returned by start.
    unsafe extern "C" fn span_context(
        state: *mut c_void,
        _span: *mut ffi::TraceSpan,
    ) -> *mut ffi::TraceContext {
        unsafe { current_context(state) }
    }

    /// # Safety
    /// State points to a live fixture.
    unsafe extern "C" fn current_context(state: *mut c_void) -> *mut ffi::TraceContext {
        let mut calls = unsafe { calls(state) }.lock().unwrap();
        if calls.disabled {
            ptr::null_mut()
        } else {
            context(&mut calls, PARENT, "vendor=value")
        }
    }

    /// # Safety
    /// Arguments follow HostSpanAddEventFn and state points to the fixture.
    unsafe extern "C" fn event(
        state: *mut c_void,
        _span: *mut ffi::TraceSpan,
        name: *const ffi::Str,
        attrs: *const ffi::SpanAttribute,
        count: usize,
    ) {
        unsafe {
            calls(state)
                .lock()
                .unwrap()
                .events
                .push((text(&*name), read_attrs(attrs, count)));
        }
    }

    /// # Safety
    /// Arguments follow HostSpanSetAttributeFn and state points to the fixture.
    unsafe extern "C" fn set_attribute(
        state: *mut c_void,
        _span: *mut ffi::TraceSpan,
        attr: *const ffi::SpanAttribute,
    ) {
        unsafe {
            calls(state)
                .lock()
                .unwrap()
                .attributes
                .push(read_attrs(attr, 1))
        };
    }

    /// # Safety
    /// Arguments follow HostSpanSetStatusFn and state points to the fixture.
    unsafe extern "C" fn status(
        state: *mut c_void,
        _span: *mut ffi::TraceSpan,
        status: u8,
        description: *const ffi::Str,
    ) {
        unsafe {
            calls(state)
                .lock()
                .unwrap()
                .statuses
                .push((status, description.as_ref().map(|view| text(view))));
        }
    }

    /// # Safety
    /// Span is an unreleased allocation from start; state points to the fixture.
    unsafe extern "C" fn end(state: *mut c_void, span: *mut ffi::TraceSpan) {
        unsafe {
            let span = Box::from_raw(span.cast::<Span>());
            calls(state).lock().unwrap().ends[span.id] += 1;
        }
    }

    /// # Safety
    /// Context is live and headers is a writable TraceHeadersV1 output.
    unsafe extern "C" fn inject(
        state: *mut c_void,
        context: *const ffi::TraceContext,
        headers: *mut ffi::TraceHeadersV1,
    ) -> bool {
        unsafe {
            if calls(state).lock().unwrap().disabled {
                return false;
            }
            let context = &*context.cast::<Context>();
            calls(state).lock().unwrap().sizes_valid =
                (*headers).struct_size == size_of::<ffi::TraceHeadersV1>();
            // Write views without dropping the caller's existing borrowed Str.
            ptr::write(
                &raw mut (*headers).traceparent,
                ManuallyDrop::into_inner(borrowed(&context.parent)),
            );
            ptr::write(
                &raw mut (*headers).tracestate,
                ManuallyDrop::into_inner(borrowed(&context.state)),
            );
            true
        }
    }

    /// # Safety
    /// Header pointers are null or valid borrowed views; state is the fixture.
    unsafe extern "C" fn extract(
        state: *mut c_void,
        parent: *const ffi::Str,
        tracestate: *const ffi::Str,
    ) -> *mut ffi::TraceContext {
        unsafe {
            let parent = parent.as_ref().map(|view| text(view)).unwrap_or_default();
            let tracestate = tracestate.as_ref().map(|view| text(view));
            let mut calls = calls(state).lock().unwrap();
            calls.extractions.push((parent.clone(), tracestate.clone()));
            if calls.disabled || parent != PARENT {
                ptr::null_mut()
            } else {
                context(
                    &mut calls,
                    &parent,
                    tracestate.as_deref().unwrap_or_default(),
                )
            }
        }
    }

    /// # Safety
    /// Context is an unreleased allocation from context; state is the fixture.
    unsafe extern "C" fn destroy(state: *mut c_void, context: *mut ffi::TraceContext) {
        unsafe {
            drop(Box::from_raw(context.cast::<Context>()));
            calls(state).lock().unwrap().destroys += 1;
        }
    }

    static STUB: ffi::HostTracerV1 = ffi::HostTracerV1 {
        struct_size: size_of::<ffi::HostTracerV1>(),
        span_start: start,
        span_context,
        current_context,
        span_add_event: event,
        span_set_attribute: set_attribute,
        span_set_status: status,
        span_end: end,
        inject_trace_context: inject,
        extract_trace_context: extract,
        trace_context_destroy: destroy,
    };

    #[test]
    fn scripted_span_copies_every_borrowed_field() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        {
            let parent = tracer.current_context().unwrap();
            let name = String::from("operation");
            let value = String::from("value");
            let keys = ["string", "int", "bool", "float"].map(String::from);
            let attrs = [
                (keys[0].as_str(), AttributeValue::Str(&value)),
                (keys[1].as_str(), AttributeValue::Int(-42)),
                (keys[2].as_str(), AttributeValue::Bool(true)),
                (keys[3].as_str(), AttributeValue::Float(1.5)),
            ];
            let link_key = String::from("relation");
            let link_value = String::from("related");
            let link_attrs = [(link_key.as_str(), AttributeValue::Str(&link_value))];
            let links = [SpanLink {
                context: &parent,
                attrs: &link_attrs,
            }];
            let mut span = tracer
                .span_start(&name, SpanKind::Client, Some(&parent), &attrs, &links)
                .unwrap();
            let event_name = String::from("completed");
            span.add_event(&event_name, &attrs);
            span.add_event("empty", &[]);
            for (key, value) in attrs {
                span.set_attribute(key, value);
            }
            let description = String::from("failed operation");
            span.set_status(SpanStatus::Error, Some(&description));
            span.end();
        }
        // All input Strings and handles are dropped before inspecting the copies.
        let calls = fixture.0.lock().unwrap();
        let expected = vec![
            ("string".into(), Value::Str("value".into())),
            ("int".into(), Value::Int(-42)),
            ("bool".into(), Value::Bool(true)),
            ("float".into(), Value::Float(1.5)),
        ];
        assert!(calls.sizes_valid);
        assert_eq!(calls.starts.len(), 1);
        let started = &calls.starts[0];
        assert_eq!(started.name, "operation");
        assert_eq!(started.kind, ffi::SpanKindV1::Client as u8);
        assert!(started.has_parent);
        assert_eq!(started.attrs, expected);
        assert_eq!(
            started.links,
            [vec![("relation".into(), Value::Str("related".into()))]]
        );
        assert_eq!(calls.attributes.len(), 4);
        for (index, attr) in calls.attributes.iter().enumerate() {
            assert_eq!(attr, &expected[index..=index]);
        }
        assert_eq!(
            calls.events,
            [("completed".into(), expected), ("empty".into(), vec![])]
        );
        assert_eq!(
            calls.statuses,
            [(
                ffi::SpanStatusV1::Error as u8,
                Some("failed operation".into())
            )]
        );
        assert_eq!(calls.ends, [1]);
        assert_eq!(calls.creates, 1);
        assert_eq!(calls.destroys, 1);
    }

    #[test]
    fn span_contexts_are_independent_and_each_handle_releases_once() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        let mut span = tracer
            .span_start("implicit", SpanKind::Internal, None, &[], &[])
            .unwrap();
        let first = span.context().unwrap();
        let second = span.context().unwrap();
        assert_ne!(first.ptr, second.ptr);
        {
            let calls = fixture.0.lock().unwrap();
            assert_eq!(calls.creates, 2);
            assert_eq!(calls.destroys, 0);
            assert_eq!(calls.ends, [0]);
            assert!(!calls.starts[0].has_parent);
        }
        drop(span);
        assert_eq!(fixture.0.lock().unwrap().ends, [1]);
        drop(first);
        assert_eq!(fixture.0.lock().unwrap().destroys, 1);
        assert_eq!(
            tracer.inject(&second),
            Some((PARENT.into(), Some("vendor=value".into())))
        );
        drop(second);
        let span = tracer
            .span_start("explicit", SpanKind::Internal, None, &[], &[])
            .unwrap();
        // end consumes the span, running Drop before returning to this test.
        span.end();
        let calls = fixture.0.lock().unwrap();
        assert_eq!(calls.ends, [1, 1]);
        assert_eq!(calls.creates, 2);
        assert_eq!(calls.destroys, 2);
    }

    #[test]
    fn null_span_start_has_no_handle_to_end() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        fixture.0.lock().unwrap().disabled = true;
        let span = tracer.span_start("disabled", SpanKind::Internal, None, &[], &[]);
        assert!(span.is_none());
        drop(span);
        let calls = fixture.0.lock().unwrap();
        assert_eq!(calls.starts.len(), 1);
        assert!(calls.ends.is_empty());
        assert_eq!(calls.creates, 0);
        assert_eq!(calls.destroys, 0);
    }

    #[test]
    fn injected_headers_are_owned_and_extensions_round_trip() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        let mut extensions = Extensions::new();
        assert!(tracer.parent_from_extensions(&extensions).is_none());
        for state in [Some("vendor=value"), None, Some("")] {
            let context = tracer.extract(PARENT, state).unwrap();
            let headers = tracer.inject(&context).unwrap();
            tracer.stamp_extensions(&mut extensions, &context);
            drop(context);
            assert_eq!(
                extensions.get(ext::TRACE_PARENT).unwrap(),
                PARENT.as_bytes()
            );
            assert_eq!(
                extensions.get(ext::TRACE_STATE),
                state.filter(|s| !s.is_empty()).map(str::as_bytes)
            );
            assert_eq!(
                headers,
                (
                    PARENT.into(),
                    state.filter(|s| !s.is_empty()).map(str::to_owned)
                )
            );
            let restored = tracer.parent_from_extensions(&extensions).unwrap();
            assert_eq!(tracer.inject(&restored), Some(headers));
            drop(restored);
        }
        let calls = fixture.0.lock().unwrap();
        assert_eq!(
            calls.extractions,
            [
                (PARENT.into(), Some("vendor=value".into())),
                (PARENT.into(), Some("vendor=value".into())),
                (PARENT.into(), None),
                (PARENT.into(), None),
                (PARENT.into(), Some(String::new())),
                (PARENT.into(), None),
            ]
        );
        assert_eq!(calls.creates, 6);
        assert_eq!(calls.destroys, 6);
        assert!(calls.sizes_valid);
    }

    #[test]
    fn malformed_extensions_do_not_call_extract() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        let mut extensions = Extensions::new();
        extensions.insert(ext::TRACE_STATE, b"vendor=value".to_vec());
        assert!(tracer.parent_from_extensions(&extensions).is_none());
        for parent in [vec![], vec![0xff]] {
            extensions.insert(ext::TRACE_PARENT, parent);
            assert!(tracer.parent_from_extensions(&extensions).is_none());
        }
        let calls = fixture.0.lock().unwrap();
        assert!(calls.extractions.is_empty());
        assert_eq!(calls.creates, 0);
        assert_eq!(calls.destroys, 0);
    }

    #[test]
    fn disabled_sink_and_invalid_contexts_do_not_create_handles() {
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        assert!(tracer.extract("invalid", None).is_none());
        let mut span = tracer
            .span_start("active", SpanKind::Server, None, &[], &[])
            .unwrap();
        let context = tracer.current_context().unwrap();
        fixture.0.lock().unwrap().disabled = true;
        assert!(
            tracer
                .span_start("disabled", SpanKind::Internal, None, &[], &[])
                .is_none()
        );
        assert!(tracer.current_context().is_none());
        assert!(span.context().is_none());
        assert!(tracer.extract(PARENT, None).is_none());
        assert!(tracer.inject(&context).is_none());
        let mut extensions = Extensions::new();
        ext::insert_trace_context(&mut extensions, PARENT, Some("original=value"));
        tracer.stamp_extensions(&mut extensions, &context);
        assert_eq!(
            ext::trace_context(&extensions)
                .unwrap()
                .tracestate
                .as_deref(),
            Some("original=value")
        );
        drop(context);
        drop(span);
        let calls = fixture.0.lock().unwrap();
        assert_eq!(calls.ends, [1]);
        assert_eq!(calls.destroys, 1);
    }

    #[test]
    fn handles_move_between_threads_and_span_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_sync<T: Sync>() {}
        assert_sync::<HostTracer>();
        assert_sync::<TraceContextHandle>();
        let fixture = Fixture::new();
        let tracer = fixture.tracer();
        let context = tracer.current_context().unwrap();
        let span = tracer
            .span_start("async", SpanKind::Consumer, None, &[], &[])
            .unwrap();
        let future = async move {
            let mut span = span;
            std::future::pending::<()>().await;
            span.set_status(SpanStatus::Ok, None);
        };
        assert_send(&future);
        let mut future = Box::pin(future);
        let mut task = std::task::Context::from_waker(futures::task::noop_waker_ref());
        assert!(std::future::Future::poll(future.as_mut(), &mut task).is_pending());
        std::thread::spawn(move || {
            drop(future);
            drop(context);
        })
        .join()
        .unwrap();
        let mut span = tracer
            .span_start("producer", SpanKind::Producer, None, &[], &[])
            .unwrap();
        span.set_status(SpanStatus::Unset, None);
        span.end();
        let calls = fixture.0.lock().unwrap();
        assert_eq!(calls.ends, [1, 1]);
        assert_eq!(calls.destroys, 1);
        assert_eq!(calls.statuses, [(ffi::SpanStatusV1::Unset as u8, None)]);
    }

    #[test]
    fn foreign_contexts_are_rejected_before_callbacks() {
        let first = Fixture::new();
        let second = Fixture::new();
        let tracer = first.tracer();
        let context = second.tracer().current_context().unwrap();
        assert!(tracer.inject(&context).is_none());
        assert!(
            tracer
                .span_start("parent", SpanKind::Internal, Some(&context), &[], &[])
                .is_none()
        );
        let links = [SpanLink {
            context: &context,
            attrs: &[],
        }];
        assert!(
            tracer
                .span_start("link", SpanKind::Internal, None, &[], &links)
                .is_none()
        );
        assert!(first.0.lock().unwrap().starts.is_empty());
    }

    #[test]
    fn absent_and_truncated_tables_are_rejected_without_reading_slots() {
        // Only the size field is allocated, so reading any callback is invalid.
        let short = size_of::<usize>();
        // SAFETY: the truncated allocation has an aligned, readable size field.
        unsafe {
            assert!(HostTracer::from_raw(ptr::null(), ptr::null_mut()).is_none());
            assert!(HostTracer::from_raw((&raw const short).cast(), ptr::null_mut()).is_none());
        }
        let table = ffi::HostTracerV1 {
            struct_size: size_of::<ffi::HostTracerV1>() - 1,
            ..STUB
        };
        // SAFETY: the initialized table is valid for these checks; no callbacks run.
        unsafe {
            assert!(HostTracer::from_raw(&table, ptr::null_mut()).is_none());
            assert!(HostTracer::from_raw(&STUB, ptr::null_mut()).is_some());
        }
    }
}
