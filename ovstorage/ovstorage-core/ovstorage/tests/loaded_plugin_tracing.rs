// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Trace parenting across a loaded wrapper, an async yield, and a loaded backend.

use std::sync::{Arc, Mutex, OnceLock};

use opentelemetry::trace::{SpanContext, SpanId, SpanKind, Status, TraceId, TracerProvider};
use opentelemetry::{Context, Value};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanProcessor};
use ovstorage::{
    Body, ConfigValue, Layer, LayerSpec, LoadedLayerFactory, ReadOptions, Request, Stack, Url,
    WriteOptions, WriteRequest,
};
use tracing::Instrument;
use tracing_subscriber::prelude::*;

mod plugin_locator;

// Serialize collector audits and process-wide handle baselines while allowing concurrent reads.
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const SECRET_PAYLOAD: &str = "payload-secret-bytes";

fn live_handles() -> (usize, usize) {
    (
        ovstorage::host_tracer::live_trace_contexts(),
        ovstorage::host_tracer::live_spans(),
    )
}

fn start_test() -> (usize, usize) {
    let baseline = live_handles();
    assert_eq!(baseline, (0, 0), "handles from an earlier test remain live");
    install().1.0.lock().unwrap().clear();
    baseline
}

fn assert_finished(spans: &[SpanData], baseline: (usize, usize), payloads: &[&str]) {
    assert!(!spans.is_empty(), "hygiene audit requires captured spans");
    let audit = |value: &str| {
        for forbidden in ["mini://", "sig=", "obj.bin", SECRET_PAYLOAD]
            .into_iter()
            .chain(payloads.iter().copied())
        {
            assert!(
                !value.contains(forbidden),
                "trace record contains sensitive data: {value:?}"
            );
        }
    };
    for span in spans {
        audit(&span.name);
        for attribute in &span.attributes {
            audit(attribute.key.as_str());
            audit(&attribute.value.to_string());
        }
        for event in span.events.iter() {
            audit(&event.name);
            for attribute in &event.attributes {
                audit(attribute.key.as_str());
                audit(&attribute.value.to_string());
            }
        }
        for link in span.links.iter() {
            for attribute in &link.attributes {
                audit(attribute.key.as_str());
                audit(&attribute.value.to_string());
            }
        }
        if let Status::Error { description } = &span.status {
            audit(description);
        }
    }
    assert_eq!(live_handles(), baseline, "plugin tracing handles leaked");
}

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

fn install() -> &'static (SdkTracerProvider, Collector) {
    static PROVIDER: OnceLock<(SdkTracerProvider, Collector)> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        let collector = Collector::default();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(collector.clone())
            .build();
        opentelemetry::global::set_tracer_provider(provider.clone());
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("host"))),
        )
        .expect("install host tracing subscriber once");
        (provider, collector)
    })
}

async fn build_wrapped_stack(root: &str) -> Option<Stack> {
    let Some(so) = plugin_locator::plugin_so("ovstorage_plugin_test_layer") else {
        eprintln!("skipping loaded plugin tracing: mini-v2 cdylib not built");
        return None;
    };
    install();
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    // SAFETY: the workspace-built test fixture is a trusted plugin.
    let factories = unsafe { ovstorage::load_layer_plugin(&so, true) }.expect("load mini-v2");
    let backend = factories
        .iter()
        .find_map(|factory| match factory {
            LoadedLayerFactory::Backend(backend) => Some(backend.clone()),
            _ => None,
        })
        .expect("mini-v2 backend factory");
    let wrapper = factories
        .iter()
        .find_map(|factory| match factory {
            LoadedLayerFactory::Wrapper(wrapper) => Some(wrapper.clone()),
            _ => None,
        })
        .expect("mini-wrapper factory");
    let mut backend_spec = LayerSpec::backend("back", "mini-v2");
    backend_spec
        .config
        .insert("root".into(), ConfigValue::String(root.into()));
    Some(
        Stack::builder("wrap")
            .backend_factory(backend)
            .wrapper_factory(wrapper)
            .layer(LayerSpec::wrapper("wrap", "mini-wrapper", "back"))
            .layer(backend_spec)
            .build()
            .await
            .expect("build wrapper over loaded backend"),
    )
}

async fn write(stack: &Stack, url: &Url, payload: &[u8]) {
    stack
        .write(
            Request::new(WriteRequest {
                address: url.clone(),
                body: Body::Bytes(payload.to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect("seed object through loaded wrapper");
}

async fn read(stack: &Stack, url: Url, payload: &[u8]) {
    let (bytes, _) = ovstorage::ext::LayerExt::read_bytes(stack, url, ReadOptions::default(), None)
        .await
        .expect("read through loaded wrapper and backend");
    assert_eq!(bytes, payload);
}

fn exactly_one<'a>(mut spans: impl Iterator<Item = &'a SpanData>) -> &'a SpanData {
    let span = spans.next().expect("expected span was collected");
    assert!(spans.next().is_none(), "expected exactly one matching span");
    span
}

fn read_size_matches(span: &SpanData, size: usize) -> bool {
    span.events.iter().any(|event| {
        event.name == "mini.read.lookup"
            && event.attributes.iter().any(|attribute| {
                attribute.key.as_str() == "size_bytes" && attribute.value == Value::I64(size as i64)
            })
    })
}

fn assert_plugin_chain(spans: &[SpanData], trace_id: TraceId, parent: SpanId, size: usize) {
    assert_ne!(trace_id, TraceId::INVALID);
    let in_trace = |name: &str| {
        exactly_one(
            spans
                .iter()
                .filter(|span| span.name == name && span.span_context.trace_id() == trace_id),
        )
    };
    let wrapper = in_trace("mini-wrapper.read");
    let backend = in_trace("mini-v2.read");
    assert_ne!(wrapper.span_context.span_id(), SpanId::INVALID);
    assert_ne!(backend.span_context.span_id(), SpanId::INVALID);
    assert_ne!(
        wrapper.span_context.span_id(),
        backend.span_context.span_id()
    );
    assert_eq!(wrapper.parent_span_id, parent);
    assert_eq!(backend.parent_span_id, wrapper.span_context.span_id());
    // Distinct payload sizes associate each read with its trace without recording addresses.
    assert!(read_size_matches(backend, size));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_parent_reaches_loaded_wrapper_and_downstream_across_yield() {
    let _test = TEST_LOCK.lock().await;
    let baseline = start_test();
    let Some(stack) = build_wrapped_stack("mini://tracing-parent/").await else {
        return;
    };
    let url = Url::parse("mini://tracing-parent/parent.bin").unwrap();
    let payload = b"parent-payload-bytes";
    write(&stack, &url, payload).await;
    async { read(&stack, url, payload).await }
        .instrument(tracing::info_span!("host.parent"))
        .await;

    let spans = install().1.0.lock().unwrap();
    let host = exactly_one(spans.iter().filter(|span| span.name == "host.parent"));
    assert_eq!(host.parent_span_id, SpanId::INVALID);
    assert_plugin_chain(
        &spans,
        host.span_context.trace_id(),
        host.span_context.span_id(),
        payload.len(),
    );
    assert_finished(&spans, baseline, &[std::str::from_utf8(payload).unwrap()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_host_parents_keep_loaded_plugin_traces_separate() {
    let _test = TEST_LOCK.lock().await;
    let baseline = start_test();
    let Some(stack) = build_wrapped_stack("mini://tracing-concurrent/").await else {
        return;
    };
    let url_a = Url::parse("mini://tracing-concurrent/a.bin").unwrap();
    let url_b = Url::parse("mini://tracing-concurrent/b.bin").unwrap();
    let payload_a = b"concurrent a";
    let payload_b = b"concurrent b payload";
    write(&stack, &url_a, payload_a).await;
    write(&stack, &url_b, payload_b).await;
    tokio::join!(
        async { read(&stack, url_a, payload_a).await }
            .instrument(tracing::info_span!("host.parent.a")),
        async { read(&stack, url_b, payload_b).await }
            .instrument(tracing::info_span!("host.parent.b")),
    );

    let spans = install().1.0.lock().unwrap();
    let host_a = exactly_one(spans.iter().filter(|span| span.name == "host.parent.a"));
    let host_b = exactly_one(spans.iter().filter(|span| span.name == "host.parent.b"));
    assert_ne!(
        host_a.span_context.trace_id(),
        host_b.span_context.trace_id()
    );
    for (host, size) in [(host_a, payload_a.len()), (host_b, payload_b.len())] {
        assert_eq!(host.parent_span_id, SpanId::INVALID);
        assert_plugin_chain(
            &spans,
            host.span_context.trace_id(),
            host.span_context.span_id(),
            size,
        );
    }
    assert_finished(
        &spans,
        baseline,
        &[
            std::str::from_utf8(payload_a).unwrap(),
            std::str::from_utf8(payload_b).unwrap(),
        ],
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_host_parent_creates_a_loaded_wrapper_root_span() {
    let _test = TEST_LOCK.lock().await;
    let baseline = start_test();
    let Some(stack) = build_wrapped_stack("mini://tracing-root/").await else {
        return;
    };
    let url = Url::parse("mini://tracing-root/root.bin").unwrap();
    // Use a distinctive payload marker that cannot match ordinary thread-name metadata.
    let payload = b"root-payload-secret-bytes";
    write(&stack, &url, payload).await;
    read(&stack, url, payload).await;

    let spans = install().1.0.lock().unwrap();
    let backend = exactly_one(
        spans
            .iter()
            .filter(|span| span.name == "mini-v2.read" && read_size_matches(span, payload.len())),
    );
    assert_plugin_chain(
        &spans,
        backend.span_context.trace_id(),
        SpanId::INVALID,
        payload.len(),
    );
    assert_finished(&spans, baseline, &[std::str::from_utf8(payload).unwrap()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripted_fields_and_error_status_survive_the_loaded_plugin_boundary() {
    let _test = TEST_LOCK.lock().await;
    let baseline = start_test();
    let Some(stack) = build_wrapped_stack("mini://trace/").await else {
        return;
    };
    let url = Url::parse("mini://trace/scripted").unwrap();
    write(&stack, &url, SECRET_PAYLOAD.as_bytes()).await;
    read(&stack, url, SECRET_PAYLOAD.as_bytes()).await;
    let error = ovstorage::ext::LayerExt::read_bytes(
        &stack,
        Url::parse("mini://trace/missing").unwrap(),
        ReadOptions::default(),
        None,
    )
    .await
    .expect_err("missing object must fail through the loaded wrapper");
    assert_eq!(error.code(), ovstorage::ErrorCode::NotFound);

    let spans = install().1.0.lock().unwrap();
    let backend = exactly_one(
        spans
            .iter()
            .filter(|span| span.name == "mini-v2.read" && span.status == Status::Ok),
    );
    assert_eq!(backend.span_kind, SpanKind::Client);
    for (key, value) in [
        ("attempt", Value::I64(1)),
        ("ratio", Value::F64(0.5)),
        ("cached", Value::Bool(true)),
        ("op", Value::String("read".into())),
    ] {
        let attribute = backend
            .attributes
            .iter()
            .find(|attribute| attribute.key.as_str() == key)
            .expect("scripted attribute crossed the plugin boundary");
        assert_eq!(attribute.value, value, "scripted attribute {key}");
    }
    let events: Vec<_> = backend
        .events
        .iter()
        .filter(|event| event.name == "mini.read.scripted")
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].attributes,
        vec![opentelemetry::KeyValue::new("step", 2_i64)]
    );
    let wrapper = exactly_one(spans.iter().filter(|span| {
        span.name == "mini-wrapper.read"
            && span.span_context.trace_id() == backend.span_context.trace_id()
    }));
    assert_eq!(wrapper.status, Status::Ok);
    assert_eq!(backend.parent_span_id, wrapper.span_context.span_id());
    assert_eq!(backend.links.len(), 1);
    // W3C extraction marks the wrapper context remote while preserving its identity and flags.
    assert_eq!(
        backend.links[0].span_context,
        SpanContext::new(
            wrapper.span_context.trace_id(),
            wrapper.span_context.span_id(),
            wrapper.span_context.trace_flags(),
            true,
            wrapper.span_context.trace_state().clone(),
        )
    );
    assert_eq!(
        backend.links[0].attributes,
        vec![opentelemetry::KeyValue::new("link.kind", "parent")]
    );
    let failed =
        exactly_one(spans.iter().filter(|span| {
            span.name == "mini-v2.read" && matches!(span.status, Status::Error { .. })
        }));
    assert_eq!(failed.status, Status::error("object not found"));
    assert!(failed.attributes.iter().any(|attribute| {
        attribute.key.as_str() == "error.code"
            && attribute.value == Value::String("NotFound".into())
    }));
    let failed_wrapper = exactly_one(spans.iter().filter(|span| {
        span.name == "mini-wrapper.read" && span.span_context.span_id() == failed.parent_span_id
    }));
    assert_eq!(failed_wrapper.status, Status::error("NotFound"));
    assert_finished(&spans, baseline, &[SECRET_PAYLOAD]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loaded_plugin_records_exclude_payload_addresses_and_signed_queries() {
    let _test = TEST_LOCK.lock().await;
    let baseline = start_test();
    let Some(stack) = build_wrapped_stack("mini://hygiene/").await else {
        return;
    };
    let url = Url::parse("mini://hygiene/obj.bin?sig=secret-signature").unwrap();
    write(&stack, &url, SECRET_PAYLOAD.as_bytes()).await;
    async { read(&stack, url, SECRET_PAYLOAD.as_bytes()).await }
        .instrument(tracing::info_span!("host.hygiene"))
        .await;
    let error = ovstorage::ext::LayerExt::read_bytes(
        &stack,
        Url::parse("mini://hygiene/missing/obj.bin?sig=secret-signature").unwrap(),
        ReadOptions::default(),
        None,
    )
    .await
    .expect_err("missing signed address must fail");
    assert_eq!(error.code(), ovstorage::ErrorCode::NotFound);

    let spans = install().1.0.lock().unwrap();
    let host = exactly_one(spans.iter().filter(|span| span.name == "host.hygiene"));
    assert_plugin_chain(
        &spans,
        host.span_context.trace_id(),
        host.span_context.span_id(),
        SECRET_PAYLOAD.len(),
    );
    for name in ["mini-wrapper.read", "mini-v2.read"] {
        exactly_one(
            spans
                .iter()
                .filter(|span| span.name == name && matches!(span.status, Status::Error { .. })),
        );
    }
    assert_finished(&spans, baseline, &[SECRET_PAYLOAD, "secret-signature"]);
}
