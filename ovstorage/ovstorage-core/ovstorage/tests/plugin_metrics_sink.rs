// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Metrics a loaded plugin emits reach the host binary's `metrics`
//! recorder through the `HostCallbacks::metrics` sink.
//!
//! The `retry` and `hub_cache` wrappers here come from the `dlopen`ed
//! plugin cdylibs (`ovstorage-plugin-core-abi`,
//! `ovstorage-plugin-hub-cache-abi`), so their counters and histograms
//! are recorded against each cdylib's own `metrics` global. Only the
//! plugin-side recorder installed at plugin init and the host adapter
//! behind the sink can carry them into the recorder this test installs.
//! Nothing in this binary runs either layer in-process, and nothing
//! configures a histogram View: the plugin's own bucket advice has to be
//! enough for its histogram to register.
//!
//! Its own test binary: the capture recorder is process-global, so each
//! test filters the capture by its own metric names.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use metrics::{
    Counter, CounterFn, Gauge, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use ovstorage::{
    BackendFactory, CancellationToken, ChecksumSet, ConfigValue, Error, ErrorCode, Layer,
    LayerConfig, LayerHandle, LayerKindDescriptor, LayerSpec, LayerType, LoadedLayerFactory,
    ObjectInfo, ObjectKind, ReadOptions, ReadRequest, ReadResult, Request, Result, Stack,
    StatRequest, Url,
};

mod plugin_locator;

use plugin_locator::plugin_so;

/// Updates the host recorder received: counter increments as
/// `name{labels} value` lines, histogram records as `name{labels}` lines
/// (the observed latency itself is not asserted).
#[derive(Default)]
struct Capture {
    increments: Mutex<Vec<String>>,
    records: Mutex<Vec<String>>,
}

struct CaptureCounter {
    line: String,
}

impl CounterFn for CaptureCounter {
    fn increment(&self, value: u64) {
        capture()
            .increments
            .lock()
            .unwrap()
            .push(format!("{} {value}", self.line));
    }

    fn absolute(&self, _value: u64) {}
}

struct CaptureHistogram {
    line: String,
}

impl HistogramFn for CaptureHistogram {
    fn record(&self, value: f64) {
        assert!(value.is_finite() && value >= 0.0, "{}: {value}", self.line);
        capture().records.lock().unwrap().push(self.line.clone());
    }
}

fn key_line(key: &Key) -> String {
    let labels: Vec<String> = key
        .labels()
        .map(|label| format!("{}={}", label.key(), label.value()))
        .collect();
    format!("{}{{{}}}", key.name(), labels.join(","))
}

impl Recorder for &'static Capture {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        Counter::from_arc(Arc::new(CaptureCounter {
            line: key_line(key),
        }))
    }

    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        Histogram::from_arc(Arc::new(CaptureHistogram {
            line: key_line(key),
        }))
    }
}

fn capture() -> &'static Capture {
    static CAPTURE: OnceLock<Capture> = OnceLock::new();
    CAPTURE.get_or_init(Capture::default)
}

/// Install the capture recorder as the process-global recorder once, and
/// the auth substrate with it. Tests in this binary run on separate
/// threads, so the first one in wins and the rest reuse it.
fn install_host() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        metrics::set_global_recorder(capture()).expect("install capture recorder");
        ovstorage::init_auth_substrate(None).expect("init auth substrate");
    });
}

/// Load the wrapper factory of kind `kind` from the plugin cdylib `stem`,
/// or `None` when the cdylib is not staged next to this binary.
fn loaded_wrapper(stem: &str, kind: &str) -> Option<Arc<dyn ovstorage::WrapperFactory>> {
    let Some(so) = plugin_so(stem) else {
        eprintln!(
            "skipping plugin metrics sink test: built plugin cdylib `{stem}` not found next to \
             the test binary (run via `cargo test --workspace` / `make test-ci`)"
        );
        return None;
    };
    // SAFETY: first-party plugin built from this workspace.
    let factories = unsafe { ovstorage::load_layer_plugin(&so, false) }
        .unwrap_or_else(|error| panic!("load plugin cdylib `{stem}`: {error}"));
    Some(
        factories
            .into_iter()
            .find_map(|factory| match factory {
                LoadedLayerFactory::Wrapper(wrapper) if wrapper.descriptor().kind == kind => {
                    Some(wrapper)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("plugin `{stem}` ships the `{kind}` wrapper")),
    )
}

/// Leaf backend whose first `fail` reads return `Transient`. Its objects
/// carry no etag, so a cache layer above it has no validator to key on.
struct FlakyBackend {
    reads: AtomicUsize,
    fail: usize,
}

fn flaky_info(address: Url) -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address,
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: Some(2),
        mtime: None,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

#[async_trait]
impl Layer for FlakyBackend {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        flaky_descriptor()
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        Ok(flaky_info(request.input.address))
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        if self.reads.fetch_add(1, Ordering::SeqCst) < self.fail {
            return Err(Error::new(ErrorCode::Transient, "injected read failure"));
        }
        Ok(ReadResult::Bytes {
            bytes: b"ok".to_vec(),
            info: flaky_info(request.input.address),
        })
    }
}

fn flaky_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        kind: "flaky".to_string(),
        layer_type: LayerType::Backend,
        display_name: "flaky".to_string(),
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: false,
        auth_capable: false,
        supports_user_metadata: false,
    }
}

struct FlakyFactory(LayerHandle);

#[async_trait]
impl BackendFactory for FlakyFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        flaky_descriptor()
    }

    async fn create_backend(
        &self,
        _name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn retry_counters_from_a_loaded_plugin_reach_the_host_recorder() {
    install_host();
    let Some(retry) = loaded_wrapper("ovstorage_plugin_core", "retry") else {
        return;
    };

    let backend = Arc::new(FlakyBackend {
        reads: AtomicUsize::new(0),
        fail: 2,
    });
    let mut retry_spec = LayerSpec::wrapper("retry", "retry", "backend");
    for (key, value) in [
        ("initial_delay_ms", 0),
        ("max_delay_ms", 0),
        ("max_attempts", 5),
    ] {
        retry_spec
            .config
            .insert(key.into(), ConfigValue::Int(value));
    }
    let stack = Stack::builder("retry")
        .wrapper_factory(retry)
        .backend_factory(Arc::new(FlakyFactory(backend.clone())))
        .layer(retry_spec)
        .layer(LayerSpec::backend("backend", "flaky"))
        .build()
        .await
        .expect("build stack over the loaded retry wrapper");

    let request = Request::new(ReadRequest {
        address: Url::parse("flaky://store/object").unwrap(),
        options: ReadOptions::default(),
    });
    stack
        .read(request, None)
        .await
        .expect("read recovers within the retry budget");
    assert_eq!(backend.reads.load(Ordering::SeqCst), 3);

    let increments = capture().increments.lock().unwrap().clone();
    let retries: Vec<&String> = increments
        .iter()
        .filter(|line| line.starts_with("ovstorage_retry_calls_total{"))
        .collect();
    assert_eq!(
        retries,
        [
            "ovstorage_retry_calls_total{error_code=transient} 1",
            "ovstorage_retry_calls_total{error_code=transient} 1",
        ],
        "all counter increments: {increments:?}"
    );
}

/// The hub-cache lookup histogram is described only in the host's
/// `describe_metrics`, which this binary never calls, and no View is
/// configured here: the plugin's own name-derived latency advice must
/// carry the registration, or every lookup observation is dropped.
#[tokio::test]
async fn hub_cache_lookup_histogram_from_a_loaded_plugin_reaches_a_host_without_views() {
    install_host();
    let Some(hub_cache) = loaded_wrapper("ovstorage_plugin_hub_cache", "hub_cache") else {
        return;
    };

    let backend = Arc::new(FlakyBackend {
        reads: AtomicUsize::new(0),
        fail: 0,
    });
    let mut hub_spec = LayerSpec::wrapper("hub-cache", "hub_cache", "backend");
    // The backend reports no etag, so every lookup is classified as a
    // `no_validator` bypass before the layer would contact a hub; no hub
    // runs here and this endpoint is never dialled.
    hub_spec
        .config
        .insert("endpoint".into(), ConfigValue::String("127.0.0.1:1".into()));
    let stack = Stack::builder("hub-cache")
        .wrapper_factory(hub_cache)
        .backend_factory(Arc::new(FlakyFactory(backend.clone())))
        .layer(hub_spec)
        .layer(LayerSpec::backend("backend", "flaky"))
        .build()
        .await
        .expect("build stack over the loaded hub_cache wrapper");

    for _ in 0..2 {
        let request = Request::new(ReadRequest {
            address: Url::parse("flaky://store/object").unwrap(),
            options: ReadOptions::default(),
        });
        stack
            .read(request, None)
            .await
            .expect("read passes through the hub cache to the backend");
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);

    let records = capture().records.lock().unwrap().clone();
    let lookups: Vec<&String> = records
        .iter()
        .filter(|line| line.starts_with("ovstorage_hub_cache_lookup_duration_seconds{"))
        .collect();
    assert_eq!(
        lookups,
        [
            "ovstorage_hub_cache_lookup_duration_seconds{op=read}",
            "ovstorage_hub_cache_lookup_duration_seconds{op=read}",
        ],
        "all histogram records: {records:?}"
    );
    // No View is configured, so the plugin's `_seconds` bucket advice
    // alone must have set the instrument's schema on the host.
    assert_eq!(
        ovstorage::histogram_boundaries("ovstorage_hub_cache_lookup_duration_seconds"),
        Some(ovstorage_plugin::metrics_recorder::LATENCY_SECONDS_BOUNDARIES.to_vec()),
    );
    let increments = capture().increments.lock().unwrap().clone();
    let requests: Vec<&String> = increments
        .iter()
        .filter(|line| line.starts_with("ovstorage_hub_cache_requests_total{"))
        .collect();
    assert_eq!(
        requests,
        [
            "ovstorage_hub_cache_requests_total{op=read,outcome=bypass,reason=no_validator} 1",
            "ovstorage_hub_cache_requests_total{op=read,outcome=bypass,reason=no_validator} 1",
        ],
        "all counter increments: {increments:?}"
    );
}
