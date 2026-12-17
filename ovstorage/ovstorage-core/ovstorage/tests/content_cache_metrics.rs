// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Cache counters cross the actual loaded-plugin boundary into the host recorder.

use futures::StreamExt;
use ovstorage_plugin::{
    BackendFactory, ConfigValue, ConnectionRequest, Layer, LayerConfig, LayerConnectionRequest,
    ReadOptions, ReadRequest, ReadResult, Request, SecretBundle, address,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;
use std::collections::HashMap;

/// An anonymous connection: a header-authorized payload read would go direct
/// to the origin, and the counter under test only sees cache-routed responses.
async fn backend(
    root: &str,
    proxy: &str,
    factory: &dyn BackendFactory,
) -> ovstorage_plugin::LayerHandle {
    let layer = factory
        .create_backend("http", &LayerConfig::new(), None)
        .await
        .unwrap();
    let credentials = SecretBundle::default();
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config: HashMap::from([
                        ("root_url".into(), ConfigValue::String(root.into())),
                        (
                            "content_cache_url".into(),
                            ConfigValue::String(proxy.into()),
                        ),
                    ]),
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();
    layer
}

async fn read(layer: &dyn Layer, url: &str) -> ovstorage_plugin::Result<Vec<u8>> {
    match layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(url).unwrap(),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await?
    {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?);
            }
            Ok(bytes)
        }
        other => panic!("unexpected: {other:?}"),
    }
}

use metrics::{
    Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
struct Count(Arc<AtomicU64>);
impl CounterFn for Count {
    fn increment(&self, v: u64) {
        self.0.fetch_add(v, Ordering::SeqCst);
    }
    fn absolute(&self, v: u64) {
        self.0.store(v, Ordering::SeqCst);
    }
}
struct Capture(Arc<AtomicU64>);
impl Recorder for Capture {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        if key.name() == "ovstorage_content_cache_responses_total"
            && key
                .labels()
                .any(|label| label.key() == "status" && label.value() == "hit")
            && key
                .labels()
                .any(|label| label.key() == "route" && label.value() == "http")
        {
            Counter::from_arc(Arc::new(Count(self.0.clone())))
        } else {
            Counter::noop()
        }
    }
    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }
    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_and_loaded_plugins_increment_the_host_counter_once_per_response() {
    let Some(path) = std::env::var_os("OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE") else {
        assert!(
            std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"),
            "HTTP test plugin is required"
        );
        eprintln!("skipping: OVSTORAGE_HTTP_PLUGIN_SO_OVERRIDE unset");
        return;
    };
    let auth = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicU64::new(0));
    metrics::set_global_recorder(Capture(count.clone())).unwrap();
    ovstorage::init_auth_substrate(Some(auth.path())).unwrap();
    let proxy = ovstorage_plugin_test::ScriptedForwardProxy::spawn(
        ovstorage_plugin_test::ProxyMode::Canned(
            ovstorage_plugin_test::CannedHttpResponse::new("200 OK", "payload")
                .with_header("X-Cache-Status", "HIT"),
        ),
    );
    let root = "https://review.invalid/";
    let native = HttpBackendLayerFactory::default();
    let layer = backend(root, proxy.endpoint(), &native).await;
    let before = count.load(Ordering::SeqCst);
    read(layer.as_ref(), "https://review.invalid/item")
        .await
        .unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst) - before,
        1,
        "native response must be counted once"
    );
    let loaded =
        unsafe { ovstorage::load_layer_plugin(std::path::Path::new(&path), false) }.unwrap();
    let factory = loaded
        .into_iter()
        .find_map(|f| match f {
            ovstorage::LoadedLayerFactory::Backend(b) if b.descriptor().kind == "http" => Some(b),
            _ => None,
        })
        .unwrap();
    let layer = backend(root, proxy.endpoint(), factory.as_ref()).await;
    let before = count.load(Ordering::SeqCst);
    let body = read(layer.as_ref(), "https://review.invalid/item")
        .await
        .unwrap();
    assert_eq!(body, b"payload");
    assert_eq!(
        count.load(Ordering::SeqCst) - before,
        1,
        "loaded response must reach the host recorder once"
    );
    let requests = proxy.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|raw| raw.starts_with("GET "))
            .count(),
        2
    );
    for metadata in requests.iter().filter(|raw| raw.starts_with("HEAD ")) {
        assert!(ovstorage_plugin_test::request_has_header(
            metadata,
            "cache-control",
            "no-cache, no-store",
        ));
    }
}
