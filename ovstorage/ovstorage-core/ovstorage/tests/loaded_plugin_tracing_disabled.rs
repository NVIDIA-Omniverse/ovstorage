// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loaded plugins work with the default noop tracer and no tracing subscriber.

use ovstorage::{
    Body, ConfigValue, Layer, LayerSpec, LoadedLayerFactory, ReadOptions, Request, Stack, Url,
    WriteOptions, WriteRequest,
};

mod plugin_locator;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loaded_wrapper_and_backend_round_trip_without_tracing() {
    let baseline = (
        ovstorage::host_tracer::live_trace_contexts(),
        ovstorage::host_tracer::live_spans(),
    );
    assert_eq!(baseline, (0, 0));
    let Some(so) = plugin_locator::plugin_so("ovstorage_plugin_test_layer") else {
        eprintln!("skipping disabled plugin tracing: mini-v2 cdylib not built");
        return;
    };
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
    backend_spec.config.insert(
        "root".into(),
        ConfigValue::String("mini://tracing-disabled/".into()),
    );
    let stack = Stack::builder("wrap")
        .backend_factory(backend)
        .wrapper_factory(wrapper)
        .layer(LayerSpec::wrapper("wrap", "mini-wrapper", "back"))
        .layer(backend_spec)
        .build()
        .await
        .expect("build wrapper over loaded backend");
    let url = Url::parse("mini://tracing-disabled/scripted").unwrap();
    let payload = b"payload-secret-bytes";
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
        .expect("write through loaded wrapper without tracing");
    let (bytes, _) =
        ovstorage::ext::LayerExt::read_bytes(&stack, url, ReadOptions::default(), None)
            .await
            .expect("read through loaded wrapper without tracing");
    assert_eq!(bytes, payload);
    assert_eq!(
        (
            ovstorage::host_tracer::live_trace_contexts(),
            ovstorage::host_tracer::live_spans(),
        ),
        baseline,
        "disabled tracing must not retain handles"
    );
}
