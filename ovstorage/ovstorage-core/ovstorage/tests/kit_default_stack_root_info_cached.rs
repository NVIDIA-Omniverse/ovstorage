// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod plugin_locator;

use std::sync::Arc;

use ovstorage::{Extensions, Layer, LoadedLayerFactory, StackConfig, Url};

/// Kit's default stack shape answers `https://`, `s3://` and `omniverse://`
/// addresses through the cached slot, with the answer the async slot gives.
/// The C host completes such an answer on the calling thread; for a root with
/// services it stamps the realm from the connections it last listed
/// (`ovc_dispatch_test_services_realm_memo` in the C runtime covers that).
#[test]
fn kits_default_stack_answers_remote_root_info_from_cache() {
    ovstorage::init_auth_substrate(None).unwrap();
    let mut factories = vec![
        LoadedLayerFactory::Router(Arc::new(ovstorage_plugin_core::RouterFactoryImpl)),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_core::AliasWrapperFactory::default(),
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_http::RedirectFollowerWrapperFactory,
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_cache::ByteCacheWrapperFactory::default(),
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_cache::MetadataCacheWrapperFactory::default(),
        )),
        LoadedLayerFactory::Backend(Arc::new(
            ovstorage_plugin_http::HttpBackendLayerFactory::default(),
        )),
    ];
    for stem in [
        "ovstorage_plugin_s3",
        "ovstorage_plugin_services_client",
        "ovstorage_plugin_nucleus",
    ] {
        let Some(path) = plugin_locator::plugin_so(stem) else {
            eprintln!("skipping Kit default stack: {stem} is not staged");
            return;
        };
        // SAFETY: the locator returns a workspace-built first-party plugin.
        factories.extend(unsafe { ovstorage::load_layer_plugin(path, false) }.unwrap());
    }

    let cache_root = tempfile::tempdir().unwrap();
    let mut config =
        StackConfig::from_toml_str(include_str!("support/kit-default-stack.toml")).unwrap();
    config.layers.get_mut("cache").unwrap().config.insert(
        "cache_root".into(),
        cache_root.path().to_str().unwrap().into(),
    );
    // Kit adds Nucleus connections at runtime. The fallback supplies an
    // omniverse:// route here without a live Nucleus server.
    config.layers.get_mut("nucleus").unwrap().config.insert(
        "signed_in_fallback".into(),
        toml::Value::Array(vec!["omniverse".into()]),
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let stack = runtime
        .block_on(ovstorage::host::build_stack(&config, factories))
        .unwrap();
    let layer = Layer::inner_layer(stack.as_ref()).expect("Kit stack has a root layer");
    let cx = Extensions::new();
    let probe = |address: &Url| {
        assert!(tokio::runtime::Handle::try_current().is_err());
        layer
            .root_info_for_cached(address, &cx)
            .unwrap_or_else(|| panic!("sync lookup declined for {address}"))
            .unwrap_or_else(|e| panic!("sync lookup failed for {address}: {e}"))
    };

    // This HTTPS spelling can match an alias for the S3 connection or the HTTPS fallback.
    let warehouse = Url::parse(concat!(
        "https://omniverse-content-production.s3-us-west-2.amazonaws.com/",
        "Assets/Isaac/6.1/Isaac/Environments/Simple_Warehouse/full_warehouse.usd"
    ))
    .unwrap();
    probe(&warehouse);

    for (address, expected_root, has_connection) in [
        (
            "https://assets.example.test/scene.usd",
            "https://anonymous-fallback.invalid/",
            false,
        ),
        (
            "s3://omniverse-content-production/Assets/a.usd",
            "s3://omniverse-content-production/",
            true,
        ),
        ("s3://another-bucket/a.usd", "s3:///", false),
        (
            "omniverse://nucleus.example.test/Projects/a.usd",
            "omniverse:///",
            false,
        ),
    ] {
        let address = Url::parse(address).unwrap();
        let info = probe(&address);
        assert_eq!(info.root.as_str(), expected_root, "{address}");
        assert_eq!(info.connection_id.is_some(), has_connection, "{address}");
        let async_info = runtime
            .block_on(layer.root_info_for(&address, &cx, None))
            .unwrap_or_else(|e| panic!("async lookup failed for {address}: {e}"));
        assert_eq!(info, async_info, "{address}");
    }
}
