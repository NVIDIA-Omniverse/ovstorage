// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Machine-checks which loaded layer kinds opt into content-cache routing.
//!
//! The host stamps `[ovstorage.content_cache]` onto a backend connection only
//! when the backend's *loaded* descriptor declares both flat keys, so this
//! audit runs against the dlopen'd plugin set (the descriptors the host
//! actually sees at runtime), not against in-process factories.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ovstorage::LoadedLayerFactory;
use ovstorage::content_cache::{TLS_VERIFY_KEY, URL_KEY};
use ovstorage::layers::{
    COPY_RENAME_FALLBACK_KIND, REDIRECT_FOLLOWER_KIND, default_layer_factories,
};

/// Backend kinds that route storage-origin reads through the content cache.
const CONTENT_CACHE_BACKENDS: &[&str] = &["azure", "gcs", "http", "huggingface", "s3"];
/// Wrapper kinds that follow read redirects themselves and therefore declare
/// the host-owned keys: the follower, and the rename fallback's source read.
const CONTENT_CACHE_WRAPPERS: &[&str] = &[REDIRECT_FOLLOWER_KIND, COPY_RENAME_FALLBACK_KIND];
const REQUIRE_TEST_PLUGINS: &str = "OVSTORAGE_REQUIRE_TEST_PLUGINS";

#[test]
fn loaded_factories_declare_the_content_cache_policy() {
    // Hard precondition for plugin loading; process-global and idempotent.
    ovstorage::init_auth_substrate(None).expect("initialize the ovstorage auth substrate");

    let dir = plugin_dir();
    // SAFETY: the integration staging directory contains only trusted plugins
    // built from this checkout. Test-only plugins are excluded from the scan.
    let loaded = unsafe { ovstorage::load_layer_plugins_from_dir(&dir, false) }
        .unwrap_or_else(|error| panic!("load layer plugins from {}: {error:?}", dir.display()));
    let loaded_backend_kinds: BTreeSet<String> = loaded
        .iter()
        .filter(|factory| matches!(factory, LoadedLayerFactory::Backend(_)))
        .map(|factory| factory.descriptor().kind)
        .collect();
    require_staged_plugins(&dir, &loaded_backend_kinds);
    let loaded_any = !loaded.is_empty();

    let mut factories = loaded;
    factories.extend(default_layer_factories());

    let mut follower_count = 0;
    for factory in &factories {
        let descriptor = factory.descriptor();
        let has_url = descriptor
            .config_schema
            .iter()
            .any(|field| field.key == URL_KEY);
        let has_tls_verify = descriptor
            .config_schema
            .iter()
            .any(|field| field.key == TLS_VERIFY_KEY);

        match factory {
            LoadedLayerFactory::Backend(_) => {
                let routed = CONTENT_CACHE_BACKENDS.contains(&descriptor.kind.as_str());
                assert_eq!(
                    has_url, routed,
                    "backend kind '{}' has the wrong declaration for `{URL_KEY}`",
                    descriptor.kind
                );
                assert_eq!(
                    has_tls_verify, routed,
                    "backend kind '{}' has the wrong declaration for `{TLS_VERIFY_KEY}`",
                    descriptor.kind
                );
            }
            LoadedLayerFactory::Wrapper(_) => {
                if descriptor.kind == REDIRECT_FOLLOWER_KIND {
                    follower_count += 1;
                }
                if CONTENT_CACHE_WRAPPERS.contains(&descriptor.kind.as_str()) {
                    assert!(has_url, "{} must declare `{URL_KEY}`", descriptor.kind);
                    assert!(
                        has_tls_verify,
                        "{} must declare `{TLS_VERIFY_KEY}`",
                        descriptor.kind
                    );
                } else {
                    assert!(
                        !has_url && !has_tls_verify,
                        "wrapper kind '{}' must not declare content-cache keys",
                        descriptor.kind
                    );
                }
            }
            LoadedLayerFactory::Router(_) => {}
        }
    }

    if loaded_any {
        assert_eq!(
            follower_count, 1,
            "the loaded plugin set must contain exactly one redirect_follower wrapper"
        );
    } else {
        eprintln!(
            "SKIP content-cache wrapper audit: no plugins loaded from {}",
            dir.display()
        );
    }
}

/// Under `OVSTORAGE_REQUIRE_TEST_PLUGINS=1` the audit must actually see every
/// routed backend kind: a run whose staging step never ran would otherwise
/// pass vacuously having checked only the built-in factories.
fn require_staged_plugins(dir: &Path, loaded_backend_kinds: &BTreeSet<String>) {
    if std::env::var(REQUIRE_TEST_PLUGINS).as_deref() != Ok("1") {
        return;
    }
    let missing: Vec<&str> = CONTENT_CACHE_BACKENDS
        .iter()
        .copied()
        .filter(|kind| !loaded_backend_kinds.contains(*kind))
        .collect();
    assert!(
        missing.is_empty(),
        "{REQUIRE_TEST_PLUGINS}=1 but the plugin set staged in {} provides no backend Layer \
         factory for kind(s) {:?} (loaded backend kinds: {:?}); run `make build-test-plugins`",
        dir.display(),
        missing,
        loaded_backend_kinds,
    );
}

/// Match the application harness's runtime plugin-directory resolution.
fn plugin_dir() -> PathBuf {
    let staged = PathBuf::from(env!("OVSTORAGE_DEFAULT_PLUGIN_DIR"));
    let Some(ambient) = std::env::var("OVSTORAGE_PLUGIN_DIR")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    else {
        return staged;
    };

    if std::env::var(REQUIRE_TEST_PLUGINS).as_deref() == Ok("1") {
        let resolve = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        assert_eq!(
            resolve(&ambient),
            resolve(&staged),
            "{REQUIRE_TEST_PLUGINS}=1 but OVSTORAGE_PLUGIN_DIR={} is not this build's staging directory {}",
            ambient.display(),
            staged.display()
        );
    }

    ambient
}
