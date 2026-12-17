// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The layer-config key rule for the shipped wrapper and router kinds: the
//! `Stack` builder accepts the keys a kind's descriptor declares in its
//! `config_schema` and refuses any other key by name, before the kind's
//! factory is called. A factory that ignored an undeclared key would build
//! with the default the operator meant to change.

use std::collections::BTreeSet;
use std::sync::Arc;

use ovstorage::{
    ConfigValue, ErrorCode, LayerConfig, LayerKindDescriptor, LayerSpec, LayerType, Result,
    RouterFactory, Stack, WrapperFactory,
};
use ovstorage_plugin_cache::{ByteCacheWrapperFactory, MetadataCacheWrapperFactory};
use ovstorage_plugin_core::{
    AliasWrapperFactory, CopyRenameFallbackWrapperFactory, HideWrapperFactory, RetryWrapperFactory,
    RouterFactoryImpl,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_hub_cache::HubCacheWrapperFactory;

use crate::common::*;

enum Factory {
    Wrapper(Arc<dyn WrapperFactory>),
    Router(Arc<dyn RouterFactory>),
}

impl Factory {
    fn descriptor(&self) -> LayerKindDescriptor {
        match self {
            Self::Wrapper(factory) => factory.descriptor(),
            Self::Router(factory) => factory.descriptor(),
        }
    }
}

/// One shipped kind and the configs that between them set every key its
/// schema declares.
struct Shipped {
    factory: Factory,
    /// Each config builds. `every_declared_key_is_exercised` fails when a
    /// schema key appears in none of them, so a key added to a schema needs a
    /// value here.
    builds: Vec<Vec<(&'static str, ConfigValue)>>,
    /// Declared keys the factory itself refuses, each with a part of its
    /// refusal: a retired key stays declared so the builder hands it to the
    /// factory, whose message carries the migration guidance.
    retired: Vec<(&'static str, &'static str)>,
}

fn int(value: i64) -> ConfigValue {
    ConfigValue::Int(value)
}

fn text(value: &str) -> ConfigValue {
    ConfigValue::String(value.to_string())
}

fn toml(value: &str) -> ConfigValue {
    ConfigValue::Toml(value.to_string())
}

/// The two host-owned content-cache keys a reader kind declares together.
fn content_cache() -> Vec<(&'static str, ConfigValue)> {
    vec![
        ("content_cache_url", text("http://127.0.0.1:8080")),
        ("content_cache_tls_verify", ConfigValue::Bool(true)),
    ]
}

/// Every wrapper and router factory the core, cache, HTTP and Hub Cache
/// plugins export (their `-abi` crates list them), which with the built-in
/// `file` backend is the Standard layer kinds table of
/// `docs/public/configuration.md`. The broker's own `watch_limit`,
/// `upstream_credential` and `attribution` wrappers are built the same way in
/// their crates' tests.
fn shipped(cache_root: &std::path::Path) -> Vec<Shipped> {
    let cache_root = text(&cache_root.to_string_lossy());
    vec![
        Shipped {
            factory: Factory::Router(Arc::new(RouterFactoryImpl)),
            builds: vec![vec![]],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(AliasWrapperFactory::default())),
            builds: vec![vec![(
                "aliases",
                toml("[[aliases]]\nfrom = \"alias:///v/\"\nto = \"probe:///r/\"\n"),
            )]],
            retired: vec![("visibility", "use a hide layer or authorization policy")],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(HideWrapperFactory)),
            builds: vec![vec![(
                "rules",
                toml("[[rules]]\naddress = \"probe:///r/\"\n"),
            )]],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(CopyRenameFallbackWrapperFactory)),
            builds: vec![
                vec![
                    ("max_buffered_transfer_bytes", int(1024)),
                    ("parallel_read_part_bytes", int(1024 * 1024)),
                    ("parallel_read_max_in_flight", int(4)),
                ],
                content_cache(),
            ],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(RetryWrapperFactory)),
            builds: vec![vec![
                ("initial_delay_ms", int(10)),
                ("max_delay_ms", int(100)),
                ("max_attempts", int(3)),
            ]],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(RedirectFollowerWrapperFactory)),
            builds: vec![
                vec![
                    ("replay_spool_threshold_bytes", int(1024)),
                    ("follow_reads", ConfigValue::Bool(true)),
                    ("follow_gcs_pinned_reads", ConfigValue::Bool(true)),
                    ("follow_reads_max_bytes", int(1024)),
                    ("disclose_redirect_credentials", ConfigValue::Bool(true)),
                    ("initial_delay_ms", int(10)),
                    ("max_delay_ms", int(100)),
                    ("max_attempts", int(3)),
                    ("parallel_read_part_bytes", int(1024 * 1024)),
                    ("parallel_read_max_in_flight", int(4)),
                ],
                content_cache(),
            ],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(MetadataCacheWrapperFactory::default())),
            builds: vec![vec![
                ("max_entries", int(100)),
                ("ttl_seconds", int(5)),
                ("watch_invalidation", ConfigValue::Bool(true)),
            ]],
            retired: vec![],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(ByteCacheWrapperFactory::default())),
            builds: vec![vec![
                ("cache_root", cache_root),
                ("ovstorage_product_name", text("Kit")),
                ("ovstorage_product_version", text("107.1")),
                ("max_bytes", int(1 << 20)),
                ("allow_network_filesystem", ConfigValue::Bool(true)),
                ("when_unusable", text("fail")),
                ("max_streaming_fills", int(4)),
                ("partition", text("tests")),
                ("lost_backing_fallback", ConfigValue::Bool(true)),
                ("max_object_bytes", int(1 << 16)),
                ("range_miss", text("fill")),
                ("range_fill_max_object_bytes", int(1 << 12)),
                ("warm_delegates", ConfigValue::Bool(true)),
                ("watch_invalidation", ConfigValue::Bool(true)),
            ]],
            retired: vec![("state_root", "the cache index lives in")],
        },
        Shipped {
            factory: Factory::Wrapper(Arc::new(HubCacheWrapperFactory)),
            builds: vec![vec![
                ("endpoint", text("127.0.0.1:1")),
                ("partition", text("tests")),
                ("key_scheme", text("ovstorage")),
                ("max_object_bytes", int(1 << 16)),
                ("max_streaming_fills", int(4)),
                ("timeout_ms", int(100)),
            ]],
            retired: vec![],
        },
    ]
}

/// Build a stack whose root is one layer of `factory`'s kind, named `subject`,
/// over a probe backend.
async fn build(factory: &Factory, config: &[(&str, ConfigValue)]) -> Result<Stack> {
    let kind = factory.descriptor().kind;
    let config: LayerConfig = config
        .iter()
        .map(|(key, value)| ((*key).to_string(), value.clone()))
        .collect();
    let backend = ProbeBackend::flaky(0, ErrorCode::Internal, b"x");
    let builder = Stack::builder("subject")
        .backend_factory(Arc::new(SharedBackendFactory { backend }))
        .layer(LayerSpec::backend("backend", PROBE_KIND));
    let (builder, mut spec) = match factory {
        Factory::Wrapper(factory) => (
            builder.wrapper_factory(factory.clone()),
            LayerSpec::wrapper("subject", kind, "backend"),
        ),
        Factory::Router(factory) => (
            builder.router_factory(factory.clone()),
            LayerSpec::router("subject", kind, vec!["backend".to_string()]),
        ),
    };
    spec.config = config;
    builder.layer(spec).build().await
}

fn declared_keys(descriptor: &LayerKindDescriptor) -> BTreeSet<String> {
    descriptor
        .config_schema
        .iter()
        .map(|field| field.key.clone())
        .collect()
}

/// A key the kind does not declare, spelled the way a typo is: a declared
/// key with a letter appended.
fn misspelling(descriptor: &LayerKindDescriptor) -> String {
    let declared = declared_keys(descriptor);
    let key = match declared.iter().next() {
        Some(key) => format!("{key}s"),
        None => "childrens".to_string(),
    };
    assert!(!declared.contains(&key), "`{key}` is declared");
    key
}

/// The table above covers each kind's whole schema, so the two tests below
/// exercise every declared key.
#[test]
fn every_declared_key_is_exercised() {
    let dir = tempfile::tempdir().unwrap();
    let mut kinds = Vec::new();
    for shipped in shipped(dir.path()) {
        let descriptor = shipped.factory.descriptor();
        assert_ne!(descriptor.layer_type, LayerType::Backend);
        let exercised: BTreeSet<String> = shipped
            .builds
            .iter()
            .flatten()
            .map(|(key, _)| key)
            .chain(shipped.retired.iter().map(|(key, _)| key))
            .map(|key| (*key).to_string())
            .collect();
        assert_eq!(
            exercised,
            declared_keys(&descriptor),
            "the `{}` table must set exactly the keys its schema declares",
            descriptor.kind
        );
        kinds.push(descriptor.kind);
    }
    assert_eq!(
        kinds,
        [
            "router",
            "alias",
            "hide",
            "copy_rename_fallback",
            "retry",
            "redirect_follower",
            "metadata_cache",
            "byte_cache",
            "hub_cache",
        ]
    );
}

/// A declared key reaches the factory: each config builds, and so does the
/// empty one. A retired key reaches the factory too, which refuses it with
/// its own message rather than the builder's.
#[tokio::test]
async fn every_shipped_factory_builds_with_each_key_its_schema_declares() {
    let dir = tempfile::tempdir().unwrap();
    for shipped in shipped(dir.path()) {
        let kind = shipped.factory.descriptor().kind;
        for config in &shipped.builds {
            if let Err(error) = build(&shipped.factory, config).await {
                let keys: Vec<_> = config.iter().map(|(key, _)| *key).collect();
                panic!("`{kind}` must build with its declared keys {keys:?}: {error}");
            }
        }
        for (key, refusal) in &shipped.retired {
            let mut config = shipped.builds[0].clone();
            config.push((*key, text("retired")));
            let error = match build(&shipped.factory, &config).await {
                Ok(_) => panic!("`{kind}` must refuse its retired `{key}`"),
                Err(error) => error,
            };
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{kind}: {error}");
            assert!(
                error.message().contains(refusal) && !error.message().contains("unknown"),
                "`{kind}` must refuse `{key}` with its own message: {error}"
            );
        }
    }
}

/// An undeclared key fails the build with `InvalidArgument` naming the layer,
/// its kind and the key, whether it is the only key or sits beside valid ones.
#[tokio::test]
async fn every_shipped_factory_refuses_one_undeclared_key() {
    let dir = tempfile::tempdir().unwrap();
    for shipped in shipped(dir.path()) {
        let descriptor = shipped.factory.descriptor();
        let kind = &descriptor.kind;
        let undeclared = misspelling(&descriptor);
        for valid in std::iter::once(&Vec::new()).chain(&shipped.builds) {
            let mut config = valid.clone();
            config.push((undeclared.as_str(), int(5)));
            let error = match build(&shipped.factory, &config).await {
                Ok(_) => panic!("`{kind}` must refuse the undeclared `{undeclared}`"),
                Err(error) => error,
            };
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{kind}: {error}");
            assert_eq!(
                error.message(),
                format!("layer `subject` (kind `{kind}`) sets unknown config key `{undeclared}`"),
                "{kind}"
            );
        }
    }
}

/// The misspellings the rule was written for. Before it, each of these built
/// a layer that kept the default: a 30 s metadata TTL, watch invalidation
/// off, no aliases, read redirects followed, an uncapped buffered transfer.
#[tokio::test]
async fn a_misspelled_key_fails_the_build_instead_of_keeping_the_default() {
    let cases: [(Arc<dyn WrapperFactory>, &str, ConfigValue); 5] = [
        (
            Arc::new(MetadataCacheWrapperFactory::default()),
            "ttl_second",
            int(5),
        ),
        (
            Arc::new(MetadataCacheWrapperFactory::default()),
            "watch_invalidations",
            ConfigValue::Bool(true),
        ),
        (
            Arc::new(AliasWrapperFactory::default()),
            "alias",
            toml("[[alias]]\nfrom = \"alias:///v/\"\nto = \"probe:///r/\"\n"),
        ),
        (
            Arc::new(RedirectFollowerWrapperFactory),
            "follow_read",
            ConfigValue::Bool(false),
        ),
        (
            Arc::new(CopyRenameFallbackWrapperFactory),
            "max_buffered_transfer_byte",
            int(1024),
        ),
    ];
    for (factory, misspelled, value) in cases {
        let kind = factory.descriptor().kind;
        let error = match build(&Factory::Wrapper(factory), &[(misspelled, value)]).await {
            Ok(_) => panic!("`{kind}` must refuse the misspelled `{misspelled}`"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{kind}: {error}");
        assert!(
            error
                .message()
                .contains(&format!("unknown config key `{misspelled}`")),
            "{kind}: {error}"
        );
    }
}
