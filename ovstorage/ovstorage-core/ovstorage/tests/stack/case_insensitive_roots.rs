// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Root case rules through the shipped Router, metadata cache, and file backend.
//!
//! The explicit override exercises the Stack path on every platform, including
//! case-sensitive filesystems where the configured root selects the directory
//! and returned addresses preserve the requested spelling.
//! The Windows CI leg runs this integration target along with the `ovstorage`
//! lib suite (`make test-windows-selection` selects every target that carries
//! a Windows-specific test), so the Windows test below proves drive-case
//! folding through the Stack path, beside the lib suite's `file_scheme_root_*`
//! tests; the override test covers the same path on the other platforms.

use std::sync::Arc;

use async_trait::async_trait;

use ovstorage::layers::{FileBackendFactory, METADATA_CACHE_KIND};
use ovstorage::{
    BackendFactory, BackendItemInfo, CancellationToken, Capabilities, ConfigLayer, ConfigValue,
    Error, ErrorCode, Extensions, Layer, LayerConfig, LayerHandle, LayerKindDescriptor, LayerSpec,
    LayerType, ListOptions, ListRequest, ListStream, ObjectInfo, ObjectKind, Request, Result,
    RootInfo, RootInfoSnapshot, RootInfoUpdateStream, RouteSource, Stack, StatOptions, StatRequest,
    Url, address, collect_complete_list_stream,
};
use ovstorage_cache::{MetadataCache, MetadataCacheConfig};
use ovstorage_plugin_cache::MetadataCacheWrapperFactory;
use ovstorage_plugin_core::RouterFactoryImpl;

fn file_backend(name: &str, root: &Url, case_insensitive: Option<bool>) -> LayerSpec {
    let mut spec = LayerSpec::backend(name, "file");
    spec.config
        .insert("root".into(), ConfigValue::String(root.to_string()));
    if let Some(fold) = case_insensitive {
        spec.config
            .insert("case_insensitive".into(), ConfigValue::Bool(fold));
    }
    spec
}

async fn routed_stack(backends: Vec<LayerSpec>) -> Stack {
    let children = backends.iter().map(|spec| spec.name.clone()).collect();
    let mut builder = Stack::builder("router")
        .router_factory(Arc::new(RouterFactoryImpl))
        .backend_factory(Arc::new(FileBackendFactory))
        .layer(LayerSpec::router("router", "router", children));
    for backend in backends {
        builder = builder.layer(backend);
    }
    builder.build().await.expect("the routed file stack builds")
}

async fn stat_at(stack: &Stack, address: &Url) -> Result<ObjectInfo> {
    stack
        .stat(
            Request::new(StatRequest {
                address: address.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
}

async fn list_at(stack: &Stack, prefix: &Url) -> Vec<ObjectInfo> {
    collect_complete_list_stream(
        stack
            .list_stream(
                Request::new(ListRequest {
                    prefix: prefix.clone(),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap(),
        usize::MAX,
    )
    .await
    .unwrap()
}

/// Distinct backends give case-variant roots different metadata on every host,
/// even when the filesystem itself treats the two spellings as one directory.
struct CaseMetadataBackend {
    name: String,
    root: RootInfo,
    size: u64,
}

impl CaseMetadataBackend {
    fn object(&self, address: Url) -> ObjectInfo {
        ObjectInfo::from((
            address,
            BackendItemInfo {
                kind: ObjectKind::File,
                size: Some(self.size),
                etag: Some(self.name().to_string()),
                ..BackendItemInfo::default()
            },
        ))
    }
}

#[async_trait]
impl Layer for CaseMetadataBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        CaseMetadataFactory.descriptor()
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        if address::root_covers(&self.root, url) {
            Ok(self.root.clone())
        } else {
            Err(Error::new(ErrorCode::NoRoute, "outside the metadata root"))
        }
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        Ok((
            RootInfoSnapshot {
                roots: vec![self.root.clone()],
                updates: false,
            },
            None,
        ))
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.root_info_for(&request.input.address, &request.extensions, cancel)
            .await?;
        let suffix = address::root_relative_suffix(&request.input.address, &self.root);
        let at_object_root = suffix == Some("") && !address::is_directory(&self.root.root);
        if !at_object_root
            && suffix != Some("x")
            && (self.root.case_insensitive || suffix != Some("only-exact"))
        {
            return Err(Error::new(ErrorCode::NotFound, "no metadata object here"));
        }
        Ok(self.object(request.input.address))
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        self.root_info_for(&request.input.prefix, &request.extensions, cancel)
            .await?;
        let mut items = vec![Ok(self.object(self.root.root.join("x").unwrap()))];
        if !self.root.case_insensitive {
            items.push(Ok(self.object(self.root.root.join("only-exact").unwrap())));
        }
        Ok(Box::pin(futures::stream::iter(items)))
    }
}

struct CaseMetadataFactory;

#[async_trait]
impl BackendFactory for CaseMetadataFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "case-metadata".into(),
            display_name: "Case metadata probe".into(),
            layer_type: LayerType::Backend,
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

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let folded = match config.get("case_insensitive") {
            Some(ConfigValue::Bool(folded)) => *folded,
            _ => name == "folded",
        };
        let root = match config.get("root") {
            Some(ConfigValue::String(root)) => root.as_str(),
            _ if folded => "test:///root/",
            _ => "test:///Root/",
        };
        Ok(Arc::new(CaseMetadataBackend {
            name: name.to_string(),
            root: RootInfo {
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
                root: address::parse(root).unwrap(),
                reads_in_place: false,
                case_insensitive: folded,
                display_name: None,
                layer_kind: "case-metadata".into(),
                connection_id: None,
                owning_target: None,
                capabilities: Capabilities {
                    supports_list: true,
                    wants_list_backed_stat: matches!(
                        config.get("wants_list_backed_stat"),
                        Some(ConfigValue::Bool(true))
                    ),
                    ..Capabilities::empty()
                },
                range_read_strategy: Default::default(),
                source: RouteSource::Static {
                    layer: ConfigLayer::Programmatic,
                },
                visible: true,
                visibility: Default::default(),
                alias_state: None,
                icon: None,
                user_metadata: Default::default(),
            },
            size: if matches!(name, "folded" | "exact-parent") {
                11
            } else {
                29
            },
        }))
    }
}

async fn cached_case_metadata_stack(
    cache: Arc<MetadataCache>,
    exact_root: &str,
    list_backed: bool,
) -> Stack {
    let mut exact = LayerSpec::backend("exact", "case-metadata");
    exact
        .config
        .insert("root".into(), ConfigValue::String(exact_root.into()));
    let mut folded = LayerSpec::backend("folded", "case-metadata");
    folded.config.insert(
        "wants_list_backed_stat".into(),
        ConfigValue::Bool(list_backed),
    );
    cached_case_metadata_backends(cache, exact, folded).await
}

async fn cached_folded_nested_stack(
    cache: Arc<MetadataCache>,
    nested_root: &Url,
    list_backed: bool,
    parent_folded: bool,
) -> Stack {
    let mut nested = LayerSpec::backend("nested", "case-metadata");
    nested
        .config
        .insert("root".into(), ConfigValue::String(nested_root.to_string()));
    nested
        .config
        .insert("case_insensitive".into(), ConfigValue::Bool(true));
    let parent_name = if parent_folded {
        "folded"
    } else {
        "exact-parent"
    };
    let mut parent = LayerSpec::backend(parent_name, "case-metadata");
    parent
        .config
        .insert("root".into(), ConfigValue::String("test:///Root/".into()));
    parent
        .config
        .insert("case_insensitive".into(), ConfigValue::Bool(parent_folded));
    parent.config.insert(
        "wants_list_backed_stat".into(),
        ConfigValue::Bool(list_backed),
    );
    cached_case_metadata_backends(cache, nested, parent).await
}

async fn cached_case_metadata_backends(
    cache: Arc<MetadataCache>,
    child: LayerSpec,
    parent: LayerSpec,
) -> Stack {
    let children = vec![child.name.clone(), parent.name.clone()];
    Stack::builder("cache")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(cache)))
        .router_factory(Arc::new(RouterFactoryImpl))
        .backend_factory(Arc::new(CaseMetadataFactory))
        .layer(LayerSpec::wrapper("cache", METADATA_CACHE_KIND, "router"))
        .layer(LayerSpec::router("router", "router", children))
        .layer(child)
        .layer(parent)
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn case_insensitive_roots_cache_stat_respects_the_selected_exact_root() {
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let stack = cached_case_metadata_stack(cache.clone(), "test:///Root/", false).await;
    let folded = address::parse("test:///root/x").unwrap();
    let exact = address::parse("test:///Root/x").unwrap();

    let info = stat_at(&stack, &folded).await.unwrap();
    assert_eq!(info.size, Some(11));
    assert_eq!(info.etag.as_deref(), Some("folded"));
    assert_eq!(cache.len(), 1, "the folded Stat row is cached");

    let info = stat_at(&stack, &exact).await.unwrap();
    assert_eq!(info.address, exact);
    assert_eq!(info.size, Some(29));
    assert_eq!(info.etag.as_deref(), Some("exact"));
    assert_eq!(cache.len(), 2, "the roots keep distinct Stat rows");
}

#[tokio::test]
async fn case_insensitive_roots_cache_list_respects_the_selected_exact_root() {
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let stack = cached_case_metadata_stack(cache.clone(), "test:///Root/", false).await;
    let folded = address::parse("test:///root/").unwrap();
    let items = list_at(&stack, &folded).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].size, Some(11));
    assert_eq!(cache.len(), 2);
    // Keep only the complete List row so the stat must exercise its scan,
    // including the authoritative absence answer for an unlisted child.
    cache.invalidate_address(&folded.join("x").unwrap());
    assert_eq!(cache.len(), 1);

    for name in ["x", "only-exact"] {
        let exact = address::parse(&format!("test:///Root/{name}")).unwrap();
        let info = stat_at(&stack, &exact).await.unwrap();
        assert_eq!(info.address, exact);
        assert_eq!(info.size, Some(29));
        assert_eq!(info.etag.as_deref(), Some("exact"));
    }
}

#[tokio::test]
async fn case_insensitive_roots_fresh_list_backed_stat_respects_exact_object_root() {
    // A present entry must not supply another backend's metadata, and an
    // absent entry must not turn that backend's object into NotFound.
    for name in ["x", "only-exact"] {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let exact = address::parse(&format!("test:///Root/{name}")).unwrap();
        let stack = cached_case_metadata_stack(cache.clone(), exact.as_str(), true).await;
        let root = stack
            .root_info_for(&exact, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(root.root, exact);
        assert!(!root.case_insensitive);
        assert!(cache.is_empty(), "the stat must fetch a fresh parent page");

        let info = stat_at(&stack, &exact).await.unwrap();
        assert_eq!(info.address, exact);
        assert_eq!(info.size, Some(29));
        assert_eq!(info.etag.as_deref(), Some("exact"));
        assert_eq!(
            cache.len(),
            3,
            "the folded parent page and its Stat row survive beside the exact row"
        );

        let folded = address::parse("test:///root/x").unwrap();
        let info = stat_at(&stack, &folded).await.unwrap();
        assert_eq!(info.address, folded);
        assert_eq!(info.size, Some(11));
        assert_eq!(info.etag.as_deref(), Some("folded"));
    }
}

async fn assert_folded_nested_stat(stack: &Stack, nested: &Url) {
    let parent_case = address::parse(&nested.as_str().replace("/root/", "/Root/")).unwrap();
    let recased = address::parse(&nested.as_str().replace("/root/", "/ROOT/")).unwrap();
    for request in [&parent_case, nested, &recased, nested] {
        let root = stack
            .root_info_for(request, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(root.root, *nested);
        assert!(root.case_insensitive);
        let info = stat_at(stack, request).await.unwrap();
        assert_eq!(info.address, *request);
        assert_eq!(info.size, Some(29));
        assert_eq!(info.etag.as_deref(), Some("nested"));
    }
}

#[tokio::test]
async fn case_insensitive_roots_cache_stat_respects_the_selected_folded_nested_root() {
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let nested = address::parse("test:///root/x").unwrap();
    let stack = cached_folded_nested_stack(cache.clone(), &nested, false, true).await;
    let parent = address::parse("test:///Root/").unwrap();
    let items = list_at(&stack, &parent).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].address, parent.join("x").unwrap());
    assert_eq!(items[0].size, Some(11));
    assert_eq!(items[0].etag.as_deref(), Some("folded"));
    assert_eq!(cache.len(), 2, "the parent seeds a folded Stat row");

    assert_folded_nested_stat(&stack, &nested).await;
}

#[tokio::test]
async fn case_insensitive_roots_cache_list_respects_the_selected_folded_nested_root() {
    for name in ["x", "only-exact"] {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let nested = address::parse(&format!("test:///root/{name}")).unwrap();
        let stack = cached_folded_nested_stack(cache.clone(), &nested, false, true).await;
        let parent = address::parse("test:///Root/").unwrap();
        let items = list_at(&stack, &parent).await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].size, Some(11));
        // A page may neither supply a different root's metadata nor declare
        // that root's object absent, even when both roots fold their paths.
        cache.invalidate_address(&parent.join("x").unwrap());
        assert_eq!(cache.len(), 1, "only the folded parent List row remains");

        assert_folded_nested_stat(&stack, &nested).await;
        if name == "only-exact" {
            let request = address::parse("test:///ROOT/x").unwrap();
            let info = stat_at(&stack, &request).await.unwrap();
            assert_eq!(info.address, request);
            assert_eq!(info.size, Some(11));
            assert_eq!(info.etag.as_deref(), Some("folded"));
        }
    }
}

#[tokio::test]
async fn case_insensitive_roots_fresh_list_backed_stat_respects_folded_nested_object_root() {
    for name in ["x", "only-exact"] {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let nested = address::parse(&format!("test:///root/{name}")).unwrap();
        let stack = cached_folded_nested_stack(cache.clone(), &nested, true, true).await;
        assert!(cache.is_empty(), "the stat must fetch a fresh parent page");

        assert_folded_nested_stat(&stack, &nested).await;
        assert!(cache.len() >= 2, "the parent page remains cached");
        if name == "only-exact" {
            let request = address::parse("test:///ROOT/x").unwrap();
            let info = stat_at(&stack, &request).await.unwrap();
            assert_eq!(info.address, request);
            assert_eq!(info.size, Some(11));
            assert_eq!(info.etag.as_deref(), Some("folded"));
        }
    }
}

#[tokio::test]
async fn case_insensitive_roots_exact_parent_stat_respects_folded_nested_root() {
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let nested = address::parse("test:///root/x").unwrap();
    let stack = cached_folded_nested_stack(cache.clone(), &nested, false, false).await;
    let parent = address::parse("test:///Root/").unwrap();
    let items = list_at(&stack, &parent).await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].address, parent.join("x").unwrap());
    assert_eq!(items[0].size, Some(11));
    assert_eq!(items[0].etag.as_deref(), Some("exact-parent"));
    assert_eq!(cache.len(), 3, "the exact parent seeds its Stat rows");

    assert_folded_nested_stat(&stack, &nested).await;
}

#[tokio::test]
async fn case_insensitive_roots_exact_parent_list_respects_folded_nested_root() {
    for name in ["x", "only-nested"] {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let nested = address::parse(&format!("test:///root/{name}")).unwrap();
        let stack = cached_folded_nested_stack(cache.clone(), &nested, false, false).await;
        let parent = address::parse("test:///Root/").unwrap();
        let items = list_at(&stack, &parent).await;
        assert_eq!(items.len(), 2);
        for item in &items {
            assert_eq!(item.size, Some(11));
            assert_eq!(item.etag.as_deref(), Some("exact-parent"));
            cache.invalidate_address(&item.address);
        }
        assert_eq!(cache.len(), 1, "only the exact parent List row remains");

        // Matching the parent's spelling cannot make its page authoritative
        // for an object that the Router selects from the folded nested root.
        assert_folded_nested_stat(&stack, &nested).await;
        let request = parent.join("only-exact").unwrap();
        let info = stat_at(&stack, &request).await.unwrap();
        assert_eq!(info.address, request);
        assert_eq!(info.size, Some(11));
        assert_eq!(info.etag.as_deref(), Some("exact-parent"));
    }
}

#[tokio::test]
async fn case_insensitive_roots_fresh_exact_parent_stat_respects_folded_nested_root() {
    for name in ["x", "only-nested"] {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let nested = address::parse(&format!("test:///root/{name}")).unwrap();
        let stack = cached_folded_nested_stack(cache.clone(), &nested, true, false).await;
        assert!(cache.is_empty(), "the stat must fetch a fresh parent page");

        assert_folded_nested_stat(&stack, &nested).await;
        assert!(cache.len() >= 3, "the exact parent page remains cached");
        let request = address::parse("test:///Root/only-exact").unwrap();
        let info = stat_at(&stack, &request).await.unwrap();
        assert_eq!(info.address, request);
        assert_eq!(info.size, Some(11));
        assert_eq!(info.etag.as_deref(), Some("exact-parent"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn case_insensitive_roots_cache_cannot_bypass_file_confinement() {
    let tmp = tempfile::tempdir().unwrap();
    for directory in ["Data", "data"] {
        std::fs::create_dir_all(tmp.path().join(directory)).unwrap();
    }
    // The jail rejects an escape only when the two spellings resolve to
    // distinct directories; a case-insensitive mount has no sibling here.
    if std::fs::canonicalize(tmp.path().join("Data")).unwrap()
        == std::fs::canonicalize(tmp.path().join("data")).unwrap()
    {
        return;
    }
    let root = Url::from_directory_path(tmp.path().join("Data")).unwrap();
    let inside = root.join("Escape/").unwrap();
    std::fs::create_dir(tmp.path().join("Data/Escape")).unwrap();
    std::fs::write(tmp.path().join("Data/Escape/x"), b"content").unwrap();
    std::fs::write(tmp.path().join("data/x"), b"outside").unwrap();
    std::os::unix::fs::symlink(tmp.path().join("data"), tmp.path().join("Data/escape")).unwrap();
    let outside = Url::from_directory_path(tmp.path().join("data/escape")).unwrap();
    let mut backend = file_backend("file", &root, Some(true));
    backend
        .config
        .insert("confine_to_root".into(), ConfigValue::Bool(true));
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let stack = Stack::builder("cache")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(
            cache.clone(),
        )))
        .router_factory(Arc::new(RouterFactoryImpl))
        .backend_factory(Arc::new(FileBackendFactory))
        .layer(LayerSpec::wrapper("cache", METADATA_CACHE_KIND, "router"))
        .layer(LayerSpec::router("router", "router", vec!["file".into()]))
        .layer(backend)
        .build()
        .await
        .unwrap();

    // Re-casing the root still selects Data. Re-casing the suffix selects an
    // escaping symlink there, which the jail must reject even on a cache hit.
    stat_at(&stack, &inside.join("x").unwrap()).await.unwrap();
    assert_eq!(cache.len(), 1, "the confined root's Stat row is cached");
    assert_eq!(
        stat_at(&stack, &outside.join("x").unwrap())
            .await
            .unwrap_err()
            .code(),
        ErrorCode::PermissionDenied
    );

    assert_eq!(list_at(&stack, &inside).await.len(), 1);
    cache.invalidate_address(&inside.join("x").unwrap());
    assert_eq!(cache.len(), 1, "only the confined root's List row remains");
    for name in ["x", "missing"] {
        assert_eq!(
            stat_at(&stack, &outside.join(name).unwrap())
                .await
                .unwrap_err()
                .code(),
            ErrorCode::PermissionDenied
        );
    }
}

#[tokio::test]
async fn case_insensitive_roots_stack_preserves_spelling_and_keeps_neighbour_exact() {
    use ovstorage::{Body, ReadOptions, ReadRequest, ReadResult, WriteOptions, WriteRequest};

    let tmp = tempfile::tempdir().unwrap();
    for directory in ["Data", "data", "Exact", "exact"] {
        std::fs::create_dir_all(tmp.path().join(directory)).unwrap();
    }
    // Distinct siblings must not let a re-cased request escape its configured
    // directory. Write the configured content last for case-insensitive mounts.
    std::fs::write(tmp.path().join("data/x.txt"), b"outside").unwrap();
    std::fs::write(tmp.path().join("Data/x.txt"), b"configured").unwrap();
    std::fs::write(tmp.path().join("Exact/x.txt"), b"exact").unwrap();
    std::fs::write(tmp.path().join("exact/x.txt"), b"exact").unwrap();
    let root = Url::from_directory_path(tmp.path().join("Data")).unwrap();
    let request = Url::from_file_path(tmp.path().join("data/x.txt")).unwrap();
    let exact_root = Url::from_directory_path(tmp.path().join("Exact")).unwrap();
    let exact_request = exact_root.join("x.txt").unwrap();
    let wrong_case = Url::from_file_path(tmp.path().join("exact/x.txt")).unwrap();
    let stack = routed_stack(vec![
        file_backend("folded", &root, Some(true)),
        file_backend("exact", &exact_root, Some(false)),
    ])
    .await;

    let info = stack
        .root_info_for(&request, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(info.root, root);
    assert!(info.case_insensitive);
    let stat = stat_at(&stack, &request).await.unwrap();
    assert_eq!(stat.address, request);
    assert_eq!(stat.size, Some(10));
    let ReadResult::LocalDelegate(read) = stack
        .read(
            Request::new(ReadRequest {
                address: request.clone(),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("file reads expose a local delegate");
    };
    assert_eq!(read.info.address, request);
    assert_eq!(std::fs::read(read.path).unwrap(), b"configured");
    let written = stack
        .write(
            Request::new(WriteRequest {
                address: request.clone(),
                body: Body::Bytes(b"updated".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(written.info.address, request);
    assert_eq!(
        std::fs::read(tmp.path().join("Data/x.txt")).unwrap(),
        b"updated"
    );
    if std::fs::canonicalize(tmp.path().join("Data")).unwrap()
        != std::fs::canonicalize(tmp.path().join("data")).unwrap()
    {
        assert_eq!(
            std::fs::read(tmp.path().join("data/x.txt")).unwrap(),
            b"outside"
        );
    }

    let info = stack
        .root_info_for(&exact_request, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(info.root, exact_root);
    assert!(!info.case_insensitive);
    let stat = stat_at(&stack, &exact_request).await.unwrap();
    assert_eq!(stat.address, exact_request);
    assert_eq!(stat.size, Some(5));
    assert_eq!(
        stack
            .root_info_for(&wrong_case, &Extensions::new(), None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute
    );
    assert_eq!(
        stat_at(&stack, &wrong_case).await.unwrap_err().code(),
        ErrorCode::NoRoute
    );

    #[cfg(not(windows))]
    {
        let control = routed_stack(vec![file_backend("default", &root, None)]).await;
        let info = control
            .root_info_for(&root, &Extensions::new(), None)
            .await
            .unwrap();
        assert!(!info.case_insensitive);
        assert_eq!(
            control
                .root_info_for(&request, &Extensions::new(), None)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::NoRoute
        );
        assert_eq!(
            stat_at(&control, &request).await.unwrap_err().code(),
            ErrorCode::NoRoute
        );
    }
}

#[cfg(windows)]
#[tokio::test]
async fn case_insensitive_roots_stack_defaults_to_folded_drive_matching() {
    use ovstorage::{Body, ReadOptions, ReadRequest, ReadResult, WriteOptions, WriteRequest};

    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let uppercase = root.join("x.txt").unwrap();
    let path = uppercase.path();
    assert!(path.as_bytes()[1].is_ascii_uppercase());
    assert_eq!(&path[2..3], ":");
    let mut lowercase = uppercase.clone();
    lowercase.set_path(&format!(
        "/{}{}",
        path[1..2].to_ascii_lowercase(),
        &path[2..]
    ));
    assert_ne!(lowercase, uppercase);
    let stack = routed_stack(vec![file_backend("files", &root, None)]).await;
    stack
        .write(
            Request::new(WriteRequest {
                address: uppercase,
                body: Body::Bytes(b"hello".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    let info = stack
        .root_info_for(&lowercase, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(info.root, root);
    assert!(info.case_insensitive);
    let stat = stat_at(&stack, &lowercase).await.unwrap();
    assert_eq!(stat.address, lowercase);
    assert_eq!(stat.size, Some(5));
    let read = stack
        .read(
            Request::new(ReadRequest {
                address: lowercase.clone(),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    let ReadResult::LocalDelegate(local) = read else {
        panic!("the file backend delegates whole-object reads to a local path");
    };
    let bytes = tokio::fs::read(&local.path).await.unwrap();
    assert_eq!(bytes, b"hello");
    assert_eq!(local.info.address, lowercase);
    assert_eq!(local.info.size, stat.size);
    assert_eq!(local.info.etag, stat.etag);
}
