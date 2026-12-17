// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Keep this integration test binary push-only. The watch bridge counter is
//! process-global, so a concurrent pull watch would change the measurement.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use ovstorage_cache::metadata::{MetadataCache, MetadataCacheConfig};
use ovstorage_cache::{Cache, CacheConfig};
use ovstorage_layer::{
    CancellationToken, ChangeEvent, ChangeKind, ChangeStream, Layer, LayerConfig, LayerHandle,
    LayerKindDescriptor, LayerType, Request, Result, Url, WatchDirectoryRequest, WrapperFactory,
};
use ovstorage_plugin::{
    export_handle, import_handle_force_foreign, watch_bridge_threads_spawned_for_test,
};
use ovstorage_plugin_cache::{ByteCacheWrapperFactory, MetadataCacheWrapperFactory};
use tokio::time::timeout;

fn created_event() -> ChangeEvent {
    ChangeEvent::Object {
        address: Url::parse("test://root/a.bin").unwrap(),
        kind: ChangeKind::Created,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        at: UNIX_EPOCH,
    }
}

struct PushLayer;

#[async_trait]
impl Layer for PushLayer {
    fn name(&self) -> &str {
        "push"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "test".into(),
            layer_type: LayerType::Backend,
            display_name: self.name().into(),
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

    async fn watch_directory(
        &self,
        _request: Request<WatchDirectoryRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let events = stream::iter([Ok(created_event()), Ok(ChangeEvent::Lapsed { since: None })]);
        Ok(ChangeStream::from_stream(events.chain(stream::pending())))
    }
}

fn force_foreign(layer: LayerHandle) -> LayerHandle {
    let handle = export_handle(layer);
    // SAFETY: the export transfers one live reference to this import.
    unsafe { import_handle_force_foreign(handle) }.expect("import exported layer")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_cache_stack_delivers_push_events_without_bridge_threads() {
    let config = LayerConfig::new();
    let metadata = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let metadata_layer = MetadataCacheWrapperFactory::with_cache(metadata)
        .create_wrapper(
            "metadata-cache",
            &config,
            force_foreign(Arc::new(PushLayer)),
            None,
        )
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::open(CacheConfig::new(dir.path())).unwrap());
    let byte_layer = ByteCacheWrapperFactory::with_cache(cache)
        .create_wrapper("byte-cache", &config, force_foreign(metadata_layer), None)
        .await
        .unwrap();
    let stack = force_foreign(byte_layer);

    let cancel = CancellationToken::new();
    let request = Request::new(WatchDirectoryRequest {
        prefix: Url::parse("test://root/").unwrap(),
        options: Default::default(),
    });
    let wait = Duration::from_secs(5);
    let before = watch_bridge_threads_spawned_for_test();
    let watch = timeout(wait, stack.watch_directory(request, Some(cancel.clone())))
        .await
        .expect("timed out opening watch")
        .unwrap();
    assert!(watch.is_push());
    let mut events = watch.into_stream();
    for expected in [created_event(), ChangeEvent::Lapsed { since: None }] {
        let event = timeout(wait, events.try_next())
            .await
            .expect("timed out receiving watch event")
            .unwrap();
        assert_eq!(event, Some(expected));
    }
    assert_eq!(watch_bridge_threads_spawned_for_test(), before);
    cancel.cancel();
    drop(events);
}
