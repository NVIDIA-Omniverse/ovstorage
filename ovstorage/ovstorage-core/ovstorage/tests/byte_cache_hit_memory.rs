// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Peak heap held by a `byte_cache` hit that hands back a local file.
//!
//! A streaming `read` hit and a `materialize` hit both answer with the leased
//! CAS path, so the hit itself must cost memory bounded by its bookkeeping,
//! not by the object: concurrent hits on large objects would otherwise each
//! hold a whole copy that the caller never sees.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use ovstorage::layers::BYTE_CACHE_KIND;
use ovstorage::{
    BackendFactory, CancellationToken, ChecksumSet, ConfigValue, EtagStrength, Layer, LayerConfig,
    LayerHandle, LayerKindDescriptor, LayerSpec, LayerType, ObjectInfo, ObjectKind, ReadOptions,
    ReadRequest, ReadResult, Request, Result, Stack, StatRequest, Url,
};
use ovstorage_plugin_cache::ByteCacheWrapperFactory;

/// Large enough that a whole-blob read dwarfs any per-hit bookkeeping.
const OBJECT_BYTES: usize = 32 << 20;
/// Well below the object: room for the stack's request plumbing and the
/// cache's SQLite work.
const HIT_BOUND_BYTES: isize = 2 << 20;
const ADDRESS: &str = "file:///large.bin";
const BACKEND_KIND: &str = "large_object";

thread_local! {
    /// Live and peak bytes for THIS thread only. The harness runs tests
    /// concurrently; the stack runs on the test's current-thread runtime, and
    /// the cache's hit lookup is synchronous on that thread. `const` init keeps
    /// the TLS slot from allocating on first touch, which would re-enter the
    /// allocator.
    static LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
    static PEAK_BYTES: Cell<isize> = const { Cell::new(0) };
}

/// `try_with` rather than `with`: during thread teardown the TLS slot may
/// already be destroyed, and panicking inside the global allocator would abort.
fn account(delta: isize) {
    let _ = LIVE_BYTES.try_with(|live| {
        let now = live.get() + delta;
        live.set(now);
        let _ = PEAK_BYTES.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

struct Accounting;

// SAFETY: every method forwards to `System` unchanged; the counters are the
// only added behaviour and touch no allocator state.
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        account(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        account(new_size as isize - layout.size() as isize);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Accounting = Accounting;

/// Reset the peak to the current live total and return that baseline.
fn start_peak() -> isize {
    let baseline = LIVE_BYTES.with(Cell::get);
    PEAK_BYTES.with(|peak| peak.set(baseline));
    baseline
}

fn peak_since(baseline: isize) -> isize {
    PEAK_BYTES.with(Cell::get) - baseline
}

/// A backend serving one large object under a strong etag. It has no
/// `materialize`, so only a cache hit can answer one.
struct LargeObject {
    body: Vec<u8>,
    reads: AtomicUsize,
}

impl LargeObject {
    fn info(&self, address: Url) -> ObjectInfo {
        ObjectInfo {
            etag_strength: EtagStrength::Strong,
            address,
            kind: ObjectKind::File,
            etag: Some("v1".into()),
            version: None,
            size: Some(self.body.len() as u64),
            mtime: None,
            checksums: ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }
}

fn backend_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        display_name: BACKEND_KIND.into(),
        kind: BACKEND_KIND.into(),
        layer_type: LayerType::Backend,
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: false,
        auth_capable: false,
        supports_user_metadata: true,
    }
}

#[async_trait]
impl Layer for LargeObject {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        backend_descriptor()
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        Ok(self.info(request.input.address))
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(ReadResult::Bytes {
            bytes: self.body.clone(),
            info: self.info(request.input.address),
        })
    }
}

struct SharedBackend(LayerHandle);

#[async_trait]
impl BackendFactory for SharedBackend {
    fn descriptor(&self) -> LayerKindDescriptor {
        backend_descriptor()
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

async fn byte_cache_stack(dir: &std::path::Path, backend: LayerHandle) -> Stack {
    let mut config = LayerConfig::new();
    std::fs::create_dir_all(dir.join("cache")).unwrap();
    config.insert(
        "cache_root".to_string(),
        ConfigValue::String(dir.join("cache").to_string_lossy().into_owned()),
    );
    let mut wrapper = LayerSpec::wrapper("cache", BYTE_CACHE_KIND, "backend");
    wrapper.config = config;
    Stack::builder("cache")
        .wrapper_factory(Arc::new(ByteCacheWrapperFactory::default()))
        .backend_factory(Arc::new(SharedBackend(backend)))
        .layer(wrapper)
        .layer(LayerSpec::backend("backend", BACKEND_KIND))
        .build()
        .await
        .unwrap()
}

fn read_request() -> Request<ReadRequest> {
    Request::new(ReadRequest {
        address: Url::parse(ADDRESS).unwrap(),
        options: ReadOptions::default(),
    })
}

#[tokio::test]
async fn streaming_and_local_file_hits_do_not_read_the_blob_into_memory() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("cache");
    let backend = Arc::new(LargeObject {
        body: (0..OBJECT_BYTES).map(|i| (i % 251) as u8).collect(),
        reads: AtomicUsize::new(0),
    });
    let stack = byte_cache_stack(tmp.path(), backend.clone()).await;
    drop(stack.read(read_request(), None).await.unwrap());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1, "setup: the fill");

    let baseline = start_peak();
    let hit = stack.read(read_request(), None).await.unwrap();
    let peak = peak_since(baseline);
    let ReadResult::LocalDelegate(local) = &hit else {
        panic!("a streaming hit hands back the leased CAS file");
    };
    assert!(
        local.path.starts_with(&cache_root),
        "the hit is the cache's"
    );
    assert_eq!(
        std::fs::metadata(&local.path).unwrap().len(),
        OBJECT_BYTES as u64
    );
    assert!(
        peak < HIT_BOUND_BYTES,
        "a streaming hit on a {OBJECT_BYTES}-byte object held {peak} bytes of heap"
    );
    drop(hit);

    let baseline = start_peak();
    let local = stack.materialize(read_request(), None).await.unwrap();
    let peak = peak_since(baseline);
    assert!(
        local.path.starts_with(&cache_root),
        "the hit is the cache's"
    );
    assert_eq!(
        std::fs::metadata(&local.path).unwrap().len(),
        OBJECT_BYTES as u64
    );
    assert!(
        peak < HIT_BOUND_BYTES,
        "a local-file hit on a {OBJECT_BYTES}-byte object held {peak} bytes of heap"
    );
    drop(local);

    assert_eq!(backend.reads.load(Ordering::SeqCst), 1, "both were hits");
}
