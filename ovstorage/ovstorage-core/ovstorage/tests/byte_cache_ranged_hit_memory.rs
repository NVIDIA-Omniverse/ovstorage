// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Peak heap held by a ranged `byte_cache` hit on a cached full object.
//!
//! Count allocations on every thread, including Tokio's blocking pool, so a
//! whole-blob read followed by slicing cannot hide outside the test thread.
//! Keep exactly one test in this binary to isolate the process-wide peak.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use async_trait::async_trait;
use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage::layers::BYTE_CACHE_KIND;
use ovstorage::{
    BackendFactory, ByteRange, CancellationToken, ChecksumSet, ConfigValue, EtagStrength, Layer,
    LayerConfig, LayerHandle, LayerKindDescriptor, LayerSpec, LayerType, ObjectInfo, ObjectKind,
    ReadOptions, ReadRequest, ReadResult, Request, Result, Stack, StatRequest, Url,
};
use ovstorage_plugin_cache::ByteCacheWrapperFactory;

/// Large enough that a whole-blob read dwarfs any per-hit bookkeeping.
const OBJECT_BYTES: usize = 32 << 20;
/// Well below the object: room for the stack's request plumbing and the
/// cache's SQLite work.
const HIT_BOUND_BYTES: isize = 2 << 20;
const ADDRESS: &str = "file:///large.bin";
const BACKEND_KIND: &str = "large_object";

// Static atomics need no allocation or thread-local initialization inside the
// allocator, and remain available during thread teardown.
static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);
static PEAK_BYTES: AtomicIsize = AtomicIsize::new(0);

fn account(delta: isize) {
    let now = LIVE_BYTES.fetch_add(delta, Ordering::SeqCst) + delta;
    PEAK_BYTES.fetch_max(now, Ordering::SeqCst);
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
    let baseline = LIVE_BYTES.load(Ordering::SeqCst);
    PEAK_BYTES.store(baseline, Ordering::SeqCst);
    baseline
}

fn peak_since(baseline: isize) -> isize {
    PEAK_BYTES.load(Ordering::SeqCst) - baseline
}

/// A backend serving one large object under a strong etag.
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
async fn a_ranged_hit_reads_only_the_window_into_memory() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = Arc::new(LargeObject {
        body: (0..OBJECT_BYTES).map(|i| (i % 251) as u8).collect(),
        reads: AtomicUsize::new(0),
    });
    let stack = byte_cache_stack(tmp.path(), backend.clone()).await;
    drop(stack.read(read_request(), None).await.unwrap());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1, "setup: the fill");

    let start = 1 << 20;
    let end = start + 63;
    let options = ReadOptions {
        range: Some(ByteRange {
            start: start as u64,
            end_inclusive: Some(end as u64),
        }),
        max_bytes: Some(64),
        ..ReadOptions::default()
    };

    let baseline = start_peak();
    let (bytes, info) = stack
        .read_bytes(Url::parse(ADDRESS).unwrap(), options, None)
        .await
        .unwrap();
    let peak = peak_since(baseline);
    assert_eq!(bytes.len(), 64);
    assert_eq!(bytes, backend.body[start..=end]);
    assert_eq!(info.size, Some(OBJECT_BYTES as u64));
    assert!(
        peak < HIT_BOUND_BYTES,
        "a buffered ranged hit on a {OBJECT_BYTES}-byte object held {peak} bytes of heap"
    );
    drop(bytes);

    for (name, range) in [
        (
            "closed window",
            ByteRange {
                start: start as u64,
                end_inclusive: Some(end as u64),
            },
        ),
        (
            "open-ended full object",
            ByteRange {
                start: 0,
                end_inclusive: None,
            },
        ),
        (
            "open-ended suffix",
            ByteRange {
                start: start as u64,
                end_inclusive: None,
            },
        ),
        (
            "end clamped to EOF",
            ByteRange {
                start: 0,
                end_inclusive: Some(u64::MAX),
            },
        ),
    ] {
        let first = range.start as usize;
        let last = range
            .end_inclusive
            .unwrap_or(OBJECT_BYTES as u64 - 1)
            .min(OBJECT_BYTES as u64 - 1) as usize;
        let options = ReadOptions {
            range: Some(range),
            ..ReadOptions::default()
        };
        let baseline = start_peak();
        let (mut stream, info) = stack
            .read_stream(Url::parse(ADDRESS).unwrap(), options, None)
            .await
            .unwrap();
        assert_eq!(info.size, Some(OBJECT_BYTES as u64), "{name}");
        let mut offset = first;
        // Consume incrementally: collecting would measure the caller's buffer
        // instead of the cache's streaming heap, including blocking workers.
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            assert!(offset + chunk.len() <= last + 1, "{name}");
            assert_eq!(
                chunk.as_ref(),
                &backend.body[offset..offset + chunk.len()],
                "{name}"
            );
            offset += chunk.len();
        }
        let peak = peak_since(baseline);
        assert_eq!(offset, last + 1, "{name}");
        assert!(
            peak < HIT_BOUND_BYTES,
            "{name}: a streamed ranged hit on a {OBJECT_BYTES}-byte object held {peak} bytes of heap"
        );
    }
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        1,
        "every range was a hit"
    );
}
