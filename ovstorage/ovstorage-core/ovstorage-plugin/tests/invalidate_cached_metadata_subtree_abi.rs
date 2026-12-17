// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The `invalidate_cached_metadata_subtree` thunk↔proxy round trip.
//!
//! The cache-maintenance hook crosses the plugin boundary through its named
//! terminal vtable slot: the consumer's `ForeignVtableLayer` marshals the
//! prefix as a borrowed ABI string, the producer's thunk canonicalizes it and
//! drives the wrapped `Arc<dyn Layer>`. This exercises that crossing over the
//! real `LAYER_VTABLE` — the prefix must arrive canonicalized at the producer
//! layer — and the failure side: a producer error return is decoded and
//! logged by the proxy, and both the error and the marshalled prefix are
//! released rather than leaked.
//!
//! `abi_live_bytes` is one counter per binary, so this lives in its own test
//! binary with a single test: nothing else allocates ABI buffers in the window.

use std::sync::{Arc, Mutex};

use ovstorage_plugin::consume_v2::ForeignVtableLayer;
use ovstorage_plugin::ffi;
use ovstorage_plugin::ffi::abi_alloc::{abi_box, abi_live_bytes};
use ovstorage_plugin::marshal;
use ovstorage_plugin::*;

#[derive(Default)]
struct SweepProbe {
    sweeps: Mutex<Vec<Url>>,
}

#[async_trait::async_trait]
impl Layer for SweepProbe {
    fn name(&self) -> &str {
        "sweep-probe"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "sweep-probe".to_string(),
            layer_type: LayerType::Backend,
            display_name: "sweep-probe test layer".to_string(),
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

    fn invalidate_cached_metadata_subtree(&self, prefix: &Url) {
        self.sweeps.lock().unwrap().push(prefix.clone());
    }
}

/// A producer slot that fails every sweep with an owned ABI error, standing in
/// for a foreign layer whose invalidation broke. The proxy owns the returned
/// error and must release it.
unsafe extern "C" fn failing_invalidate(
    _state: *mut core::ffi::c_void,
    prefix: *const ffi::Str,
) -> *mut ffi::Error {
    assert!(!prefix.is_null(), "the proxy always passes a prefix");
    abi_box(marshal::error::to_ffi(&Error::new(
        ErrorCode::Internal,
        "sweep failed",
    )))
}

#[test]
fn the_sweep_crosses_the_abi_and_a_producer_error_is_contained() {
    // Round trip over the real vtable: the raw spelling has an uppercase host
    // and a doubled separator, both of which the producer thunk's
    // canonicalization resolves before the probe layer sees the prefix.
    let probe = Arc::new(SweepProbe::default());
    let handle = thunks_v2::export_handle(Arc::clone(&probe) as Arc<dyn Layer>);
    let layer =
        ForeignVtableLayer::from_handle(handle, None).expect("import the probe as a foreign layer");
    layer.invalidate_cached_metadata_subtree(
        &Url::parse("s3://CacheHost/data//nested/leaf").unwrap(),
    );
    assert_eq!(
        probe.sweeps.lock().unwrap().as_slice(),
        &[Url::parse("s3://cachehost/data/nested/leaf").unwrap()],
        "the prefix must arrive canonicalized at the wrapped layer",
    );

    // Producer failure: the proxy decodes and logs the error instead of
    // surfacing or leaking it, and the marshalled prefix is released too, so
    // the ABI heap is level across the call.
    let handle = thunks_v2::export_handle(Arc::new(SweepProbe::default()) as Arc<dyn Layer>);
    let state = handle.state;
    std::mem::forget(handle);
    let mut vtable = unsafe { std::ptr::read(std::ptr::addr_of!(thunks_v2::LAYER_VTABLE)) };
    vtable.invalidate_cached_metadata_subtree = failing_invalidate;
    let failing = ForeignVtableLayer::from_handle(
        ffi::LayerHandle {
            state,
            vtable: Box::leak(Box::new(vtable)),
        },
        None,
    )
    .expect("import a foreign layer whose sweeps fail");
    let before = abi_live_bytes();
    failing.invalidate_cached_metadata_subtree(&Url::parse("s3://cachehost/data").unwrap());
    assert_eq!(
        abi_live_bytes(),
        before,
        "the producer's error and the marshalled prefix must be released",
    );
}
