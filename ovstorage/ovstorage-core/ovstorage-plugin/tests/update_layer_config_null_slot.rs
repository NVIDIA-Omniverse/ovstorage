// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Allocation accounting for the NULL `update_layer_config` slot.
//!
//! An older producer's `LayerVTableV1` leaves `update_layer_config` NULL, and
//! `ForeignVtableLayer` declines with `Unsupported` without calling across the
//! ABI. The request it marshalled is then still its own: `target`, `key` and a
//! String/Toml `value` are ABI-heap buffers that only `Str` / `ConfigValue`
//! drop glue releases, and the extensions bag is released by hand.
//!
//! The test counts live ABI-heap bytes across the declined call, so a change
//! that forgets the request (a `mem::forget`, a `ManuallyDrop`, or a release
//! that skips a field) fails here instead of leaking one request per call.
//!
//! `abi_live_bytes` is one counter per binary, so this lives in its own test
//! binary with a single test: nothing else allocates ABI buffers in the window.

use std::sync::Arc;

use ovstorage_plugin::consume_v2::ForeignVtableLayer;
use ovstorage_plugin::ffi;
use ovstorage_plugin::ffi::abi_alloc::abi_live_bytes;
use ovstorage_plugin::*;

struct NeverUpdated;

#[async_trait::async_trait]
impl Layer for NeverUpdated {
    fn name(&self) -> &str {
        "config-owner"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "config-owner".to_string(),
            layer_type: LayerType::Backend,
            display_name: "config-owner test layer".to_string(),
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

    async fn update_layer_config(
        &self,
        _request: Request<LayerConfigUpdateRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        panic!("a NULL slot must not reach the producer");
    }
}

#[tokio::test]
async fn a_null_slot_declines_and_releases_the_request() {
    let handle = thunks_v2::export_handle(Arc::new(NeverUpdated));
    let state = handle.state;
    std::mem::forget(handle);
    let mut vtable = unsafe { std::ptr::read(std::ptr::addr_of!(thunks_v2::LAYER_VTABLE)) };
    vtable.update_layer_config = None;
    let layer = ForeignVtableLayer::from_handle(
        ffi::LayerHandle {
            state,
            vtable: Box::leak(Box::new(vtable)),
        },
        None,
    )
    .expect("import a foreign layer without update_layer_config");

    for value in [
        ConfigValue::String("50".into()),
        ConfigValue::Toml("[retry]\nmax_delay_ms = 50\n".into()),
        ConfigValue::Int(50),
    ] {
        let request = Request::new(LayerConfigUpdateRequest {
            target: "config-owner".to_string(),
            key: "max_delay_ms".to_string(),
            value,
        });
        let before = abi_live_bytes();
        let error = layer
            .update_layer_config(request, None)
            .await
            .expect_err("a NULL slot declines");
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert_eq!(
            abi_live_bytes(),
            before,
            "the declined request's target, key and value must be released",
        );
    }
}
