// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

pub mod address;
#[cfg(any(test, feature = "binding-lifecycle"))]
#[doc(hidden)]
pub mod binding_lifecycle;
pub mod cancel;
pub mod connection;
pub mod consume_v2;
pub mod content_cache;
pub mod fallback_cache;
pub mod ffi;
mod ffi_runtime;
pub mod list_stream;
pub mod log_layer;
pub mod marshal;
#[cfg(feature = "content-cache-http")]
pub mod metadata_resolver;
pub mod metrics_recorder;
pub mod oauth_binding;
pub mod oauth_secret_store;
pub mod provider_error;
#[cfg(feature = "content-cache-http")]
pub mod redirect_chain;
pub mod routing;
#[doc(hidden)]
pub use ovstorage_layer::host_signals;
#[doc(hidden)]
pub mod runtime_thread;
pub mod service_discovery;
pub mod subscription;
pub mod thunks_v2;
pub mod token_events;
pub mod trace;
pub mod tracer;
mod types;
pub mod url_helpers;

pub use cancel::{CancelOnDrop, cancel_on_drop, race_cancel};
pub use list_stream::IncrementalListFold;
pub use ovstorage_plugin_macros::ovstorage_layer_plugin;
pub use routing::{RouteTable, attributed_root, fold_markers_and_infer_subdir_kinds, fresh_id};
pub use runtime_thread::is_runtime_thread;
// Binding-internal teardown helpers observe only the current linked image.
#[doc(hidden)]
pub use consume_v2::{ForeignTeardownPending, foreign_teardown_pending, wait_for_foreign_teardown};
// The cross-language live-handoff verbs are crate-root
// API; `ovstorage` re-exports them onward as its stable surface.
pub use thunks_v2::{
    LayerExportExt, debug_assert_no_live_exports, export_handle, import_handle, live_export_count,
};
#[cfg(feature = "test-codec")]
pub use thunks_v2::{import_handle_force_foreign, watch_bridge_threads_spawned_for_test};
pub use trace::RedactedUrl;
pub use types::*;
pub use url_helpers::{extract_pinned_value, reject_pinned_for_mutation};

pub mod redact {
    pub use ovstorage_layer::redact::*;
}

/// The scheme-fallback contract: the layer key a host grants, the marker a
/// backend stamps on its hidden scheme root, and the predicate the route
/// table's second tier reads. Plugins reach it here because they depend on
/// this crate, not on `ovstorage-layer`.
pub mod fallback {
    pub use ovstorage_layer::fallback::*;
}

/// The instance-metadata refusal every fallback-derived host and every
/// redirect destination passes through before a socket opens.
pub mod instance_metadata {
    pub use ovstorage_layer::instance_metadata::*;
}

/// Shared stack product identity and config-map delivery contract.
pub mod product_identity {
    pub use ovstorage_layer::product_identity::*;
}

// Migration aid: canonical home for these is `ffi::*`.
pub use ffi::PluginManifestV1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginManifest {
    pub abi_version: u32,
    pub name: String,
    pub version: String,
    /// Test fixture marker. Production hosts refuse to load
    /// `test_only = true` plugins unless `allow_test_plugins` is
    /// set; older plugins missing this field default to `false`
    /// via the `struct_size` forward-compatibility check.
    pub test_only: bool,
}
