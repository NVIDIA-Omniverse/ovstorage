// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The C host's Stack builder refuses a wrapper or router layer key its kind
//! does not declare. The driver loads the shipped core, cache and HTTP plugins
//! and declares each stack as TOML, so a misspelled `metadata_cache`, `alias`,
//! `redirect_follower` or `copy_rename_fallback` key is refused by name where
//! it used to build a layer that kept its default.

mod support;

use std::ffi::{CString, c_char, c_int};

use support::{locate_test_plugin_so, require_env};

unsafe extern "C" {
    fn ovstorage_c_source_layer_config_keys_contract(
        core_plugin: *const c_char,
        cache_plugin: *const c_char,
        http_plugin: *const c_char,
    ) -> c_int;
}

fn plugin(package: &str, stem: &str) -> Option<CString> {
    let path = locate_test_plugin_so(package, stem, require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS"))?;
    Some(
        CString::new(path.to_string_lossy().into_owned()).expect("plugin path has no interior NUL"),
    )
}

#[test]
fn c_builder_refuses_an_undeclared_wrapper_or_router_key_by_name() {
    let Some(core) = plugin("ovstorage-plugin-core-abi", "ovstorage_plugin_core") else {
        return;
    };
    let Some(cache) = plugin("ovstorage-plugin-cache-abi", "ovstorage_plugin_cache") else {
        return;
    };
    let Some(http) = plugin("ovstorage-plugin-http-abi", "ovstorage_plugin_http") else {
        return;
    };
    // SAFETY: the paths stay live for the call. The C entry owns its plugins,
    // registry and Stacks, and destroys every Stack it builds before it
    // returns.
    let status = unsafe {
        ovstorage_c_source_layer_config_keys_contract(core.as_ptr(), cache.as_ptr(), http.as_ptr())
    };
    assert_eq!(status, 0, "the C host layer config key contract failed");
}
