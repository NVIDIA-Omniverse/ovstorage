// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A write's checkpoint message reaches a loaded plugin from the pure-C host and
//! from both C++ wrappers. The `ovstorage-plugin-test-abi` backend keeps the
//! message as `x_ov_message` user metadata, which each driver reads back with a
//! full-metadata stat.

mod support;

use std::ffi::{CString, c_char, c_int};

use support::{locate_test_plugin_so, require_env};

unsafe extern "C" {
    fn ovstorage_c_source_checkpoint_message_c(plugin_path: *const c_char) -> c_int;
    fn ovstorage_c_source_checkpoint_message_cxx17(plugin_path: *const c_char) -> c_int;
}

#[cfg(ovstorage_cpp20)]
unsafe extern "C" {
    fn ovstorage_c_source_checkpoint_message_cpp20(plugin_path: *const c_char) -> c_int;
}

fn test_plugin() -> Option<CString> {
    let plugin = locate_test_plugin_so(
        "ovstorage-plugin-test-abi",
        "ovstorage_plugin_test_abi",
        require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS"),
    )?;
    Some(
        CString::new(plugin.to_string_lossy().into_owned())
            .expect("plugin path has no interior NUL"),
    )
}

#[test]
fn c_write_carries_the_checkpoint_message_to_the_plugin() {
    let Some(plugin) = test_plugin() else {
        return;
    };
    // SAFETY: the path stays live for the call. The C entry owns its plugin,
    // registry, Stack, and latch, and returns after every callback has fired.
    let status = unsafe { ovstorage_c_source_checkpoint_message_c(plugin.as_ptr()) };
    assert_eq!(status, 0, "the pure-C checkpoint_message contract failed");
}

#[test]
fn cxx17_write_carries_the_checkpoint_message_to_the_plugin() {
    let Some(plugin) = test_plugin() else {
        return;
    };
    // SAFETY: as above; the C++17 wrapper's blocking calls return only after
    // their completions fire.
    let status = unsafe { ovstorage_c_source_checkpoint_message_cxx17(plugin.as_ptr()) };
    assert_eq!(status, 0, "the C++17 checkpoint_message contract failed");
}

#[cfg(ovstorage_cpp20)]
#[test]
fn cpp20_write_carries_the_checkpoint_message_to_the_plugin() {
    let Some(plugin) = test_plugin() else {
        return;
    };
    // SAFETY: as above; every task is driven to completion with `sync_wait`.
    let status = unsafe { ovstorage_c_source_checkpoint_message_cpp20(plugin.as_ptr()) };
    assert_eq!(status, 0, "the C++20 checkpoint_message contract failed");
}
