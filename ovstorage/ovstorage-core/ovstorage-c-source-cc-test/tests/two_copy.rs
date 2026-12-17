// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

mod support;

use std::ffi::{CString, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use support::{locate_test_plugin_so, require_env};

unsafe extern "C" {
    fn ovstorage_c_source_two_copy_contract(
        runtime_so: *const c_char,
        rust_plugin: *const c_char,
        wrapper_fixture: *const c_char,
        scratch_dir: *const c_char,
    ) -> c_int;
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time is after the Unix epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("ovstorage-two-copy-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).expect("create two-copy scratch directory");
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("failed to remove {}: {error}", self.0.display());
        }
    }
}

#[test]
fn separately_compiled_c_runtimes_obey_the_two_copy_contract() {
    let (runtime, fixture) = match (
        env!("OVSTORAGE_C_SOURCE_TWO_COPY_STATUS"),
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_RUNTIME"),
        option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_WRAPPER_FIXTURE"),
    ) {
        ("built", Some(runtime), Some(fixture)) => (runtime, fixture),
        ("built", _, _) => panic!("built two-copy harness is missing artifact paths"),
        ("skipped", _, _) => {
            eprintln!("skipping two-copy harness: cross build");
            return;
        }
        (status, _, _) => panic!("two-copy harness build failed: {status}"),
    };
    let runtime = CString::new(runtime).expect("runtime path has no interior NUL");
    let fixture = CString::new(fixture).expect("wrapper fixture path has no interior NUL");
    let plugin = locate_test_plugin_so(
        "ovstorage-plugin-test-abi",
        "ovstorage_plugin_test_abi",
        require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS"),
    )
    .map(|path| {
        CString::new(path.as_os_str().as_bytes()).expect("plugin path has no interior NUL")
    });
    let scratch = ScratchDir::new();
    let scratch_path =
        CString::new(scratch.0.as_os_str().as_bytes()).expect("scratch path has no interior NUL");
    // SAFETY: all paths stay live through the call; NULL selects the driver's
    // optional-plugin path. This binary isolates copy A's process-wide log sink
    // and authentication pin from other integration tests.
    let status = unsafe {
        ovstorage_c_source_two_copy_contract(
            runtime.as_ptr(),
            plugin
                .as_ref()
                .map_or(std::ptr::null(), |path| path.as_ptr()),
            fixture.as_ptr(),
            scratch_path.as_ptr(),
        )
    };
    assert_eq!(
        status, 0,
        "two-copy contract failed with scenario code {status} (bits: callbacks=1, lock=2, lifetime=4, setup=8)"
    );
}
