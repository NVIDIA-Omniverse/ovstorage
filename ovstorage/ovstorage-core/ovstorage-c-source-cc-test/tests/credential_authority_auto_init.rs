// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A substrate that `ovstorage_load_plugin` auto-initialized leaves no
//! credential authority to mint. Its own binary, because the substrate is
//! process-global.

use std::ffi::{CString, c_char, c_int};

unsafe extern "C" {
    fn ovstorage_c_source_credential_authority_after_auto_init_contract(
        plugin_path: *const c_char,
    ) -> c_int;
}

#[test]
fn auto_initialization_leaves_no_authority_to_mint() {
    let auth_dir = std::env::temp_dir().join(format!(
        "ovstorage-credential-authority-auto-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&auth_dir).expect("create the auth directory");
    // SAFETY: this binary has one test, so nothing reads the environment
    // concurrently; auto-initialization resolves its directory from it.
    unsafe { std::env::set_var("OVSTORAGE_AUTH_DIR", &auth_dir) };
    let fixture = CString::new(env!("OVSTORAGE_C_SOURCE_PLUGIN_LOG_FIXTURE"))
        .expect("the generated plugin fixture path has no interior NUL");
    // SAFETY: the path stays live for the call; the contract releases the
    // plugin it loads before returning.
    let status = unsafe {
        ovstorage_c_source_credential_authority_after_auto_init_contract(fixture.as_ptr())
    };
    let _ = std::fs::remove_dir_all(&auth_dir);
    assert_eq!(status, 0, "the auto-initialization contract failed");
}
