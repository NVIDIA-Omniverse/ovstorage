// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The C host's credential authority. The authority and the auth substrate
//! are process-global, so this binary owns them; the auto-initialization case
//! runs in `credential_authority_auto_init`.

use std::ffi::{CString, c_char, c_int};

unsafe extern "C" {
    fn ovstorage_c_source_credential_authority_contract(auth_dir: *const c_char) -> c_int;
    fn ovstorage_c_source_realm_normalization_contract() -> c_int;
    fn ovstorage_c_source_root_services_realm_contract() -> c_int;
}

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_c_host_mints_one_authority_and_serves_tokens_and_watches() {
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "ovstorage-credential-authority-{}",
        std::process::id()
    )));
    std::fs::create_dir_all(&scratch.0).expect("create the auth directory");
    let auth_dir = CString::new(scratch.0.to_str().expect("UTF-8 temp path"))
        .expect("the temp path has no interior NUL");
    // SAFETY: the path stays live for the call; the contract owns every
    // Stack, watch, and callback it starts and returns after they quiesce.
    let status = unsafe { ovstorage_c_source_credential_authority_contract(auth_dir.as_ptr()) };
    assert_eq!(status, 0, "the C credential authority contract failed");
}

#[test]
fn the_c_host_normalizes_realms_like_the_rust_host() {
    // SAFETY: a pure function over static strings.
    let status = unsafe { ovstorage_c_source_realm_normalization_contract() };
    assert_eq!(
        status, 0,
        "C realm normalization diverged from the Rust host"
    );
}

#[test]
fn the_c_host_stamps_services_with_the_publishing_connections_realm() {
    // SAFETY: the C entry owns its native Layer and imported handle and
    // returns after every completion has fired.
    let status = unsafe { ovstorage_c_source_root_services_realm_contract() };
    assert_eq!(
        status, 0,
        "root services were not stamped from the publishing connection"
    );
}
