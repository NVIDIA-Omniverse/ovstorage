// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A substrate created without the authority, whether by an explicit
//! `init_auth_substrate` or a binding's default initialization, leaves no
//! authority to mint. This binary owns its process.

#[test]
fn an_earlier_registration_leaves_no_authority_to_mint() {
    let dir = tempfile::tempdir().unwrap();
    let auth_dir = dir.path().join("auth");
    ovstorage::ensure_auth_substrate_with_default(|| Ok(auth_dir.clone()))
        .expect("default initialization");
    assert!(
        !auth_dir.exists(),
        "registering the default auth substrate must not create the directory"
    );
    assert!(
        ovstorage::init_auth_substrate_with_authority(Some(&auth_dir))
            .expect("an existing substrate is not an error")
            .is_none(),
        "AlreadyInitialized: no authority after an earlier registration"
    );
    assert!(
        ovstorage::init_auth_substrate_with_authority(None)
            .unwrap()
            .is_none()
    );
    assert!(
        !auth_dir.exists(),
        "idempotent substrate checks must not create the directory"
    );
}
