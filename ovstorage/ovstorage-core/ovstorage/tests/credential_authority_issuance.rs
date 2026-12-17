// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The credential authority is minted at most once per process, and only by
//! the call that creates the auth substrate. This binary owns its process, so
//! the first call here is the first in the process.

#[test]
fn the_authority_is_minted_once_and_never_from_the_idempotent_path() {
    let dir = tempfile::tempdir().unwrap();
    let auth_dir = dir.path().join("auth");
    let authority = ovstorage::init_auth_substrate_with_authority(Some(&auth_dir))
        .expect("create the substrate");
    assert!(authority.is_some(), "the creating call mints the authority");
    assert!(
        !auth_dir.exists(),
        "creating the substrate lazily must not touch the auth directory"
    );

    // Every later call finds the substrate and mints nothing.
    assert!(
        ovstorage::init_auth_substrate_with_authority(Some(&auth_dir))
            .unwrap()
            .is_none()
    );
    assert!(
        ovstorage::init_auth_substrate_with_authority(None)
            .unwrap()
            .is_none()
    );
    // The idempotent path still succeeds and still mints nothing.
    ovstorage::init_auth_substrate(Some(&auth_dir)).expect("idempotent re-init");
    assert!(
        ovstorage::init_auth_substrate_with_authority(Some(&auth_dir))
            .unwrap()
            .is_none()
    );
    assert!(
        !auth_dir.exists(),
        "idempotent re-init must not create the auth directory"
    );
}
