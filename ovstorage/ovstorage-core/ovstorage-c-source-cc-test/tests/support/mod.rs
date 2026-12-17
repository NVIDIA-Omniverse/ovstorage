// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/// An `OVSTORAGE_REQUIRE_*` switch is on only when set to exactly `1`.
///
/// Presence alone would make `...=0` turn the requirement ON, which is the
/// opposite of what anyone typing it means. `1` is the spelling the Makefile,
/// the workflows and the Python gates all use.
pub fn require_env(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

/// Locate a workspace test-plugin cdylib next to this test binary's target
/// profile dir, building it on demand (`cargo build --lib`) if the artifact is
/// missing — `cargo test -p ovstorage-c-source-cc-test` does not build the
/// workspace's plugin cdylibs. Returns `None` (a skip) when still absent and
/// `require` is false; panics when `require` is set.
///
/// Naming follows each target's cdylib convention: `lib*.so` / `lib*.dylib` on
/// Unix, bare `*.dll` on Windows (MSVC does not prefix `lib`).
pub fn locate_test_plugin_so(
    package: &str,
    stem: &str,
    require: bool,
) -> Option<std::path::PathBuf> {
    let filename = if cfg!(target_os = "macos") {
        format!("lib{stem}.dylib")
    } else if cfg!(windows) {
        format!("{stem}.dll")
    } else {
        format!("lib{stem}.so")
    };
    let Some(profile_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()))
    else {
        assert!(!require, "cannot resolve the target profile dir");
        eprintln!("skipping: cannot resolve the target profile dir");
        return None;
    };
    let path = profile_dir.join(&filename);
    if path.exists() {
        return Some(path);
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = std::process::Command::new(&cargo);
    cmd.args(["build", "--lib", "--quiet", "--package", package]);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    match cmd.status() {
        Ok(status) if status.success() && path.exists() => Some(path),
        other => {
            assert!(
                !require,
                "test plugin `{package}` unavailable at {} (cargo build result: {other:?}) but \
                 OVSTORAGE_REQUIRE_TEST_PLUGINS is set",
                path.display(),
            );
            eprintln!(
                "skipping: test plugin `{package}` not built at {} (cargo build result: {other:?})",
                path.display()
            );
            None
        }
    }
}
