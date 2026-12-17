// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Self-test for the plugin staging in `tests/support/`: the staged set covers
//! the layer graphs the CLI tests declare, and a kind it lacks fails the test
//! process with that kind named instead of reaching the CLI child.

use crate::support;

use std::path::PathBuf;

use ovstorage::StackConfig;

/// The wrapper chain over a `router(file, http)` that the Windows http smoke
/// test runs: every public wrapper kind plus a plugin backend.
const WRAPPED_HTTP_STACK: &str = r#"[ovstorage]
root = "alias"

[ovstorage.layers.alias]
inner = "copy_rename_fallback"

[ovstorage.layers.copy_rename_fallback]
inner = "redirect_follower"

[ovstorage.layers.redirect_follower]
inner = "retry"

[ovstorage.layers.retry]
inner = "router"

[ovstorage.layers.router]
children = ["file", "http"]

[ovstorage.layers.file]

[ovstorage.layers.http]
"#;

fn write_config(dir: &tempfile::TempDir, body: &str) -> PathBuf {
    let path = dir.path().join("ovstorage.toml");
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn the_staged_set_provides_the_wrapped_http_stack() {
    let tmp = tempfile::tempdir().unwrap();
    let config = write_config(&tmp, WRAPPED_HTTP_STACK);
    assert_eq!(
        support::plugin_dir_for(&config),
        support::staged_plugin_dir()
    );
}

#[test]
fn the_staged_set_provides_the_shipped_cli_config() {
    let cfg = StackConfig::from_toml_str(include_str!("../../ovstorage-cli.toml")).unwrap();
    assert!(!cfg.layers.is_empty());
    assert_eq!(support::unstaged_layer_kinds(&cfg), Vec::<String>::new());
}

#[test]
fn a_kind_the_staged_set_lacks_is_named() {
    let cfg = StackConfig::from_toml_str(
        r#"[ovstorage]
root = "alias"

[ovstorage.layers.alias]
inner = "not_a_staged_kind"

[ovstorage.layers.not_a_staged_kind]
"#,
    )
    .unwrap();
    assert_eq!(support::unstaged_layer_kinds(&cfg), ["not_a_staged_kind"]);
}

#[test]
#[should_panic(expected = "declares layer kinds [\"not_a_staged_kind\"]")]
fn plugin_dir_for_refuses_a_config_the_staged_set_cannot_build() {
    let tmp = tempfile::tempdir().unwrap();
    let config = write_config(
        &tmp,
        r#"[ovstorage]
root = "not_a_staged_kind"

[ovstorage.layers.not_a_staged_kind]
"#,
    );
    support::plugin_dir_for(&config);
}
