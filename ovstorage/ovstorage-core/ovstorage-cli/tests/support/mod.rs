// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The plugin directory a CLI integration test points `OVSTORAGE_PLUGIN_DIR` at
//! when its config needs plugin-provided layer kinds.
//!
//! There is one: the set `make build-test-plugins` stages under
//! `target/test-plugins`, on every platform. Tests whose config needs only the
//! built-in `file` kind, or that exercise a missing plugin, point it at an empty
//! directory instead. A test does not assemble its own directory out of
//! hand-picked libraries, because a hand-picked list drifts
//! from the layer graph its config declares, and the CLI child then fails with
//! an error about the stack rather than about the fixture. [`plugin_dir_for`]
//! checks the staged set against the config the test hands the CLI, so a gap
//! fails in the test process and names the missing kind.

// Each test binary compiles this module and uses a subset of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ovstorage::{LoadedLayerFactory, StackConfig};

/// `target/test-plugins`, the plugin set `make build-test-plugins` stages.
pub fn staged_plugin_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-plugins");
    assert!(
        dir.is_dir(),
        "{} does not exist; run `make build-test-plugins` before this test",
        dir.display()
    );
    dir
}

/// The layer factories the staged plugin set provides, loaded in this process
/// once per test binary with the policy the CLI applies (test-only plugins
/// refused).
pub fn staged_factories() -> &'static [LoadedLayerFactory] {
    static FACTORIES: OnceLock<Vec<LoadedLayerFactory>> = OnceLock::new();
    FACTORIES.get_or_init(|| {
        // Plugin loading needs the auth substrate. Pin it under the cargo test
        // scratch dir so loading never touches the per-user auth directory.
        let auth_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ovstorage-cli-staged-auth");
        std::fs::create_dir_all(&auth_dir).unwrap();
        ovstorage::init_auth_substrate(Some(&auth_dir)).expect("initialize plugin auth substrate");
        let dir = staged_plugin_dir();
        // SAFETY: the staged directory holds the workspace's own plugin builds.
        unsafe { ovstorage::load_layer_plugins_from_dir(&dir, false) }.unwrap_or_else(|error| {
            panic!("load the plugins staged in {}: {error:?}", dir.display())
        })
    })
}

/// The layer kinds `config` declares that the staged plugin set does not
/// provide, sorted.
pub fn unstaged_layer_kinds(config: &StackConfig) -> Vec<String> {
    ovstorage::host::unprovided_layer_kinds(config, staged_factories())
}

/// The plugin directory for a CLI run against the config file at `config`:
/// the staged set, after checking it provides every layer kind the config
/// declares.
pub fn plugin_dir_for(config: &Path) -> PathBuf {
    let parsed = StackConfig::from_toml_path(config)
        .unwrap_or_else(|error| panic!("parse {}: {error:?}", config.display()));
    let missing = unstaged_layer_kinds(&parsed);
    assert!(
        missing.is_empty(),
        "{} declares layer kinds {missing:?} that no plugin staged in {} provides; \
         run `make build-test-plugins`, and if a new plugin provides them, add it to \
         tools/ovtasks/_test_plugins.py",
        config.display(),
        staged_plugin_dir().display()
    );
    staged_plugin_dir()
}
