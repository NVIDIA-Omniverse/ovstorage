// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! RFC-0066: the shipped `ovstorage-cli.toml` template declares the
//! canonical CLI file-backend stack. It must parse through
//! `StackConfig::from_toml_str` and build a real (non-`EmptyLayer`) Stack from
//! the built-in `file` backend plus the plugin-provided public wrappers.

use crate::support;

use ovstorage::StackConfig;

#[tokio::test]
async fn shipped_default_config_builds_nonempty_stack() {
    let cfg = StackConfig::from_toml_str(include_str!("../../ovstorage-cli.toml"))
        .expect("shipped ovstorage-cli.toml must parse");
    assert_eq!(cfg.root.as_deref(), Some("alias"));
    assert!(
        !cfg.layers.is_empty(),
        "template must declare a layer graph"
    );

    // The plugin set the CLI tests stage, loaded with the CLI's own policy, so
    // the shipped template builds from what a CLI run would load.
    let factories = support::staged_factories().to_vec();
    let stack = ovstorage::host::build_stack(&cfg, factories)
        .await
        .expect("shipped ovstorage-cli.toml must build_stack");

    // A real graph, not the `EmptyLayer` fallback (which roots at `empty`).
    assert_eq!(stack.spec().root, "alias");
    assert!(
        stack.spec().layers.len() > 1,
        "expected the full CLI graph, got {} layer(s)",
        stack.spec().layers.len()
    );
}

#[test]
fn anonymous_ls_with_readonly_home_succeeds_and_creates_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let readonly_home = tmp.path().join("readonly-home");
    std::fs::create_dir(&readonly_home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&readonly_home, std::fs::Permissions::from_mode(0o500)).unwrap();
    }

    let plugins = tmp.path().join("plugins");
    std::fs::create_dir(&plugins).unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::write(data_dir.join("hello.txt"), b"hello").unwrap();

    let config = tmp.path().join("ovstorage.toml");
    std::fs::write(
        &config,
        format!(
            r#"[ovstorage]
root = "file"
[ovstorage.layers.file]
[[ovstorage.connections]]
backend_kind = "file"
[ovstorage.connections.config]
root = {}
"#,
            ovstorage::toml_path_literal(&data_dir).unwrap()
        ),
    )
    .unwrap();

    let dir_url = ovstorage::Url::from_directory_path(&data_dir).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ovstorage"))
        .env("HOME", &readonly_home)
        .env("USERPROFILE", &readonly_home)
        .env("OVSTORAGE_PLUGIN_DIR", &plugins)
        .env_remove("OVSTORAGE_AUTH_DIR")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("LOCALAPPDATA")
        .arg("--config")
        .arg(&config)
        .args(["ls", dir_url.as_str()])
        .output()
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&readonly_home, std::fs::Permissions::from_mode(0o700));
    }

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("hello.txt"),
        "expected listing to contain hello.txt, got: {stdout:?}"
    );
    assert!(
        std::fs::read_dir(&readonly_home).unwrap().next().is_none(),
        "anonymous stack must not create anything under HOME"
    );

    // Explicit OVSTORAGE_AUTH_DIR remains uncreated for an anonymous stack, and
    // is lazily materialized when a connection with credentials is registered.
    let explicit_auth_dir = tmp.path().join("explicit-auth");
    let anon_explicit = std::process::Command::new(env!("CARGO_BIN_EXE_ovstorage"))
        .env("OVSTORAGE_AUTH_DIR", &explicit_auth_dir)
        .env("OVSTORAGE_PLUGIN_DIR", &plugins)
        .arg("--config")
        .arg(&config)
        .args(["ls", dir_url.as_str()])
        .output()
        .unwrap();
    assert!(anon_explicit.status.success(), "{anon_explicit:?}");
    assert!(
        !explicit_auth_dir.exists(),
        "anonymous stack must not create an explicit OVSTORAGE_AUTH_DIR"
    );

    let cred_config = tmp.path().join("ovstorage-cred.toml");
    std::fs::write(
        &cred_config,
        format!(
            r#"[ovstorage]
root = "file"
[ovstorage.layers.file]
[[ovstorage.connections]]
backend_kind = "file"
[ovstorage.connections.config]
root = {}
[ovstorage.connections.credentials]
token = "present"
"#,
            ovstorage::toml_path_literal(&data_dir).unwrap()
        ),
    )
    .unwrap();
    let cred_explicit = std::process::Command::new(env!("CARGO_BIN_EXE_ovstorage"))
        .env("OVSTORAGE_AUTH_DIR", &explicit_auth_dir)
        .env("OVSTORAGE_PLUGIN_DIR", &plugins)
        .arg("--config")
        .arg(&cred_config)
        .args(["ls", dir_url.as_str()])
        .output()
        .unwrap();
    assert!(cred_explicit.status.success(), "{cred_explicit:?}");
    assert!(
        explicit_auth_dir.join("auth.sqlite").exists(),
        "registering a connection with credentials must materialize OVSTORAGE_AUTH_DIR"
    );
}
