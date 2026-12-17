// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ovstorage::{Stack, StackConfig};

pub async fn bootstrap_stack() -> ovstorage::Result<Arc<Stack>> {
    let config = load_startup_config()?;
    ovstorage::init_auth_substrate(Some(&auth_state_root()?))?;

    // SAFETY: dlopen runs platform loader hooks; the user/operator controls
    // `OVSTORAGE_PLUGIN_DIR` and the binary's install dir.
    let factories = match ovstorage::default_plugin_dir() {
        Some(dir) => unsafe { ovstorage::load_layer_plugins_from_dir(&dir, false)? },
        None => Vec::new(),
    };
    ovstorage::host::build_stack(&config, factories).await
}

fn load_startup_config() -> ovstorage::Result<StackConfig> {
    if std::env::var_os("OVSTORAGE_MCP_NO_CONFIG").is_some() {
        return Ok(StackConfig::default());
    }
    if let Some(path) = std::env::var_os("OVSTORAGE_CONFIG") {
        return StackConfig::from_toml_path(Path::new(&path));
    }
    Ok(StackConfig::from_default_path()?.unwrap_or_default())
}

fn auth_state_root() -> ovstorage::Result<PathBuf> {
    ovstorage::auth::default_state_root()
}

#[cfg(test)]
mod tests {
    #[test]
    fn bootstrap_rejects_malformed_auth_dir() {
        const CHILD: &str = "OVSTORAGE_MCP_TEST_MALFORMED_AUTH_DIR";
        if std::env::var_os(CHILD).is_some() {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let error = match runtime.block_on(super::bootstrap_stack()) {
                Ok(_) => panic!("malformed auth directory must prevent bootstrap"),
                Err(error) => error,
            };
            assert_eq!(error.code(), ovstorage::ErrorCode::InvalidArgument);
            assert!(error.to_string().contains("OVSTORAGE_AUTH_DIR"));
            return;
        }

        // Child environments isolate both environment changes and the global
        // auth substrate from other tests running in this process.
        for value in ["", "relative/auth"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "bootstrap::tests::bootstrap_rejects_malformed_auth_dir",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("OVSTORAGE_AUTH_DIR", value)
                .env("OVSTORAGE_MCP_NO_CONFIG", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "auth directory {value:?}:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
    }
}
