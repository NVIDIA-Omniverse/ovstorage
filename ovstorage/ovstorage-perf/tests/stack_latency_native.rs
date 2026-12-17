// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(all(unix, ovstorage_perf_native))]

#[path = "../benches/cc/native_build.rs"]
mod native;

use std::env;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use ovstorage_perf::parse_tsv;
use ovstorage_perf::stack_latency::launcher::{plugins_ready, workspace_path};

fn poisoned_command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    for proxy in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env(proxy, "http://127.0.0.1:1");
    }
    cmd.env_remove("NO_PROXY").env_remove("no_proxy");
    cmd
}

#[test]
fn native_stat_timing_and_direct_proxy_environment() -> Result<(), Box<dyn Error>> {
    // Build and run under Cargo's output directory, as the launcher does: the
    // system temporary directory can be mounted noexec.
    let build_dir = tempfile::tempdir_in(env!("OUT_DIR"))?;
    let tests = native::build_binary(build_dir.path(), "stack_latency_tests.cpp")?;
    let output = poisoned_command(&tests).output()?;
    assert!(
        output.status.success(),
        "native checks: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let plugins = match env::var_os("OVSTORAGE_PERF_PLUGIN_DIR") {
        Some(dir) => workspace_path(dir),
        None => env::current_exe()?
            .ancestors()
            .nth(2)
            .ok_or("cannot locate Cargo profile directory")?
            .to_owned(),
    };
    let required = env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() == Ok("1");
    if !plugins_ready(&plugins, false, required)? {
        return Ok(());
    }
    let driver = native::build_binary(build_dir.path(), "stack_latency.cpp")?;
    let auth_dir = tempfile::tempdir()?;
    let output = poisoned_command(&driver)
        .env("OVSTORAGE_AUTH_DIR", auth_dir.path())
        .arg("--plugins")
        .arg(plugins)
        .args([
            "--files",
            "1",
            "--threads",
            "1",
            "--runtime-threads",
            "1",
            "--cold-fill-bytes",
            "1",
            "--cold-fill-samples",
            "1",
            "--concurrent-stat-threads",
            "4",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "direct driver with poisoned proxies: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let (params, cells) = parse_tsv(std::str::from_utf8(&output.stdout)?)?;
    assert_eq!(params.cold_fill_bytes, 1);
    assert_eq!(params.effective_runtime_threads, Some(1));
    for composition in ["kit", "no_byte_cache"] {
        for (operation, threads, minimum_calls) in [("cold_fill", 1, 1), ("concurrent_stat", 4, 4)]
        {
            let cell = cells
                .iter()
                .find(|cell| cell.composition == composition && cell.operation == operation)
                .ok_or_else(|| format!("missing {composition}/{operation}"))?;
            assert_eq!(cell.threads, threads);
            assert!(cell.calls >= minimum_calls);
            assert!(cell.max_us.is_some());
        }
    }
    Ok(())
}
