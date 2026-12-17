// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Launch the native stack-latency benchmark. Cargo passes `--bench` for the
//! full run. Without it, the launcher runs the quick profile for bench tests.
//! Cargo starts the launcher in the package directory. Relative values of
//! `OVSTORAGE_PERF_STACK_LATENCY_OUTPUT` and `OVSTORAGE_PERF_PLUGIN_DIR`
//! resolve against the workspace root.

#[path = "cc/native_build.rs"]
mod native;

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use ovstorage_perf::stack_latency::launcher::{
    bench_mode, fresh_auth_dir, plugins_ready, validate_quick_matrix, workspace_path, write_reports,
};
use ovstorage_perf::{RunnerInfo, StackLatencyReport, iso8601_utc_now, parse_tsv};

fn plugin_dir() -> Result<PathBuf, Box<dyn Error>> {
    if let Some(dir) = env::var_os("OVSTORAGE_PERF_PLUGIN_DIR") {
        return Ok(workspace_path(dir));
    }
    let exe = env::current_exe()?;
    Ok(exe
        .ancestors()
        .nth(2)
        .ok_or_else(|| format!("cannot locate profile directory for {}", exe.display()))?
        .to_owned())
}

fn run_native(bin: &Path, dir: &Path, bench: bool) -> Result<StackLatencyReport, Box<dyn Error>> {
    let mut cmd = Command::new(bin);
    cmd.arg("--plugins").arg(dir).stderr(Stdio::inherit());
    if !bench {
        cmd.arg("--quick");
    }
    let auth_dir = fresh_auth_dir()?;
    let output = cmd.env("OVSTORAGE_AUTH_DIR", &auth_dir).output();
    fs::remove_dir_all(&auth_dir)
        .map_err(|e| format!("remove auth directory {}: {e}", auth_dir.display()))?;
    let output = output.map_err(|e| format!("launch {}: {e}", bin.display()))?;
    if !output.status.success() {
        return Err(format!("{} exited with {}", bin.display(), output.status).into());
    }

    let (params, cells) = parse_tsv(std::str::from_utf8(&output.stdout)?)?;
    if !bench {
        validate_quick_matrix(&params, &cells)?;
    }
    Ok(StackLatencyReport::new(
        env::var("GITHUB_SHA").unwrap_or_else(|_| "unknown".into()),
        iso8601_utc_now(),
        RunnerInfo::detect(),
        params,
        cells,
    ))
}

fn run() -> Result<(), Box<dyn Error>> {
    if !cfg!(all(unix, ovstorage_perf_native)) {
        eprintln!("skipping stack latency: the native benchmark requires a native Unix build");
        return Ok(());
    }
    let bench = bench_mode(env::args_os().skip(1));
    let dir = plugin_dir()?;
    let required = env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() == Ok("1");
    if !plugins_ready(&dir, bench, required)? {
        return Ok(());
    }

    // Compile outside the timed run. A private directory keeps concurrent
    // launches independent, even when they use different native toolchains.
    let out_dir = Path::new(env!("OUT_DIR"));
    let build_dir = tempfile::tempdir_in(out_dir)?;
    let bin = native::build_binary(build_dir.path(), "stack_latency.cpp")?;
    let report = run_native(&bin, &dir, bench)?;
    fs::rename(bin, out_dir.join("stack_latency"))?;
    let markdown = report.to_markdown();
    print!("{markdown}");
    if let Some(path) = env::var_os("OVSTORAGE_PERF_STACK_LATENCY_OUTPUT") {
        write_reports(&workspace_path(path), &report, &markdown)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("stack latency: {error}");
            ExitCode::FAILURE
        }
    }
}
