// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Path resolution, plugin checks and report output for the native benchmark launcher.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{StackLatencyCell, StackLatencyReport};

pub fn workspace_path(path: impl AsRef<Path>) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("ovstorage-perf is a workspace member")
        .join(path)
}

pub fn bench_mode(args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> bool {
    args.into_iter().any(|arg| arg.as_ref() == "--bench")
}

fn quick_matrix() -> BTreeSet<(&'static str, &'static str, u32)> {
    let mut rows = BTreeSet::new();
    for threads in [1, 8] {
        for composition in ["kit", "no_byte_cache", "router_file", "file"] {
            for operation in [
                "stat_full",
                "stat_missing",
                "root_info_for",
                "read_local_file_mmap",
            ] {
                rows.insert((composition, operation, threads));
            }
        }
        for operation in ["stat", "open_mmap"] {
            rows.insert(("posix", operation, threads));
        }
    }
    for composition in ["kit", "no_byte_cache"] {
        rows.insert((composition, "cold_fill", 1));
        rows.insert((composition, "concurrent_stat", 4));
    }
    rows
}

/// Check the quick profile's declared settings and all required cells.
pub fn validate_quick_matrix(
    params: &super::StackLatencyParams,
    cells: &[StackLatencyCell],
) -> Result<(), String> {
    if params.files != 64 {
        return Err(format!(
            "quick profile expected 64 files, got {}",
            params.files
        ));
    }
    if params.cold_fill_bytes != 16 * 1024 * 1024
        || params.cold_fill_samples != 1
        || params.concurrent_stat_threads != 4
    {
        return Err(format!(
            "quick profile expected cold_fill_bytes=16777216, cold_fill_samples=1, concurrent_stat_threads=4; got {}, {}, {}",
            params.cold_fill_bytes, params.cold_fill_samples, params.concurrent_stat_threads
        ));
    }
    let mut missing = quick_matrix();
    for cell in cells {
        let key = (
            cell.composition.as_str(),
            cell.operation.as_str(),
            cell.threads,
        );
        if !missing.remove(&key) {
            return Err(format!(
                "unexpected or duplicate quick-profile cell {key:?}"
            ));
        }
        let expected_calls = match cell.operation.as_str() {
            "cold_fill" => params.cold_fill_samples,
            "concurrent_stat" => u64::from(params.concurrent_stat_threads)
                .checked_mul(params.cold_fill_samples)
                .ok_or("quick-profile concurrent-stat call count overflows")?,
            _ => params.files,
        };
        if (cell.operation == "concurrent_stat" && cell.calls < expected_calls)
            || (cell.operation != "concurrent_stat" && cell.calls != expected_calls)
        {
            return Err(format!(
                "quick-profile cell {key:?} expected {expected_calls} calls, got {}",
                cell.calls
            ));
        }
    }
    if !missing.is_empty() {
        return Err(format!("missing quick-profile cells: {missing:?}"));
    }
    Ok(())
}

pub fn plugins_ready(dir: &Path, bench: bool, required: bool) -> Result<bool, String> {
    use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};

    let missing: Vec<_> = ["core", "http", "cache"]
        .map(|id| format!("{DLL_PREFIX}ovstorage_plugin_{id}{DLL_SUFFIX}"))
        .into_iter()
        .filter(|name| !dir.join(name).is_file())
        .collect();
    if missing.is_empty() {
        return Ok(true);
    }
    let target = if bench {
        "make bench-plugins"
    } else {
        "make build-test-plugins"
    };
    let message = format!(
        "missing {} in {}. Run `{target}`",
        missing.join(", "),
        dir.display()
    );
    if bench || required {
        return Err(message);
    }
    eprintln!("skipping stack latency: {message}");
    Ok(false)
}

pub fn fresh_auth_dir() -> io::Result<PathBuf> {
    let tmp = std::path::absolute(env::temp_dir())?;
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let pid = std::process::id();
    let mut index = 0_u64;
    loop {
        let dir = tmp.join(format!("ovstorage-perf-auth-{pid}-{index}"));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => index += 1,
            Err(error) => return Err(error),
        }
    }
}

pub fn write_reports(
    path: &Path,
    report: &StackLatencyReport,
    markdown: &str,
) -> Result<(), String> {
    let md_path = path.with_extension("md");
    if md_path == path {
        return Err(format!(
            "JSON and Markdown paths coincide at {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let json = report
        .to_json_pretty()
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    for (dest, contents) in [(path, json.as_str()), (&md_path, markdown)] {
        fs::write(dest, contents).map_err(|e| format!("write {}: {e}", dest.display()))?;
        eprintln!("report written to {}", dest.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RunnerInfo, iso8601_utc_now, parse_tsv};

    #[test]
    fn only_cargos_bench_flag_selects_the_full_profile() {
        let flags = [
            "--quick",
            "--save-baseline",
            "main",
            "--benchmark",
            "filter",
        ];
        assert!(!bench_mode(flags.iter()));
        assert!(bench_mode(flags.into_iter().chain(["--bench"])));
    }

    #[test]
    fn quick_profile_requires_each_cell_with_its_expected_call_count() {
        let mut cells: Vec<_> = quick_matrix()
            .into_iter()
            .rev()
            .map(|(composition, operation, threads)| StackLatencyCell {
                composition: composition.into(),
                operation: operation.into(),
                threads,
                calls: match operation {
                    "cold_fill" => 1,
                    "concurrent_stat" => 4,
                    _ => 64,
                },
                mean_us: 1.0,
                p50_us: 1.0,
                p99_us: 1.0,
                max_us: Some(1.0),
                wall_us_per_call: 1.0,
            })
            .collect();
        assert_eq!(cells.len(), 40);
        let params = crate::StackLatencyParams {
            files: 64,
            file_bytes_min: 1,
            file_bytes_max: 1,
            runtime_threads: 0,
            cold_fill_bytes: 16 * 1024 * 1024,
            cold_fill_samples: 1,
            concurrent_stat_threads: 4,
            effective_runtime_threads: None,
        };
        validate_quick_matrix(&params, &cells).unwrap();
        let mut bad_params = params.clone();
        bad_params.cold_fill_bytes = 1;
        assert!(
            validate_quick_matrix(&bad_params, &cells)
                .unwrap_err()
                .contains("cold_fill_bytes")
        );
        bad_params = params.clone();
        bad_params.files = 63;
        assert!(
            validate_quick_matrix(&bad_params, &cells)
                .unwrap_err()
                .contains("64 files")
        );

        let cold_row = cells
            .iter()
            .position(|cell| cell.operation == "cold_fill")
            .unwrap();
        cells[cold_row].calls = 64;
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("expected 1 calls")
        );
        cells[cold_row].calls = 1;
        let stat_row = cells
            .iter()
            .position(|cell| cell.operation == "concurrent_stat")
            .unwrap();
        cells[stat_row].calls = 1;
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("expected 4 calls")
        );
        cells[stat_row].calls = 4;

        let file_row = cells
            .iter()
            .position(|cell| cell.operation == "stat_full")
            .unwrap();
        cells[file_row].calls = 63;
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("expected 64 calls")
        );
        cells[file_row].calls = 64;
        let mut extra = cells[0].clone();
        extra.threads = 2;
        cells.push(extra);
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("unexpected")
        );
        cells.pop();
        cells.push(cells[0].clone());
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("duplicate")
        );
        cells.pop();

        cells.retain(|cell| cell.operation != "root_info_for");
        assert!(
            validate_quick_matrix(&params, &cells)
                .unwrap_err()
                .contains("root_info_for")
        );
    }

    #[test]
    fn missing_plugins_skip_only_optional_quick_runs() {
        let dir = fresh_auth_dir().unwrap();
        let core = format!(
            "{}ovstorage_plugin_core{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        );
        fs::write(dir.join(&core), []).unwrap();
        assert!(!plugins_ready(&dir, false, false).unwrap());
        for (bench, required, hint) in [
            (true, false, "make bench-plugins"),
            (false, true, "make build-test-plugins"),
        ] {
            let error = plugins_ready(&dir, bench, required).unwrap_err();
            assert!(
                error.contains(hint)
                    && error.contains("ovstorage_plugin_http")
                    && error.contains("ovstorage_plugin_cache"),
                "{error}"
            );
            assert!(!error.contains(&core));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn report_paths_and_contents_match_the_printed_table() {
        let relative = Path::new("perf-micro-out/stack-latency.json");
        assert_eq!(
            workspace_path(relative),
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join(relative)
        );
        let tmp = fresh_auth_dir().unwrap();
        let path = tmp.join(relative);
        assert_eq!(workspace_path(&path), path);
        let (params, cells) = parse_tsv("# files=1\n# file_bytes_min=1\n# file_bytes_max=1\n# runtime_threads=0\n# cold_fill_bytes=65536\n# cold_fill_samples=1\n# concurrent_stat_threads=4\nposix\tstat\t1\t1\t1\t1\t1\t1\t1\n").unwrap();
        let report = StackLatencyReport::new(
            "abc",
            iso8601_utc_now(),
            RunnerInfo::detect(),
            params,
            cells,
        );
        let markdown = report.to_markdown();
        write_reports(&path, &report, &markdown).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["kind"], "ovstorage-perf-stack-latency");
        assert_eq!(json["schema_version"], 2);
        assert_eq!(
            fs::read_to_string(path.with_extension("md")).unwrap(),
            markdown
        );
        fs::remove_dir_all(tmp).unwrap();
    }
}
