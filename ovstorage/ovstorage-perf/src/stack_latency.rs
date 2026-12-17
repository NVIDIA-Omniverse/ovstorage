// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The native stack-latency bench writes its run parameters as `# key=value`
//! lines on stdout and one tab-separated row per measured cell.
//! The nine columns are composition, operation, threads, calls, mean_us,
//! p50_us, p99_us, max_us, and wall_us_per_call. Blank lines are ignored.

pub mod launcher;

use std::fmt::Write;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::RunnerInfo;

/// Version of the stack-latency report. The live report retains its own v1 schema.
pub const STACK_LATENCY_SCHEMA_VERSION: u32 = 2;

/// Discriminator for the stack-latency JSON report.
pub const STACK_LATENCY_KIND: &str = "ovstorage-perf-stack-latency";

/// Per-call latency and amortized wall time for one benchmark configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StackLatencyCell {
    pub composition: String,
    pub operation: String,
    pub threads: u32,
    pub calls: u64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p99_us: f64,
    /// Slowest call. Absent in version 1 reports, which did not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_us: Option<f64>,
    pub wall_us_per_call: f64,
}

/// Generated file tree and runtime configuration shared by all cells.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackLatencyParams {
    pub files: u64,
    pub file_bytes_min: u64,
    pub file_bytes_max: u64,
    pub runtime_threads: u32,
    #[serde(default)]
    pub cold_fill_bytes: u64,
    #[serde(default)]
    pub cold_fill_samples: u64,
    #[serde(default)]
    pub concurrent_stat_threads: u32,
    /// Worker count observed in the C runtime after building the stacks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_runtime_threads: Option<u32>,
}

/// Stack-latency measurements in the native bench's output order.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StackLatencyReport {
    pub schema_version: u32,
    pub kind: String,
    pub commit: String,
    pub timestamp: String,
    pub runner: RunnerInfo,
    pub params: StackLatencyParams,
    pub cells: Vec<StackLatencyCell>,
}

impl StackLatencyReport {
    pub fn new(
        commit: impl Into<String>,
        timestamp: impl Into<String>,
        runner: RunnerInfo,
        params: StackLatencyParams,
        cells: Vec<StackLatencyCell>,
    ) -> Self {
        Self {
            schema_version: STACK_LATENCY_SCHEMA_VERSION,
            kind: STACK_LATENCY_KIND.to_string(),
            commit: commit.into(),
            timestamp: timestamp.into(),
            runner,
            params,
            cells,
        }
    }

    /// Serialize the report for the CI artifact.
    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    /// Render the run context and ordered cell measurements for the job summary.
    pub fn to_markdown(&self) -> String {
        let effective = self
            .params
            .effective_runtime_threads
            .map_or_else(String::new, |threads| {
                format!(", effective_runtime_threads={threads}")
            });
        let mut out = format!(
            "### Stack latency — commit `{}`, {} files ({}–{} bytes), runtime_threads={}{effective}, cold_fill={} bytes × {} samples, concurrent_stat_threads={}, {} ({} × {} cores)\n\n",
            self.commit,
            self.params.files,
            self.params.file_bytes_min,
            self.params.file_bytes_max,
            self.params.runtime_threads,
            self.params.cold_fill_bytes,
            self.params.cold_fill_samples,
            self.params.concurrent_stat_threads,
            self.runner.os,
            self.runner.cpu_model,
            self.runner.cpu_cores,
        );
        out.push_str("| composition | operation | threads | calls | mean µs | p50 µs | p99 µs | max µs | wall µs/call |\n");
        out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|\n");
        for cell in &self.cells {
            writeln!(
                out,
                "| {} | {} | {} | {} | {:.1} | {:.1} | {:.1} | {} | {:.1} |",
                cell.composition,
                cell.operation,
                cell.threads,
                cell.calls,
                cell.mean_us,
                cell.p50_us,
                cell.p99_us,
                cell.max_us
                    .map_or_else(|| "—".to_string(), |max| format!("{max:.1}")),
                cell.wall_us_per_call,
            )
            .expect("writing to a String is infallible");
        }
        out
    }
}

fn number<T: FromStr>(field: &str, value: &str, line: usize) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("line {line}: invalid {field} value {value:?}"))
}

fn latency(field: &str, value: &str, line: usize) -> Result<f64, String> {
    let us: f64 = number(field, value, line)?;
    if us.is_finite() && us >= 0.0 {
        Ok(us)
    } else {
        Err(format!("line {line}: invalid {field} value {value:?}"))
    }
}

/// Parse the native bench's stdout, retaining the order of the measured cells.
///
/// # Errors
///
/// Reports missing run parameters or gives the line number of a malformed
/// parameter or data row.
pub fn parse_tsv(text: &str) -> Result<(StackLatencyParams, Vec<StackLatencyCell>), String> {
    let mut files = None;
    let mut file_bytes_min = None;
    let mut file_bytes_max = None;
    let mut runtime_threads = None;
    let mut cold_fill_bytes = None;
    let mut cold_fill_samples = None;
    let mut concurrent_stat_threads = None;
    let mut effective_runtime_threads = None;
    let mut cells = Vec::new();
    for (index, row) in text.lines().enumerate() {
        let line = index + 1;
        if row.trim().is_empty() {
            continue;
        }
        if let Some(header) = row.strip_prefix('#') {
            let (key, value) = header
                .trim()
                .split_once('=')
                .ok_or_else(|| format!("line {line}: expected # key=value, got {row:?}"))?;
            match key {
                "files" => files = Some(number(key, value, line)?),
                "file_bytes_min" => file_bytes_min = Some(number(key, value, line)?),
                "file_bytes_max" => file_bytes_max = Some(number(key, value, line)?),
                "runtime_threads" => runtime_threads = Some(number(key, value, line)?),
                "cold_fill_bytes" => cold_fill_bytes = Some(number(key, value, line)?),
                "cold_fill_samples" => cold_fill_samples = Some(number(key, value, line)?),
                "concurrent_stat_threads" => {
                    concurrent_stat_threads = Some(number(key, value, line)?)
                }
                "effective_runtime_threads" => {
                    effective_runtime_threads = Some(number(key, value, line)?)
                }
                _ => return Err(format!("line {line}: unknown parameter {key:?}")),
            }
            continue;
        }
        let fields: Vec<_> = row.split('\t').collect();
        let [
            composition,
            operation,
            threads,
            calls,
            mean,
            p50,
            p99,
            max,
            wall,
        ] = fields[..]
        else {
            return Err(format!(
                "line {line}: expected 9 fields, got {}",
                fields.len()
            ));
        };
        cells.push(StackLatencyCell {
            composition: composition.to_string(),
            operation: operation.to_string(),
            threads: number("threads", threads, line)?,
            calls: number("calls", calls, line)?,
            mean_us: latency("mean_us", mean, line)?,
            p50_us: latency("p50_us", p50, line)?,
            p99_us: latency("p99_us", p99, line)?,
            max_us: Some(latency("max_us", max, line)?),
            wall_us_per_call: latency("wall_us_per_call", wall, line)?,
        });
    }
    let params = StackLatencyParams {
        files: files.ok_or("missing parameter files")?,
        file_bytes_min: file_bytes_min.ok_or("missing parameter file_bytes_min")?,
        file_bytes_max: file_bytes_max.ok_or("missing parameter file_bytes_max")?,
        runtime_threads: runtime_threads.ok_or("missing parameter runtime_threads")?,
        cold_fill_bytes: cold_fill_bytes.ok_or("missing parameter cold_fill_bytes")?,
        cold_fill_samples: cold_fill_samples.ok_or("missing parameter cold_fill_samples")?,
        concurrent_stat_threads: concurrent_stat_threads
            .ok_or("missing parameter concurrent_stat_threads")?,
        effective_runtime_threads,
    };
    Ok((params, cells))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# files=16
# file_bytes_min=64
# file_bytes_max=512
# runtime_threads=0
# cold_fill_bytes=67108864
# cold_fill_samples=1
# concurrent_stat_threads=4

posix\tstat\t1\t16\t2.375\t2.0\t3.5\t4.0\t2.5
kit\tstat_full\t8\t128\t13.125\t11.0\t20.0\t22.0\t1.75
# effective_runtime_threads=8
";

    fn report() -> StackLatencyReport {
        let (params, cells) = parse_tsv(SAMPLE).unwrap();
        StackLatencyReport::new(
            "abc1234",
            "2026-08-25T00:00:00Z",
            RunnerInfo {
                os: "linux".into(),
                cpu_model: "TestCPU".into(),
                cpu_cores: 4,
            },
            params,
            cells,
        )
    }

    #[test]
    fn parses_native_params_and_cells() {
        let (params, cells) = parse_tsv(SAMPLE).unwrap();
        assert_eq!(
            params,
            StackLatencyParams {
                files: 16,
                file_bytes_min: 64,
                file_bytes_max: 512,
                runtime_threads: 0,
                cold_fill_bytes: 67_108_864,
                cold_fill_samples: 1,
                concurrent_stat_threads: 4,
                effective_runtime_threads: Some(8),
            }
        );
        assert_eq!(
            cells,
            [
                StackLatencyCell {
                    composition: "posix".into(),
                    operation: "stat".into(),
                    threads: 1,
                    calls: 16,
                    mean_us: 2.375,
                    p50_us: 2.0,
                    p99_us: 3.5,
                    max_us: Some(4.0),
                    wall_us_per_call: 2.5,
                },
                StackLatencyCell {
                    composition: "kit".into(),
                    operation: "stat_full".into(),
                    threads: 8,
                    calls: 128,
                    mean_us: 13.125,
                    p50_us: 11.0,
                    p99_us: 20.0,
                    max_us: Some(22.0),
                    wall_us_per_call: 1.75,
                },
            ]
        );
    }

    #[test]
    fn rejects_truncated_rows_and_missing_parameters() {
        let short = SAMPLE.replace("\t1.75\n", "\n");
        assert_eq!(
            parse_tsv(&short).unwrap_err(),
            "line 10: expected 9 fields, got 8"
        );
        let missing = SAMPLE.strip_prefix("# files=16\n").unwrap();
        assert_eq!(parse_tsv(missing).unwrap_err(), "missing parameter files");
    }

    #[test]
    fn invalid_numbers_identify_the_line_and_field() {
        for (from, to, line, field) in [
            (
                "runtime_threads=0",
                "runtime_threads=-1",
                4,
                "runtime_threads",
            ),
            ("2.375", "bad", 9, "mean_us"),
            ("2.375", "NaN", 9, "mean_us"),
            ("2.375", "-1", 9, "mean_us"),
        ] {
            let error = parse_tsv(&SAMPLE.replace(from, to)).unwrap_err();
            assert!(
                error.contains(&format!("line {line}:")) && error.contains(field),
                "{error}"
            );
        }
    }

    #[test]
    fn json_round_trips_through_the_report_model() {
        let json = report().to_json_pretty().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["kind"], "ovstorage-perf-stack-latency");
        assert_eq!(value["params"]["runtime_threads"], 0);
        assert_eq!(value["params"]["cold_fill_bytes"], 67_108_864);
        assert_eq!(value["params"]["concurrent_stat_threads"], 4);
        assert_eq!(value["params"]["effective_runtime_threads"], 8);
        assert_eq!(value["cells"][1]["wall_us_per_call"], 1.75);
        let decoded: StackLatencyReport = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.to_json_pretty().unwrap(), json);
    }

    #[test]
    fn reads_reports_without_an_observed_pool_size() {
        let old_tsv = SAMPLE.replace("# effective_runtime_threads=8\n", "");
        let (tsv_params, _) = parse_tsv(&old_tsv).unwrap();
        let current_json = r#"{"files":16,"file_bytes_min":64,"file_bytes_max":512,"runtime_threads":0,"cold_fill_bytes":67108864,"cold_fill_samples":1,"concurrent_stat_threads":4}"#;
        let decoded: StackLatencyParams = serde_json::from_str(current_json).unwrap();
        assert_eq!(decoded, tsv_params);
        assert_eq!(decoded.effective_runtime_threads, None);
        assert_eq!(tsv_params.effective_runtime_threads, None);

        let legacy_json =
            r#"{"files":16,"file_bytes_min":64,"file_bytes_max":512,"runtime_threads":0}"#;
        let decoded_legacy: StackLatencyParams = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(decoded_legacy.effective_runtime_threads, None);
        assert_eq!(decoded_legacy.cold_fill_bytes, 0);
        assert_eq!(decoded_legacy.cold_fill_samples, 0);
        assert_eq!(decoded_legacy.concurrent_stat_threads, 0);
    }

    #[test]
    fn reads_legacy_stack_latency_params_and_cells() {
        let legacy = r#"{
            "schema_version":1,"kind":"ovstorage-perf-stack-latency",
            "commit":"abc1234","timestamp":"2026-01-01T00:00:00Z",
            "runner":{"os":"linux","cpu_model":"TestCPU","cpu_cores":4},
            "params":{"files":16,"file_bytes_min":64,"file_bytes_max":512,
                "runtime_threads":0,"effective_runtime_threads":8},
            "cells":[{"composition":"kit","operation":"stat_full","threads":1,
                "calls":16,"mean_us":2.0,"p50_us":2.0,"p99_us":3.0,"wall_us_per_call":2.0}]
        }"#;
        let decoded: StackLatencyReport = serde_json::from_str(legacy).unwrap();
        assert_eq!(decoded.schema_version, 1);
        assert_eq!(decoded.params.cold_fill_bytes, 0);
        assert_eq!(decoded.params.cold_fill_samples, 0);
        assert_eq!(decoded.params.concurrent_stat_threads, 0);
        assert_eq!(decoded.cells[0].max_us, None);
        let markdown = decoded.to_markdown();
        assert_eq!(
            markdown.lines().next().unwrap(),
            "### Stack latency — commit `abc1234`, 16 files (64–512 bytes), runtime_threads=0, effective_runtime_threads=8, cold_fill=0 bytes × 0 samples, concurrent_stat_threads=0, linux (TestCPU × 4 cores)"
        );
        assert!(
            markdown.contains("| kit | stat_full | 1 | 16 | 2.0 | 2.0 | 3.0 | — | 2.0 |"),
            "a version 1 cell must not report a 0 µs maximum"
        );
        let reencoded: serde_json::Value =
            serde_json::from_str(&decoded.to_json_pretty().unwrap()).unwrap();
        assert_eq!(reencoded["schema_version"], 1);
        assert_eq!(reencoded["kind"], STACK_LATENCY_KIND);
        assert_eq!(reencoded["timestamp"], "2026-01-01T00:00:00Z");
        assert_eq!(
            reencoded["params"],
            serde_json::json!({
                "files": 16, "file_bytes_min": 64, "file_bytes_max": 512,
                "runtime_threads": 0, "effective_runtime_threads": 8,
                "cold_fill_bytes": 0, "cold_fill_samples": 0, "concurrent_stat_threads": 0
            })
        );
        assert!(reencoded["cells"][0].get("max_us").is_none());
    }

    #[test]
    fn markdown_preserves_row_order_and_formats_microseconds() {
        let markdown = report().to_markdown();
        assert_eq!(
            markdown.lines().collect::<Vec<_>>(),
            [
                "### Stack latency — commit `abc1234`, 16 files (64–512 bytes), runtime_threads=0, effective_runtime_threads=8, cold_fill=67108864 bytes × 1 samples, concurrent_stat_threads=4, linux (TestCPU × 4 cores)",
                "",
                "| composition | operation | threads | calls | mean µs | p50 µs | p99 µs | max µs | wall µs/call |",
                "|---|---|---:|---:|---:|---:|---:|---:|---:|",
                "| posix | stat | 1 | 16 | 2.4 | 2.0 | 3.5 | 4.0 | 2.5 |",
                "| kit | stat_full | 8 | 128 | 13.1 | 11.0 | 20.0 | 22.0 | 1.8 |",
            ]
        );
    }
}
