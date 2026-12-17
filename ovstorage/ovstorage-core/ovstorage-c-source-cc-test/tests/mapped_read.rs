// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The mapped whole-object read contract of `ovstorage_read_bytes`: a local or
//! cached file is delivered as a read-only mapping of that file, valid and
//! pinned until `ovstorage_bytes_destroy`, and every read the mapping does not
//! cover is copied as before.
//!
//! Each scenario of `tests/cc/mapped_read_c.c` runs in its own process, under
//! AddressSanitizer with leak detection where `build.rs` could build it so, and
//! with its own `OVSTORAGE_C_MMAP*` environment. The driver asks this harness
//! for a CAS blob's lease count over its stdout and stdin; the answer is read
//! from the byte cache's index.

#![cfg(any(target_os = "linux", windows))]

mod support;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::OptionalExtension;
use support::{locate_test_plugin_so, require_env};

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(300);

/// The request line the driver prints; the reply is one integer line.
const LEASE_QUERY: &str = "MAPPED_READ_LEASES\t";

/// Which plugin cdylibs a scenario loads into the driver's runtime.
#[derive(Clone, Copy)]
enum Plugins {
    None,
    CacheAndTest,
}

/// The built driver and whether leak detection is demonstrated for it, or
/// `None` (a skip) where this target does not build it.
fn driver() -> Option<(&'static str, bool)> {
    let require_sanitizers = require_env("OVSTORAGE_REQUIRE_SANITIZERS");
    match env!("OVSTORAGE_C_SOURCE_MAPPED_READ_STATUS") {
        "built" => {}
        "skipped" => {
            let notice = "skipping: the mapped-read contract needs a native Linux or Windows build";
            assert!(!require_sanitizers, "{notice}");
            eprintln!("{notice}");
            return None;
        }
        other => panic!("the mapped-read contract did not build: {other}"),
    }
    let (Some(binary), Some(asan)) = (
        option_env!("OVSTORAGE_C_SOURCE_MAPPED_READ_BIN"),
        option_env!("OVSTORAGE_C_SOURCE_MAPPED_READ_ASAN"),
    ) else {
        panic!("a built mapped-read contract must report its path and sanitizer status");
    };
    assert!(
        asan == "1" || asan == "0",
        "unknown mapped-read AddressSanitizer status: {asan}"
    );
    let leak_detection = asan == "1" && leak_detection_works();
    if asan != "1" {
        let notice = "running the mapped-read contract WITHOUT AddressSanitizer: \
                      use-after-unmap and leaks are not checked";
        assert!(!require_sanitizers, "{notice}");
        eprintln!("{notice}");
    } else if cfg!(windows) {
        // MSVC's AddressSanitizer has no leak detector; leaks are checked on
        // Linux.
        eprintln!("running the mapped-read contract under AddressSanitizer without leak detection");
    } else if !leak_detection {
        let notice = "running the mapped-read contract WITHOUT proven leak detection: \
                      the LeakSanitizer self-check did not report its deliberate leaks";
        assert!(!require_sanitizers, "{notice}");
        eprintln!("{notice}");
    }
    Some((binary, leak_detection))
}

/// Whether this host's LeakSanitizer reports the deliberate leaks of the
/// self-check `build.rs` compiled next to the driver.
fn leak_detection_works() -> bool {
    const LEAK_PROBE_EXIT: i32 = 23;
    let Some(probe) = option_env!("OVSTORAGE_C_SOURCE_MAPPED_READ_LEAK_PROBE") else {
        return false;
    };
    let Ok(mut child) = Command::new(probe)
        .env(
            "ASAN_OPTIONS",
            format!("detect_leaks=1:exitcode={LEAK_PROBE_EXIT}"),
        )
        // Read after ASAN_OPTIONS; an inherited `detect_leaks=0` must not
        // answer for this host.
        .env("LSAN_OPTIONS", "")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return false,
        }
    }
    let Ok(output) = child.wait_with_output() else {
        return false;
    };
    output.status.code() == Some(LEAK_PROBE_EXIT)
        && String::from_utf8_lossy(&output.stderr).contains("detected memory leaks")
}

/// A fresh directory holding the empty `local/` and `cache/` directories the
/// driver expects, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(scenario: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time is after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ovstorage-mapped-read-{scenario}-{}-{nonce}",
            std::process::id()
        ));
        for child in ["local", "cache", "auth"] {
            std::fs::create_dir_all(path.join(child)).expect("create mapped-read scratch");
        }
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("failed to remove {}: {error}", self.0.display());
        }
    }
}

/// `blob`'s `cache_entries.lease_count` in the index under `state_dir`, or
/// -1 when it has no row. The CAS path is `<cache_root>/ovcache-1/sha256/<2>/<62>`, and
/// its key the two components joined.
fn lease_count(state_dir: &Path, blob: &Path) -> i64 {
    let shard = blob
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or_else(|| panic!("no shard directory in {}", blob.display()));
    let rest = blob
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_else(|| panic!("no blob name in {}", blob.display()));
    let index = state_dir.join("index.sqlite");
    let connection = rusqlite::Connection::open(&index)
        .unwrap_or_else(|error| panic!("open {}: {error}", index.display()));
    connection
        .busy_timeout(Duration::from_secs(10))
        .expect("set the index busy timeout");
    connection
        .query_row(
            "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
            [format!("{shard}{rest}")],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .unwrap_or_else(|error| panic!("read lease_count from {}: {error}", index.display()))
        .unwrap_or(-1)
}

fn plugin_arg(package: &str, stem: &str) -> Option<String> {
    locate_test_plugin_so(package, stem, require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS"))
        .map(|path| path.to_string_lossy().into_owned())
}

/// Run one driver scenario to a zero exit, answering its lease queries.
/// Returns early (a skip) when the driver or a needed plugin is unavailable.
fn run(scenario: &str, plugins: Plugins, runtime_b: Option<&str>, env: &[(&str, &str)]) {
    let Some((binary, leak_detection)) = driver() else {
        return;
    };
    let (cache, test) = match plugins {
        Plugins::None => ("-".to_owned(), "-".to_owned()),
        Plugins::CacheAndTest => {
            let Some(cache) = plugin_arg("ovstorage-plugin-cache-abi", "ovstorage_plugin_cache")
            else {
                return;
            };
            let Some(test) = plugin_arg("ovstorage-plugin-test-abi", "ovstorage_plugin_test_abi")
            else {
                return;
            };
            (cache, test)
        }
    };
    let scratch = Scratch::new(scenario);
    // Explicit leak detection is fatal where LSan is unsupported.
    let asan_options = if leak_detection {
        "detect_leaks=1:abort_on_error=1:halt_on_error=1:exitcode=1"
    } else {
        "abort_on_error=1:halt_on_error=1:exitcode=1"
    };
    let mut child = Command::new(binary)
        .arg(scenario)
        .arg(&scratch.0)
        .arg(&cache)
        .arg(&test)
        .arg(runtime_b.unwrap_or("-"))
        .env_remove("OVSTORAGE_C_MMAP")
        .env_remove("OVSTORAGE_C_MMAP_MIN_BYTES")
        .envs(env.iter().copied())
        .env("OVSTORAGE_AUTH_DIR", scratch.0.join("auth"))
        .env("ASAN_OPTIONS", asan_options)
        // Read after ASAN_OPTIONS; inherited options must not disable the
        // leak check.
        .env("LSAN_OPTIONS", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("failed to launch {binary}: {error}"));
    let mut replies = child.stdin.take().expect("driver stdin is piped");
    let requests = child.stdout.take().expect("driver stdout is piped");
    let responder = std::thread::spawn(move || {
        for line in BufReader::new(requests).lines() {
            let line = line.expect("read the driver's stdout");
            let Some(query) = line.strip_prefix(LEASE_QUERY) else {
                eprintln!("{line}");
                continue;
            };
            let (state_dir, blob) = query
                .split_once('\t')
                .unwrap_or_else(|| panic!("malformed lease query: {line}"));
            let count = lease_count(Path::new(state_dir), Path::new(blob));
            writeln!(replies, "{count}")
                .and_then(|()| replies.flush())
                .expect("answer the driver's lease query");
        }
    });

    let deadline = Instant::now() + SCENARIO_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "mapped-read scenario {scenario} hung for {}s",
                    SCENARIO_TIMEOUT.as_secs()
                );
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("wait for mapped-read scenario {scenario}: {error}"),
        }
    };
    if let Err(panic) = responder.join() {
        std::panic::resume_unwind(panic);
    }
    assert!(
        status.success(),
        "mapped-read scenario {scenario} failed: {status} (a wrong outcome, \
         sanitizer report, or leak; see its stderr above)"
    );
    if scenario == "cached_file" {
        let apps = scratch.0.join("cache/cache/ovcache-1/apps");
        let mut records = apps.read_dir().unwrap();
        let record = records.next().unwrap().unwrap();
        assert!(records.next().is_none());
        assert_eq!(
            std::fs::read_to_string(record.path()).unwrap(),
            concat!(
                "name: Kit\nversion: 107.1\nlibrary: ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            )
        );
    }
}

#[test]
fn mapped_read_local_file_returns_mapped_bytes() {
    run("local_file", Plugins::None, None, &[]);
}

#[test]
fn mapped_read_cached_file_returns_mapped_bytes() {
    run("cached_file", Plugins::CacheAndTest, None, &[]);
}

/// Copy A builds file backend -> byte_cache and exports it; copy B, the
/// separately compiled runtime of the two-copy harness, imports and reads it.
/// Then a byte_cache hit over the test backend, whose lease copy B's mapping
/// holds until copy B destroys it.
#[test]
fn mapped_read_through_imported_stack_returns_mapped_bytes() {
    if cfg!(windows) {
        eprintln!("skipping: the two-copy harness builds runtime copy B on Unix only");
        return;
    }
    let Some(runtime_b) = option_env!("OVSTORAGE_C_SOURCE_TWO_COPY_RUNTIME") else {
        panic!("the two-copy harness did not build runtime copy B");
    };
    run(
        "imported_stack",
        Plugins::CacheAndTest,
        Some(runtime_b),
        &[],
    );
}

#[test]
fn mapped_bytes_valid_until_destroy() {
    run("valid_until_destroy", Plugins::CacheAndTest, None, &[]);
}

#[cfg(target_os = "linux")]
#[test]
fn mapped_bytes_local_file_survives_stack_rewrite() {
    run("rewrite_while_mapped", Plugins::None, None, &[]);
}

#[cfg(windows)]
#[test]
fn mapped_bytes_windows_rewrite_while_mapped() {
    run("rewrite_while_mapped", Plugins::None, None, &[]);
}

#[test]
fn mapped_read_fallbacks() {
    run("fallbacks", Plugins::None, None, &[]);
    run(
        "fallback_disabled",
        Plugins::None,
        None,
        &[("OVSTORAGE_C_MMAP", "0")],
    );
    run(
        "min_bytes_zero",
        Plugins::None,
        None,
        &[("OVSTORAGE_C_MMAP_MIN_BYTES", "0")],
    );
}

#[test]
fn mapped_read_identity_mismatch_is_object_modified() {
    run("identity_mismatch", Plugins::None, None, &[]);
}

#[test]
fn mapped_read_cancel_during_map_is_cancelled() {
    run("cancel_during_map", Plugins::None, None, &[]);
}
