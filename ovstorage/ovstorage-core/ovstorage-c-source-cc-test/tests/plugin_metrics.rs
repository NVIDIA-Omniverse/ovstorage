// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CString, c_char, c_int};
use std::sync::Mutex;

unsafe extern "C" {
    fn ovstorage_c_source_plugin_metrics_contract(fixture: *const c_char, scenario: c_int)
    -> c_int;
}

// The sink and instrument registry belong to the runtime copy in this process.
static SCENARIO_LOCK: Mutex<()> = Mutex::new(());

fn run(scenario: c_int) {
    let _guard = SCENARIO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = CString::new(env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_FIXTURE"))
        .expect("the generated plugin metrics fixture path has no interior NUL");
    // SAFETY: the path remains live for the call. The linked C driver owns its
    // callback state and resets the sink before returning. The scenario lock
    // serializes all changes to the process-global metrics route in this binary.
    let status = unsafe { ovstorage_c_source_plugin_metrics_contract(fixture.as_ptr(), scenario) };
    assert_eq!(status, 0, "plugin metrics scenario {scenario} failed");
}

#[test]
fn plugin_metrics_reach_the_c_host_sink() {
    run(1);
}

#[test]
fn plugin_metrics_sink_installed_after_load_sees_replayed_instruments() {
    run(2);
}

#[test]
fn plugin_metrics_without_sink_are_dropped() {
    run(3);
}

#[test]
fn plugin_metrics_refused_instrument_is_dropped() {
    run(4);
}

#[test]
fn plugin_metrics_conflicting_registration_is_rejected() {
    run(5);
}

#[test]
fn plugin_metrics_reset_waits_for_in_flight_callbacks() {
    run(6);
}

#[test]
fn plugin_metrics_setter_inside_sink_is_rejected() {
    run(7);
}

#[test]
fn plugin_metrics_concurrent_adds_are_all_delivered() {
    run(8);
    #[cfg(unix)]
    run_sanitized();
}

#[cfg(unix)]
fn require_env(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

#[cfg(unix)]
fn run_sanitized() {
    match env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_SAN_STATUS") {
        "built" => {}
        "skipped" => {
            eprintln!("skipping: the sanitized plugin metrics contract needs a native build");
            return;
        }
        other => panic!("the sanitized plugin metrics contract did not build: {other}"),
    }
    let (Some(binary), Some(asan)) = (
        option_env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_SAN_ASAN_BIN"),
        option_env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_SAN_ASAN"),
    ) else {
        panic!("a built plugin metrics contract must report its path and sanitizer status");
    };
    assert!(
        asan == "1" || asan == "0",
        "unknown plugin metrics AddressSanitizer status: {asan}"
    );
    if asan == "0" {
        let notice = "running the plugin metrics contract WITHOUT AddressSanitizer: \
                      this toolchain cannot link or run an -fsanitize=address binary; \
                      allocator errors and leaks are not checked";
        eprintln!("{notice}");
        assert!(!require_env("OVSTORAGE_REQUIRE_SANITIZERS"), "{notice}");
    }
    let fixture = env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_FIXTURE");
    let mut command = std::process::Command::new(binary);
    command
        .args([fixture, "all"])
        // Make any ASan finding a hard, non-zero-exit failure rather than a
        // best-effort warning. Leak detection is left at the platform
        // default rather than asked for with `detect_leaks=1`: asking
        // explicitly is fatal where LeakSanitizer cannot exist (Apple
        // silicon aborts at start-up with "detect_leaks is not supported on
        // this platform", which failed the macOS leg), and the default
        // already enables it on the Linux hosts where it can.
        .env(
            "ASAN_OPTIONS",
            "abort_on_error=1:halt_on_error=1:exitcode=1",
        )
        // LSan reads this after ASAN_OPTIONS; inherited options must not
        // disable the leak check where it runs.
        .env("LSAN_OPTIONS", "");
    run_with_timeout(&mut command)
        .unwrap_or_else(|error| panic!("plugin metrics ASan contract failed: {error}"));

    if let Some(binary) = option_env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_SAN_TSAN_BIN") {
        let wsl2 = std::fs::read_to_string("/proc/version")
            .is_ok_and(|version| version.to_ascii_lowercase().contains("microsoft"));
        for scenario in ["8", "6"] {
            let mut command = std::process::Command::new(binary);
            command
                .args([fixture, scenario])
                .env("TSAN_OPTIONS", "halt_on_error=1:exitcode=66");
            if let Err(error) = run_with_timeout(&mut command) {
                assert!(
                    wsl2 && !require_env("OVSTORAGE_REQUIRE_TSAN"),
                    "plugin metrics TSan scenario {scenario} failed: {error}"
                );
                eprintln!(
                    "warning: plugin metrics TSan scenario {scenario} failed on WSL2: \
                     {error}; OVSTORAGE_REQUIRE_TSAN=1 makes this failure fatal"
                );
            }
        }
    } else {
        eprintln!("skipping plugin metrics TSan: the toolchain probe did not pass");
    }
}

#[cfg(unix)]
#[path = "support/timeout.rs"]
mod timeout;

#[cfg(unix)]
fn run_with_timeout(command: &mut std::process::Command) -> Result<(), String> {
    let status = timeout::status_with_timeout(command)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{command:?} exited with {status} (a wrong outcome or sanitizer report)"
        ))
    }
}

#[cfg(ovstorage_cpp20)]
unsafe extern "C" {
    fn ovstorage_c_source_plugin_metrics_cpp20_contract(fixture: *const c_char) -> c_int;
}

#[cfg(ovstorage_cpp20)]
#[test]
fn plugin_metrics_cpp20_wrappers_route_the_sink() {
    let _guard = SCENARIO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = CString::new(env!("OVSTORAGE_C_SOURCE_PLUGIN_METRICS_FIXTURE"))
        .expect("the generated plugin metrics fixture path has no interior NUL");
    // SAFETY: the fixture path lives through the call, the C++ driver resets its
    // borrowed sink before returning, and the lock serializes metrics scenarios.
    let status = unsafe { ovstorage_c_source_plugin_metrics_cpp20_contract(fixture.as_ptr()) };
    assert_eq!(status, 0, "C++20 plugin metrics contract failed");
}
