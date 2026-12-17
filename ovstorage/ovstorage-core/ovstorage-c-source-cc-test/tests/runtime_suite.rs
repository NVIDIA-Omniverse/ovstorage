// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

#[path = "support/timeout.rs"]
mod timeout;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn runtime_suite_under_tsan() {
    let required = std::env::var("OVSTORAGE_REQUIRE_TSAN").as_deref() == Ok("1");
    match env!("OVSTORAGE_C_SOURCE_RUNTIME_SUITE_TSAN_STATUS") {
        "built" => {}
        "skipped" => {
            eprintln!("skipping the runtime TSan suite because it requires a native build");
            return;
        }
        "probe-failed" => {
            assert!(
                !required,
                "required runtime TSan suite failed its toolchain probe"
            );
            eprintln!("skipping the runtime TSan suite because its toolchain probe failed");
            return;
        }
        status => panic!("runtime TSan suite build status: {status}"),
    }

    let Some(binary) = option_env!("OVSTORAGE_C_SOURCE_RUNTIME_SUITE_TSAN_BIN") else {
        panic!("a built runtime TSan suite must report its binary path");
    };
    let scratch = tempfile::Builder::new()
        .prefix("ovstorage-runtime-tsan-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("create the runtime TSan scratch directory");
    let stderr_path = scratch.path().join("stderr");
    let stderr = std::fs::File::create(&stderr_path).expect("create the runtime TSan log");
    let status = timeout::status_with_timeout(
        Command::new(binary)
            .env("TSAN_OPTIONS", "halt_on_error=1:exitcode=66")
            .env("OVSTORAGE_AUTH_DIR", scratch.path())
            .stderr(stderr),
    )
    .expect("run the runtime TSan suite");
    if status.success() {
        return;
    }

    let stderr = std::fs::read(stderr_path).expect("read the runtime TSan log");
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        optional_tsan_startup_failure(required, status.code(), &stderr),
        "runtime TSan suite exited with {status}: {stderr}"
    );
    eprintln!("skipping the runtime TSan suite after sanitizer startup failed: {stderr}");
}

fn optional_tsan_startup_failure(required: bool, code: Option<i32>, stderr: &str) -> bool {
    !required
        && code == Some(66)
        && (stderr.starts_with("FATAL: ThreadSanitizer: unexpected memory mapping ")
            || stderr.starts_with(concat!(
                "FATAL: ThreadSanitizer: encountered an incompatible memory layout ",
                "but was unable to disable ASLR"
            )))
}

#[test]
fn only_optional_tsan_layout_failures_are_skipped() {
    let mapping = "FATAL: ThreadSanitizer: unexpected memory mapping 0x10000-0x20000\n";
    let aslr = concat!(
        "FATAL: ThreadSanitizer: encountered an incompatible memory layout ",
        "but was unable to disable ASLR (perhaps sandboxing is enabled?).\n"
    );
    for diagnostic in [mapping, aslr] {
        assert!(optional_tsan_startup_failure(false, Some(66), diagnostic));
        assert!(!optional_tsan_startup_failure(true, Some(66), diagnostic));
        assert!(!optional_tsan_startup_failure(false, None, diagnostic));
    }
    for diagnostic in [
        "WARNING: ThreadSanitizer: data race",
        "Assertion failed",
        "FATAL: ThreadSanitizer: CHECK failed",
    ] {
        assert!(!optional_tsan_startup_failure(false, Some(66), diagnostic));
    }
}
