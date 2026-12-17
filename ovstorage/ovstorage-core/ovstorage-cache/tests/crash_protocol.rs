// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A crash requires the expected seam and a termination the parent requested.

mod crash_child;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

const ROLE: &str = "OVSTORAGE_CACHE_CRASH_PROTOCOL_ROLE";
const DROP_MARKER: &str = "OVSTORAGE_CACHE_CRASH_PROTOCOL_DROP_MARKER";
const POINT: &str = "the protocol test seam";
const WAIT: Duration = Duration::from_secs(60);

struct DropMarker(PathBuf);

impl Drop for DropMarker {
    fn drop(&mut self) {
        std::fs::write(&self.0, b"destructor ran").unwrap();
    }
}

#[test]
fn protocol_child() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    crash_child::init();
    match role.as_str() {
        "ready" | "non-utf8-ready" => {
            let _marker = DropMarker(std::env::var_os(DROP_MARKER).unwrap().into());
            if role == "non-utf8-ready" {
                use std::io::Write as _;
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(b"\xff\xfe native stderr\n").unwrap();
                stderr.flush().unwrap();
            }
            crash_child::crash_at(POINT);
        }
        "exit255" => {
            crash_child::stage("publishing");
            std::process::exit(255);
        }
        "wrong-point" => {
            crash_child::stage("waiting for termination at a different seam");
            std::process::exit(255);
        }
        "panic" => panic!("publication failed before its seam"),
        other => panic!("unknown protocol child role: {other}"),
    }
}

fn child(role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["protocol_child", "--exact", "--test-threads=1"])
        .env(ROLE, role);
    command
}

fn rejection(exited: &crash_child::Exited) -> String {
    let panic = std::panic::catch_unwind(|| {
        exited.assert_crashed_at(POINT, || "no accepted crash residue".to_owned());
    })
    .expect_err("an unrequested termination must fail the crash protocol");
    panic
        .downcast_ref::<String>()
        .expect("the verdict has a formatted panic message")
        .clone()
}

#[test]
fn a_child_is_killed_at_its_seam_without_running_destructors() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("dropped");
    let mut command = child("ready");
    command.env(DROP_MARKER, &marker);
    let exited = crash_child::run(command, WAIT, POINT);
    exited.assert_crashed_at(POINT, || crash_child::listing(temp.path()));
    assert!(!marker.exists(), "the crash must not run stack destructors");
}

#[test]
fn non_utf8_stderr_preserves_the_crash_handshake() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("dropped");
    let mut command = child("non-utf8-ready");
    command.env(DROP_MARKER, &marker);
    let exited = crash_child::run(command, WAIT, POINT);
    exited.assert_crashed_at(POINT, || crash_child::listing(temp.path()));
    assert!(
        exited.stderr.contains("\u{fffd}\u{fffd} native stderr\n"),
        "the native stderr line must remain in the captured output: {}",
        exited.stderr
    );
    assert!(!marker.exists(), "the crash must not run stack destructors");
}

#[test]
fn an_exit_255_before_the_seam_is_rejected() {
    let exited = crash_child::run(child("exit255"), WAIT, POINT);
    assert_eq!(exited.status.code(), Some(255));
    let message = rejection(&exited);
    assert!(message.contains("ended before it reached"), "{message}");
    assert!(message.contains("exit code 255"), "{message}");
    assert!(message.contains("publishing"), "{message}");
}

#[test]
fn a_child_reporting_a_different_seam_is_rejected() {
    let exited = crash_child::run(child("wrong-point"), WAIT, POINT);
    assert_eq!(exited.status.code(), Some(255));
    let message = rejection(&exited);
    assert!(message.contains("ended before it reached"), "{message}");
    assert!(message.contains("a different seam"), "{message}");
}

#[test]
fn a_child_panic_reports_the_failure_before_the_seam() {
    let exited = crash_child::run(child("panic"), WAIT, POINT);
    assert_eq!(exited.status.code(), Some(101));
    let message = rejection(&exited);
    assert!(message.contains("ended before it reached"), "{message}");
    assert!(
        message.contains("publication failed before its seam"),
        "{message}"
    );
}
