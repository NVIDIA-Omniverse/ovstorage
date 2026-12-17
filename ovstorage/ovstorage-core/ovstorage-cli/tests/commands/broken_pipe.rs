// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Closed stdout is a clean exit on every platform, including Windows.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Fixture {
    dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
    plugins: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("files");
        let plugins = dir.path().join("plugins");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&plugins).unwrap();
        let config = dir.path().join("ovstorage.toml");
        let root_literal = ovstorage::toml_path_literal(&root).unwrap();
        std::fs::write(
            &config,
            format!(
                r#"[ovstorage]
root = "file"

[ovstorage.layers.file]

[[ovstorage.connections]]
backend_kind = "file"

[ovstorage.connections.config]
root = {root_literal}
"#
            ),
        )
        .unwrap();
        Self {
            dir,
            root,
            config,
            plugins,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ovstorage"));
        command
            .arg("--config")
            .arg(&self.config)
            .env("OVSTORAGE_PLUGIN_DIR", &self.plugins)
            .env("OVSTORAGE_AUTH_DIR", self.dir.path().join("auth"))
            .env_remove("OVSTORAGE_LOG")
            .env_remove("RUST_LOG")
            .env("OTEL_SDK_DISABLED", "true")
            .stdin(Stdio::null());
        command
    }

    fn address(&self, name: &str) -> String {
        ovstorage::Url::from_file_path(self.root.join(name))
            .unwrap()
            .to_string()
    }
}

fn assert_quiet_success(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "status={}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn closed_stdout() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer.into()
}

#[test]
fn listing_exits_quietly_when_reader_closes_early() {
    let fixture = Fixture::new();
    // Keep output larger than the pipe buffer so the reader can stop mid-listing.
    for index in 0..4096 {
        std::fs::write(fixture.root.join(format!("entry-{index:04}")), b"").unwrap();
    }
    let mut child = fixture
        .command()
        .args(["list", &fixture.address("")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    drop(reader);
    let output = child.wait_with_output().unwrap();
    assert!(first_line.contains("entry-"), "{first_line:?}");
    assert_quiet_success(&output);
}

#[test]
fn listing_to_already_closed_stdout_exits_quietly() {
    let fixture = Fixture::new();
    std::fs::write(fixture.root.join("entry"), b"").unwrap();
    let output = fixture
        .command()
        .args(["list", &fixture.address("")])
        .stdout(closed_stdout())
        .output()
        .unwrap();
    assert_quiet_success(&output);
}

#[test]
fn read_to_closed_stdout_exits_quietly_on_write_or_flush() {
    let fixture = Fixture::new();
    // Newline-free payloads exercise both buffered flushes and large writes.
    for contents in [b"abc".to_vec(), vec![b'x'; 128 * 1024]] {
        std::fs::write(fixture.root.join("entry"), contents).unwrap();
        for output_args in [&[][..], &["-o", "-"][..]] {
            let output = fixture
                .command()
                .args(["read", &fixture.address("entry")])
                .args(output_args)
                .stdout(closed_stdout())
                .output()
                .unwrap();
            assert_quiet_success(&output);
        }
    }
}

#[test]
fn open_stdout_preserves_listing_and_binary_read_output() {
    let fixture = Fixture::new();
    let contents = b"abc\0\xff\nxyz";
    std::fs::write(fixture.root.join("entry"), contents).unwrap();
    let output = fixture
        .command()
        .args(["list", &fixture.address("")])
        .output()
        .unwrap();
    assert_quiet_success(&output);
    assert_eq!(
        output.stdout,
        format!("{}\n", fixture.address("entry")).as_bytes()
    );

    for output_args in [&[][..], &["-o", "-"][..]] {
        let output = fixture
            .command()
            .args(["read", &fixture.address("entry")])
            .args(output_args)
            .output()
            .unwrap();
        assert_quiet_success(&output);
        assert_eq!(output.stdout, contents);
    }
}

#[test]
fn file_output_errors_still_fail() {
    let fixture = Fixture::new();
    std::fs::write(fixture.root.join("entry"), b"abc").unwrap();
    let output = fixture
        .command()
        .args(["read", &fixture.address("entry"), "-o"])
        .arg(&fixture.root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn recursive_delete_requires_visible_confirmation_before_accepting_a_tty_answer() {
    use std::io::Write;

    for (closed, answer, expected) in [(true, "yes\n", 8), (false, "no\n", 8), (false, "yes\n", 0)]
    {
        let fixture = Fixture::new();
        let tree = fixture.root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("entry"), b"keep me").unwrap();
        let tty = nix::pty::openpty(None, None).unwrap();
        let mut master = std::fs::File::from(tty.master);
        master.write_all(answer.as_bytes()).unwrap();
        let output = fixture
            .command()
            .args(["delete-directory", &fixture.address("tree"), "--recursive"])
            .stdin(std::fs::File::from(tty.slave))
            .stdout(if closed {
                closed_stdout()
            } else {
                Stdio::piped()
            })
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected == 8 {
            assert!(String::from_utf8_lossy(&output.stderr).contains("Cancelled"));
            assert_eq!(std::fs::read(tree.join("entry")).unwrap(), b"keep me");
        } else {
            assert!(!tree.exists());
            assert!(output.stderr.is_empty());
        }
        if !closed {
            assert!(String::from_utf8_lossy(&output.stdout).contains("Continue? [y/N]: "));
        }
    }
}
