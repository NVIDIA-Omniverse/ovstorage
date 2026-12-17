// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The protocol between a test and a child process it crashes on purpose.
//!
//! A crash child is this test binary run again to do some cache work, report
//! a named point and wait there until its parent kills it. The parent owns
//! the termination, so the crash does not depend on platform-specific abort
//! reporting. The test can only judge what the crash left if the child really
//! died there, and a child that ends anywhere else must say why. So:
//!
//! - The child reports each stage it reaches by writing to the process's
//!   stderr handle itself, not through `eprintln!`, which libtest's output
//!   capture would hold (and the crash discard) unless the child runs with
//!   `--nocapture`. Stderr is unbuffered, so a report is in the pipe before
//!   the next line of the child runs, however the child was invoked. Its last
//!   report is the report written immediately before [`crash_at`] waits. The
//!   cache's own `tracing` events (a publication waiting out a held file, a
//!   warning) go to the same handle.
//! - Every other way the child can stop on its own is a panic (a failed
//!   `expect`, an error the child turns into a panic). Its message reaches the
//!   parent either way: on stderr with `--nocapture`, otherwise in libtest's
//!   failure report on stdout, which the child prints before it exits 101.
//! - The parent, [`run`], captures both streams and the exit status, and
//!   [`Exited::assert_crashed_at`] accepts the death only when the child
//!   reported reaching the expected point, the parent killed it, and the OS
//!   reports that kill's status. An early exit never satisfies the protocol.
//!   Otherwise its message says which of those failed, the child's last
//!   stage, the status decoded, how long the child ran, both streams, and
//!   what the child left on disk.
//!
//! A child that dies with no report past its start therefore names a cause
//! outside it: it was terminated, or the runtime never reached its code.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Marks a stage report on the child's stderr.
const STAGE: &str = "ovstorage-cache crash child stage: ";

/// The stage [`crash_at`] reports, followed by the point's name.
const WAITING_AT: &str = "waiting for termination at ";

/// Put the cache's `tracing` events on stderr beside the stage reports.
pub fn init() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    stage("started");
}

/// Report on stderr that the child has reached `name`. Written to the stderr
/// handle itself, so libtest's output capture never holds it.
pub fn stage(name: &str) {
    use std::io::Write as _;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{STAGE}{name}");
    let _ = stderr.flush();
}

/// Report reaching `point` and stay in this stack frame until the parent
/// kills the process: no drop runs, the kernel releases its locks, and SQLite
/// discards any open transaction. A spurious unpark cannot resume the caller.
pub fn crash_at(point: &str) -> ! {
    stage(&format!("{WAITING_AT}{point}"));
    loop {
        std::thread::park();
    }
}

/// A crash child that has exited, and what it printed.
pub struct Exited {
    pub pid: u32,
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
    killed_at: Option<String>,
}

/// Run `child` (this test binary, set up as a crash child) with its stdin
/// closed and both output streams captured. Kill it only after it reports
/// waiting at `point`, and return once it has exited. One that is still
/// running after `wait` is killed and fails the test.
pub fn run(mut child: Command, wait: Duration, point: &str) -> Exited {
    let started = Instant::now();
    let mut child = child
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the crash child");
    let pid = child.id();
    let stdout = drain(child.stdout.take());
    let (ready_tx, ready_rx) = mpsc::channel();
    let expected = format!("{STAGE}{WAITING_AT}{point}");
    let stderr = drain_stderr(child.stderr.take(), expected, ready_tx);
    // Polled rather than waited on, so a child that never exits is killed
    // through its handle on every platform instead of outliving the test.
    let deadline = started + wait;
    let mut killed_at = None;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the crash child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "the crash child did not exit within {wait:?}\n--- child stdout\n{}\n--- child stderr\n{}",
                stdout.join().expect("crash child stdout"),
                stderr.join().expect("crash child stderr")
            );
        }
        if killed_at.is_none() && ready_rx.try_recv().is_ok() {
            child
                .kill()
                .expect("kill the child waiting at its crash point");
            killed_at = Some(point.to_owned());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let elapsed = started.elapsed();
    Exited {
        pid,
        status,
        stdout: stdout.join().expect("crash child stdout"),
        stderr: stderr.join().expect("crash child stderr"),
        elapsed,
        killed_at,
    }
}

impl Exited {
    /// The stages the child reported, in order.
    fn stages(&self) -> Vec<&str> {
        self.stderr
            .lines()
            .filter_map(|line| line.split_once(STAGE).map(|(_, stage)| stage))
            .collect()
    }

    /// Check that the parent killed the child waiting at `point`. On failure the
    /// message carries everything the child reported and `residue()`, a
    /// description of what it left behind.
    pub fn assert_crashed_at(&self, point: &str, residue: impl FnOnce() -> String) {
        let stages = self.stages();
        let reached = stages
            .iter()
            .any(|stage| stage.strip_prefix(WAITING_AT) == Some(point));
        let killed = self.killed_at.as_deref() == Some(point) && died_by_kill(self.status);
        if reached && killed {
            return;
        }
        let verdict = if reached {
            format!(
                "the crash child reported waiting at {point}, but its termination was not \
                 the parent's kill at that point: requested kill at {:?}, OS reports {} \
                 (expected {KILL_STATUS})",
                self.killed_at,
                describe(self.status)
            )
        } else {
            format!(
                "the crash child ended before it reached {point}: it exited with {}; its \
                 last reported stage was {:?}",
                describe(self.status),
                stages.last().copied().unwrap_or("none, not even its start")
            )
        };
        panic!(
            "{verdict}\nthe child, pid {}, ran for {:?}\n--- what the child left\n{}\n--- child stdout\n{}\n--- child stderr\n{}",
            self.pid,
            self.elapsed,
            residue(),
            self.stdout,
            self.stderr
        );
    }
}

/// Every file and directory under `root`, depth first in name order, one per
/// line with its size, for a failure message. A walk that fails says where.
pub fn listing(root: &Path) -> String {
    fn walk(dir: &Path, out: &mut String) {
        let mut entries: Vec<_> = match std::fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(Result::ok).collect(),
            Err(error) => {
                let _ = writeln!(out, "{}: unreadable: {error}", dir.display());
                return;
            }
        };
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            match entry.metadata() {
                Ok(meta) if meta.is_dir() => {
                    let _ = writeln!(out, "{}/", path.display());
                    walk(&path, out);
                }
                Ok(meta) => {
                    let _ = writeln!(out, "{} ({} bytes)", path.display(), meta.len());
                }
                Err(error) => {
                    let _ = writeln!(out, "{}: {error}", path.display());
                }
            }
        }
    }
    let mut out = String::new();
    walk(root, &mut out);
    out
}

/// The status `Child::kill` gives on this platform, for messages.
#[cfg(unix)]
const KILL_STATUS: &str = "SIGKILL";
/// Rust's `Child::kill` calls `TerminateProcess` with exit code 1.
#[cfg(windows)]
const KILL_STATUS: &str = "exit code 1 (TerminateProcess)";

fn died_by_kill(status: ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(libc::SIGKILL)
    }
    #[cfg(windows)]
    {
        status.code() == Some(1)
    }
}

/// `status` in the terms that tell its causes apart.
fn describe(status: ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return format!("signal {signal}");
        }
    }
    let Some(code) = status.code() else {
        return format!("{status:?}");
    };
    // An NTSTATUS reads in hex; a small code is a process's own exit code.
    let meaning = match code as u32 {
        101 => " (libtest: a test failed)",
        0xC000_0409 => " (STATUS_STACK_BUFFER_OVERRUN: __fastfail, as abort raises)",
        0xC000_00FD => " (STATUS_STACK_OVERFLOW)",
        0xC000_0005 => " (STATUS_ACCESS_VIOLATION)",
        0xC000_013A => " (STATUS_CONTROL_C_EXIT)",
        _ => "",
    };
    format!("exit code {code} ({:#010x}){meaning}", code as u32)
}

/// Read `pipe` to EOF on a thread of its own, so the child never blocks on a
/// full pipe while it is being waited on.
fn drain(pipe: Option<impl Read + Send + 'static>) -> JoinHandle<String> {
    let mut pipe = pipe.expect("a piped child stream");
    std::thread::Builder::new()
        .name("ovs-crash-out".to_owned())
        .spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
        .expect("failed to spawn thread")
}

/// Preserve stderr while notifying the parent as soon as the child's exact
/// readiness line arrives. Reading through EOF first would deadlock: the
/// child keeps stderr open while waiting for the parent to terminate it.
fn drain_stderr(
    pipe: Option<impl Read + Send + 'static>,
    expected: String,
    ready: mpsc::Sender<()>,
) -> JoinHandle<String> {
    let mut pipe = BufReader::new(pipe.expect("a piped child stderr"));
    std::thread::Builder::new()
        .name("ovs-crash-err".to_owned())
        .spawn(move || {
            let mut text = String::new();
            let mut line = Vec::new();
            loop {
                line.clear();
                match pipe.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let decoded = String::from_utf8_lossy(&line);
                        if decoded.trim_end() == expected {
                            let _ = ready.send(());
                        }
                        text.push_str(&decoded);
                    }
                }
            }
            text
        })
        .expect("failed to spawn thread")
}
