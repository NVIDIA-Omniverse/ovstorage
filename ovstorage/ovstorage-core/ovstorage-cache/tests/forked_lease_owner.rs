// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A child forked from a process that has the cache open is not that
//! process's lease owner.
//!
//! An owner is one `CacheProcess`, minted per canonical state dir by the
//! process's sentinel registry, and recovery judges its leases by its
//! sentinel alone. `fork()` copies the registry, the owner and the sentinel's
//! descriptor into the child, and the child's descriptor shares the parent's
//! open file description, so it shares the parent's flock too. So:
//!
//! - a child that opens the cache must not be handed the parent's owner from
//!   the registry it inherited. Counted under the parent's id, its leases read
//!   as dead once the parent's last cache drops (which unlinks the sentinel
//!   and releases the shared lock), and the next recovery anywhere takes them
//!   back while the child still holds them;
//! - a child that drops what it inherited must leave the parent's state alone.
//!   Releasing an inherited lease gives back a count the parent's own copy
//!   still holds, and dropping the inherited owner unlinked and unlocked the
//!   parent's sentinel, after which the next recovery takes back every lease
//!   the parent holds. Dropping an inherited cache removed the parent's
//!   staging dir.
//!
//! An owner records the process that minted it. A child that opens the cache
//! mints an owner of its own, and an inherited owner, cache or lease dropped
//! in the child gives back nothing and removes nothing.
//!
//! The test re-runs this binary as a child that opens the cache and forks;
//! the grandchild plays the forked child. Only that single-purpose child ever
//! forks: a fork of this test process would copy every other test's threads'
//! state and descriptors. The grandchild leaves with `_exit`, so it runs none
//! of the destructors or libtest teardown that belong to its parent's copy.

#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fs2::FileExt;
use ovstorage_cache::{Cache, CacheConfig, CacheOptions};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

/// Bound on a child starting, reporting, or exiting. Each starts this test
/// binary afresh and opens a cache, which a loaded machine can make slow.
const CHILD_WAIT: Duration = Duration::from_secs(60);

/// The test that plays the forking child when [`CHILD_ROLE`] is set.
const CHILD_TEST: &str = "forked_owner_child";

/// Environment variable that turns [`forked_owner_child`] from a no-op into
/// the forking child, and the roles it may name.
const CHILD_ROLE: &str = "OVSTORAGE_CACHE_TEST_FORKED_OWNER_ROLE";
const ROLE_FORKED_CHILD_LEASES: &str = "forked-child-leases";
const ROLE_FORKED_CHILD_DROPS: &str = "forked-child-drops-what-it-inherited";

/// The root the children open their caches over.
const CHILD_CACHE_ROOT: &str = "OVSTORAGE_CACHE_TEST_FORKED_OWNER_CACHE_ROOT";

/// Marks a child's reports on stdout. libtest may print the test name earlier
/// on the same line, so it is matched anywhere in a line.
const REPORT: &str = "ovstorage-cache-forked-owner-child: ";

/// The blob the children lease. This test publishes it first.
const LEASED_TARGET: &str = "file://leased-across-a-fork";
const LEASED_BODY: &[u8] = b"bytes leased by a process that forks, or by its child";

fn config(temp: &tempfile::TempDir) -> CacheConfig {
    CacheConfig {
        cache_root: temp.path().join("cache"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `cache_entries.lease_count` for `cas_key`, read straight from the index,
/// or `None` if it is untracked.
fn lease_count(state_dir: &Path, cas_key: &str) -> Option<i64> {
    let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
    conn.query_row(
        "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
        params![cas_key],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}

/// Every owner's count on `cas_key`, read straight from the index.
fn owner_counts(state_dir: &Path, cas_key: &str) -> Vec<i64> {
    let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
    let mut statement = conn
        .prepare("SELECT count FROM cas_leases WHERE cas_key = ?1 ORDER BY owner")
        .unwrap();
    statement
        .query_map(params![cas_key], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// The process sentinels under `state_dir` that a live holder has locked.
/// Each probe that takes a lock releases it at once.
fn held_sentinels(state_dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(state_dir.join("processes"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "lock"))
        .filter(|path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .is_ok_and(|probe| match probe.try_lock_exclusive() {
                    Ok(()) => {
                        let _ = FileExt::unlock(&probe);
                        false
                    }
                    Err(_) => true,
                })
        })
        .collect()
}

/// The instance staging dirs under `cache_root`: one per open cache.
fn staging_dirs(cache_root: &Path) -> usize {
    let store_dir = CacheConfig::new(cache_root).store_dir();
    fs::read_dir(store_dir.join("staging"))
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
        .count()
}

fn report(event: &str) {
    println!("{REPORT}{event}");
    let _ = io::stdout().flush();
}

/// Read every line until stdin closes.
fn wait_for_stdin_to_close() {
    for line in io::stdin().lines() {
        if line.is_err() {
            break;
        }
    }
}

/// Fork. Returns `None` in the child and the child's pid in the parent.
fn fork() -> Option<libc::pid_t> {
    // Flushed first, so the child does not carry a copy of anything still
    // buffered to print it a second time.
    let _ = io::stdout().flush();
    // SAFETY: called from the only thread of this child process that does
    // anything (libtest's main thread is blocked waiting for this test). The
    // forked child only opens files, uses SQLite on connections it opens
    // itself, takes locks no other thread held at the fork, and leaves with
    // `_exit`.
    match unsafe { libc::fork() } {
        -1 => panic!("fork: {}", io::Error::last_os_error()),
        0 => None,
        pid => Some(pid),
    }
}

/// Leave the forked child without running any destructor or atexit handler:
/// everything it inherited is its parent's to tear down.
fn exit_forked_child(code: i32) -> ! {
    let _ = io::stdout().flush();
    // SAFETY: `_exit` ends the process at once; nothing runs after it.
    unsafe { libc::_exit(code) }
}

/// The forking child's half of the tests here; a no-op unless [`spawn_child`]
/// started this binary for it.
#[test]
fn forked_owner_child() {
    let Some(role) = std::env::var_os(CHILD_ROLE) else {
        return;
    };
    let path = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| panic!("forked-owner child: {name} is not set"))
    };
    let config = CacheConfig {
        cache_root: path(CHILD_CACHE_ROOT),
    };
    match role.to_str() {
        Some(ROLE_FORKED_CHILD_LEASES) => forked_child_leases(config),
        Some(ROLE_FORKED_CHILD_DROPS) => forked_child_drops_what_it_inherited(config),
        other => panic!("unknown forked-owner child role {other:?}"),
    }
}

/// Open the cache and fork. The forked child opens the same roots, leases
/// [`LEASED_BODY`], reports `leased`, and holds the lease until stdin closes.
/// This process drops its cache, its owner's last reference, and reports
/// `dropped`.
fn forked_child_leases(config: CacheConfig) {
    let cache = Cache::open(config.clone()).expect("forking child: open");
    let Some(_forked) = fork() else {
        let held = Cache::open(config).and_then(|cache| {
            let lease = cache.lease(&sha256_hex(LEASED_BODY))?;
            Ok((cache, lease))
        });
        let held = match held {
            Ok((cache, Some(lease))) => (cache, lease),
            Ok((_, None)) => {
                report("missed");
                exit_forked_child(1);
            }
            Err(error) => {
                report(&format!("failed: {error}"));
                exit_forked_child(1);
            }
        };
        report("leased");
        wait_for_stdin_to_close();
        drop(held);
        report("released");
        exit_forked_child(0);
    };
    drop(cache);
    report("dropped");
}

/// Open the cache, lease [`LEASED_BODY`], and fork. The forked child drops the
/// lease and the cache it inherited, the inherited owner's last references
/// there, reports `dropped-inherited` and exits. This process waits for it,
/// reports `child-exited`, and holds its cache and lease until stdin closes.
fn forked_child_drops_what_it_inherited(config: CacheConfig) {
    let cache = Cache::open(config).expect("forking child: open");
    let lease = cache
        .lease(&sha256_hex(LEASED_BODY))
        .expect("forking child: lease")
        .expect("forking child: the blob is tracked");
    let Some(forked) = fork() else {
        drop(lease);
        drop(cache);
        report("dropped-inherited");
        exit_forked_child(0);
    };
    let mut status = 0;
    // SAFETY: waits for the child forked above; `status` outlives the call.
    let waited = unsafe { libc::waitpid(forked, &mut status, 0) };
    assert_eq!(waited, forked, "waitpid: {}", io::Error::last_os_error());
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the forked child failed: wait status {status:#x}"
    );
    report("child-exited");
    wait_for_stdin_to_close();
    drop(lease);
    drop(cache);
}

/// The forking child, run as this test binary in `role` over `config`, with
/// its reports collected from its stdout and its forked child's.
struct ForkingChild {
    child: Child,
    /// Its stdin, which its forked child inherits too. Kept out of `child` so
    /// waiting on the forking child does not close it.
    commands: Option<ChildStdin>,
    reports: mpsc::Receiver<String>,
}

impl ForkingChild {
    fn spawn(config: &CacheConfig, role: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().expect("this test binary's path"))
            .args([CHILD_TEST, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD_ROLE, role)
            .env(CHILD_CACHE_ROOT, &config.cache_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn the {role} child: {error}"));
        let stdout = child.stdout.take().expect("forking child stdout");
        let (tx, reports) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-forked-owner-reports".into())
            .spawn(move || {
                // Drain to EOF, which comes once the forking child and its
                // forked child have both exited: each holds the pipe.
                for line in BufReader::new(stdout).lines().map_while(io::Result::ok) {
                    if let Some((_, report)) = line.split_once(REPORT) {
                        let _ = tx.send(report.to_string());
                    }
                }
            })
            .expect("spawn the report reader");
        let commands = child.stdin.take();
        Self {
            child,
            commands,
            reports,
        }
    }

    /// The next report from either child.
    fn next_report(&self) -> String {
        self.reports
            .recv_timeout(CHILD_WAIT)
            .unwrap_or_else(|error| {
                panic!("no report from the forking child or its forked child: {error}")
            })
    }

    /// Wait for the forking child to exit, and check it succeeded.
    fn wait(&mut self) {
        let deadline = Instant::now() + CHILD_WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll the forking child") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the forking child did not exit within {CHILD_WAIT:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "the forking child failed: {status}");
    }

    /// Close stdin, which both children read to its end.
    fn close_stdin(&mut self) {
        self.commands = None;
    }

    /// Wait until both children have closed their stdout, so have exited,
    /// returning the reports they made on the way.
    fn wait_for_both_to_exit(&self) -> Vec<String> {
        let mut reports = Vec::new();
        loop {
            match self.reports.recv_timeout(CHILD_WAIT) {
                Ok(report) => reports.push(report),
                Err(mpsc::RecvTimeoutError::Disconnected) => return reports,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the children did not exit within {CHILD_WAIT:?}: {reports:?}")
                }
            }
        }
    }
}

impl Drop for ForkingChild {
    fn drop(&mut self) {
        // A failed assertion must not leave either child waiting on stdin:
        // closing it ends the forked child too.
        self.commands = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A cache over `config` capped at one byte: its open recovers and then
/// evicts every blob nothing pins.
fn open_capped(config: &CacheConfig) -> Cache {
    Cache::open_with_options(
        config.clone(),
        CacheOptions {
            max_bytes: Some(1),
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

#[test]
fn a_forked_childs_lease_survives_its_parent_dropping_its_cache() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    // A sibling process, played by this test, keeps its own cache open
    // throughout; its recovery is the one that must keep the child's lease.
    let sibling = Cache::open(config.clone()).unwrap();
    let entry = sibling.put(LEASED_TARGET, LEASED_BODY).unwrap();

    let mut forking = ForkingChild::spawn(&config, ROLE_FORKED_CHILD_LEASES);
    let mut reports = vec![forking.next_report(), forking.next_report()];
    reports.sort();
    assert_eq!(
        reports,
        ["dropped", "leased"],
        "the forked child must lease and its parent drop its cache"
    );
    forking.wait();
    assert_eq!(
        lease_count(&config.state_dir(), &entry.cas_key),
        Some(1),
        "precondition: the forked child's lease is counted"
    );

    let outcome = sibling.recover().unwrap();
    let count = lease_count(&config.state_dir(), &entry.cas_key);
    assert_eq!(
        count,
        Some(1),
        "a sibling's recovery took back the lease of a forked child that is still \
         holding it, once the parent it forked from dropped its cache: the child \
         counted it under the owner it inherited ({outcome:?})"
    );
    assert_eq!(
        owner_counts(&config.state_dir(), &entry.cas_key),
        vec![1],
        "the forked child's lease must stay counted under an owner of its own"
    );
    let capped = open_capped(&config);
    capped.gc().unwrap();
    assert!(
        entry.path.exists(),
        "eviction must not reclaim the blob a forked child still leases"
    );

    forking.close_stdin();
    let reports = forking.wait_for_both_to_exit();
    assert_eq!(
        reports,
        ["released"],
        "the forked child releases its lease once stdin closes"
    );
    capped.gc().unwrap();
    assert!(
        !entry.path.exists(),
        "once the forked child's lease is released, eviction reclaims the blob"
    );
}

#[test]
fn what_a_forked_child_inherited_leaves_its_parents_lease_and_sentinel_when_dropped() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let sibling = Cache::open(config.clone()).unwrap();
    let entry = sibling.put(LEASED_TARGET, LEASED_BODY).unwrap();

    let mut forking = ForkingChild::spawn(&config, ROLE_FORKED_CHILD_DROPS);
    assert_eq!(forking.next_report(), "dropped-inherited");
    assert_eq!(forking.next_report(), "child-exited");

    // The forking child is still running, holding its cache and its lease.
    assert_eq!(
        lease_count(&config.state_dir(), &entry.cas_key),
        Some(1),
        "a forked child dropping the lease it inherited gave back the count its \
         parent's own copy of the lease still holds"
    );
    assert_eq!(
        held_sentinels(&config.state_dir()).len(),
        2,
        "a forked child dropping the owner it inherited unlinked or released the \
         sentinel of the parent it forked from (only this test's own is held)"
    );
    assert_eq!(
        staging_dirs(&config.cache_root),
        2,
        "a forked child dropping the cache it inherited removed its parent's \
         staging dir"
    );
    let outcome = sibling.recover().unwrap();
    assert_eq!(
        lease_count(&config.state_dir(), &entry.cas_key),
        Some(1),
        "a sibling's recovery took back the lease of the process a child was \
         forked from ({outcome:?})"
    );
    let capped = open_capped(&config);
    capped.gc().unwrap();
    assert!(
        entry.path.exists(),
        "eviction must not reclaim the blob the forking process still leases"
    );

    forking.close_stdin();
    forking.wait();
    assert!(forking.wait_for_both_to_exit().is_empty());
    capped.gc().unwrap();
    assert!(
        !entry.path.exists(),
        "once the forking process releases its lease, eviction reclaims the blob"
    );
}
