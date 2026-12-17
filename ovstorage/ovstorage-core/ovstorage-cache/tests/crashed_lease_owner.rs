// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A process that crashes while it holds a lease must stop pinning the blob,
//! even while some other process over the same roots stays alive.
//!
//! A lease counts itself in `cache_entries.lease_count`, and a crash skips the
//! release, so the count outlives its holder. Recovery is what clears such a
//! count. Before the fix it only cleared counts wholesale, and only when its
//! scan of the process sentinels found no other live process. A cache root
//! that always has some process open, such as a broker running beside short
//! lived CLIs, therefore never clears a crashed process's count: the blob stays
//! pinned and over budget for good.
//!
//! The fix accounts leases per owner. Recovery subtracts what a dead owner
//! held, whatever else is alive, and leaves live owners' counts alone. Here a
//! surviving child process opens the roots first and stays blocked on stdin
//! throughout. A second child then opens the same roots, publishes and leases
//! a blob, and is killed with the lease held, so no drop runs and the kernel
//! releases its flocks. This test then opens the cache with a one-byte budget,
//! which recovers and evicts, and checks that the crashed child's blob is
//! reclaimed while the survivor is still running.
//!
//! The survivor has to open before the crash child: an open is itself a
//! recovery, and one that found the crash child dead and no other process live
//! would clear the count the old way and prove nothing.
//!
//! These tests spawn this test binary as the children. A fork briefly holds
//! copies of every descriptor the parent has open, including other tests'
//! flocked files, so they live in a binary of their own rather than among the
//! unit tests, whose lock assertions a concurrent fork could upset.

mod crash_child;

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

/// Bound on the OS releasing a dead child's locks. Unix drops a flock as the
/// process dies; Windows releases LockFileEx locks "in a timely manner", not
/// necessarily before a wait on the process returns.
const LOCK_RELEASE_WAIT: Duration = Duration::from_secs(5);

/// The test that plays a child when [`CHILD_ROLE`] is set.
const CHILD_TEST: &str = "recovery_owner_child";

/// Environment variable that turns [`recovery_owner_child`] from a no-op into
/// a child, and the roles it may name.
const CHILD_ROLE: &str = "OVSTORAGE_CACHE_TEST_RECOVERY_OWNER_ROLE";
const ROLE_LEASE_THEN_WAIT: &str = "lease-then-wait";
const ROLE_STAY_ALIVE: &str = "stay-alive";

/// The root a child opens its cache over.
const CHILD_CACHE_ROOT: &str = "OVSTORAGE_CACHE_TEST_RECOVERY_OWNER_CACHE_ROOT";

/// Marks a child's reports on stdout. libtest may print the test name earlier
/// on the same line, so it is matched anywhere in a line.
const REPORT: &str = "ovstorage-cache-recovery-owner-child: ";

/// What the crash child publishes and leases.
const LEASED_TARGET: &str = "file://leased-by-a-crashed-process";
const LEASED_BODY: &[u8] = b"bytes a process leased and then crashed holding";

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

/// Where the cache keeps `cas_key`'s blob: `sha256/<first two>/<rest>`.
fn cas_path(store_dir: &Path, cas_key: &str) -> PathBuf {
    store_dir
        .join("sha256")
        .join(&cas_key[..2])
        .join(&cas_key[2..])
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

/// Wait until the only sentinels still held are the ones in `live`: a dead
/// child's lock is gone once the OS has released it.
fn await_dead_locks_released(state_dir: &Path, live: &[PathBuf]) {
    let deadline = Instant::now() + LOCK_RELEASE_WAIT;
    loop {
        let held = held_sentinels(state_dir);
        if held.iter().all(|path| live.contains(path)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "precondition: the crashed child's sentinel is still locked \
             {LOCK_RELEASE_WAIT:?} after it died: {held:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn report(event: &str) {
    println!("{REPORT}{event}");
    let _ = io::stdout().flush();
}

/// The children's half of the test here; a no-op unless [`spawn_child`]
/// started this binary for it.
#[test]
fn recovery_owner_child() {
    let Some(role) = std::env::var_os(CHILD_ROLE) else {
        return;
    };
    let path = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| panic!("recovery-owner child: {name} is not set"))
    };
    let config = CacheConfig {
        cache_root: path(CHILD_CACHE_ROOT),
    };
    match role.to_str() {
        Some(ROLE_LEASE_THEN_WAIT) => lease_then_wait(config),
        Some(ROLE_STAY_ALIVE) => stay_alive(config),
        other => panic!("unknown recovery-owner child role {other:?}"),
    }
}

/// The point [`lease_then_wait`] dies at.
const LEASE_HELD: &str = "its lease held";

/// Publish and lease [`LEASED_BODY`], then crash with the lease held. Any
/// failure before the crash point panics instead, which the parent tells apart.
fn lease_then_wait(config: CacheConfig) {
    crash_child::init();
    let cache = Cache::open(config).expect("crash child: open");
    crash_child::stage("cache open");
    let entry = cache
        .put(LEASED_TARGET, LEASED_BODY)
        .expect("crash child: put");
    crash_child::stage("published");
    let _lease = cache
        .lease(&entry.cas_key)
        .expect("crash child: lease")
        .expect("crash child: the blob it just published is tracked");
    // A real crash: no drop runs, so the lease is never released.
    crash_child::crash_at(LEASE_HELD);
}

/// Open the cache, report, and stay open until stdin closes.
fn stay_alive(config: CacheConfig) {
    let cache = Cache::open(config).expect("surviving child: open");
    report("ready");
    for line in io::stdin().lines() {
        if line.is_err() {
            break;
        }
    }
    drop(cache);
}

/// This test binary, set up to run as a child in `role` over `config`.
fn child_command(config: &CacheConfig, role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this test binary's path"));
    command
        .args([CHILD_TEST, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD_ROLE, role)
        .env(CHILD_CACHE_ROOT, &config.cache_root);
    command
}

/// A child that opens the roots and stays alive, blocked on stdin, until
/// [`Survivor::release`] or its drop.
struct Survivor {
    child: Child,
    commands: Option<ChildStdin>,
    reports: mpsc::Receiver<String>,
}

impl Survivor {
    /// Start the survivor and wait until it has opened the cache.
    fn spawn(config: &CacheConfig) -> Self {
        // Its stderr is not drained here, so it goes where this test's goes.
        let mut child = child_command(config, ROLE_STAY_ALIVE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn the surviving child");
        let stdout = child.stdout.take().expect("survivor stdout");
        let (tx, reports) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-survivor-reports".into())
            .spawn(move || {
                // Drain to EOF so the survivor never blocks on a full pipe.
                for line in BufReader::new(stdout).lines().map_while(io::Result::ok) {
                    if let Some((_, report)) = line.split_once(REPORT) {
                        let _ = tx.send(report.to_string());
                    }
                }
            })
            .expect("spawn the survivor's report reader");
        let commands = child.stdin.take();
        let survivor = Self {
            child,
            commands,
            reports,
        };
        match survivor.reports.recv_timeout(CHILD_WAIT) {
            Ok(report) if report == "ready" => survivor,
            // Disconnected with no report: the child ran no test, so check
            // that CHILD_TEST still names the test.
            other => panic!("the surviving child did not open the cache: {other:?}"),
        }
    }

    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Close the survivor's stdin and wait for it to exit cleanly.
    fn release(mut self) {
        self.commands = None;
        match self.reports.recv_timeout(CHILD_WAIT) {
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
            other => panic!("the surviving child did not exit once released: {other:?}"),
        }
        // Its stdout has closed, so it has exited and this returns at once.
        let status = self.child.wait().expect("reap the surviving child");
        assert!(status.success(), "the surviving child failed: {status}");
    }
}

impl Drop for Survivor {
    fn drop(&mut self) {
        // A failed assertion must not leave the survivor waiting on stdin.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run the crash child over `config` and return once the parent has killed it
/// while it holds its lease.
fn crash_while_leasing(config: &CacheConfig) {
    let exited = crash_child::run(
        child_command(config, ROLE_LEASE_THEN_WAIT),
        CHILD_WAIT,
        LEASE_HELD,
    );
    exited.assert_crashed_at(LEASE_HELD, || crash_child::listing(&config.cache_root));
}

#[test]
fn a_crashed_processs_lease_stops_pinning_its_blob_while_another_process_stays_alive() {
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cas_key = sha256_hex(LEASED_BODY);
    let blob = cas_path(&config.store_dir(), &cas_key);

    let mut survivor = Survivor::spawn(&config);
    let survivors = held_sentinels(&config.state_dir());
    assert!(
        !survivors.is_empty(),
        "precondition: the surviving child holds a live process sentinel"
    );
    crash_while_leasing(&config);
    await_dead_locks_released(&config.state_dir(), &survivors);
    assert!(
        blob.exists(),
        "precondition: the crash child published its blob"
    );
    assert_eq!(
        lease_count(&config.state_dir(), &cas_key),
        Some(1),
        "precondition: the crash child's lease is committed and was never released"
    );
    assert!(
        survivor.is_running(),
        "precondition: the surviving child is still running"
    );

    // Recovers, then evicts every blob nothing pins.
    let cache = Cache::open_with_options(
        config.clone(),
        CacheOptions {
            max_bytes: Some(1),
            ..CacheOptions::default()
        },
    )
    .unwrap();
    cache.gc().unwrap();

    let count = lease_count(&config.state_dir(), &cas_key);
    assert!(
        !blob.exists(),
        "#774: the blob {} a crashed process leased is still pinned against eviction \
         (lease_count {count:?}) because another process stayed alive; recovery must \
         reap a dead owner's lease whatever else is running",
        blob.display()
    );
    assert!(
        count.is_none_or(|count| count == 0),
        "#774: the crashed process's lease is still counted after recovery and \
         eviction (lease_count {count:?})"
    );
    assert!(
        survivor.is_running(),
        "the surviving child must stay alive across the recovery, or this test raced \
         nothing"
    );
    drop(cache);
    survivor.release();
}
