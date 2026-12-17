// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The last in-process `Arc<CacheProcess>` drop raced by a
//! `Cache::open` on the same roots.
//!
//! When the last `CacheProcess` drops, the registry's `Weak` is already dead,
//! so an open landing during the drop builds a fresh `CacheProcess`: a new
//! lease owner, with a sentinel of its own. When sentinels were named by pid,
//! that open re-opened and locked the very `processes/<pid>.lock` the drop was
//! about to unlink, and a drop that released the flock before unlinking let
//! the open lock the old file in between and then lose it to the unlink: a
//! live cache with nothing under `processes/`, which a sibling's recovery
//! takes for dead.
//!
//! Sentinels are now named by owner, so the open locks a path of its own,
//! which the drop never touches, and it never waits on the dying owner's
//! lock. The drop still unlinks while it holds the flock and only then
//! releases it, the protocol every sentinel holder follows. The race test
//! pins all three: the open finishes inside the drop's window, the live
//! cache ends up with a held sentinel the drop left alone, and the drop still
//! held its flock when it reached the unlink. With no other owner ever taking
//! the path, only that last probe, made from inside the drop, can show the
//! order.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::*;
use crate::lease::{SENTINEL_DROP_SEAM, SentinelDropSeam};

/// Bound on waits that must end promptly: the competing open finishing
/// inside the drop's window, which takes milliseconds when it waits on
/// nothing the drop holds, and the drop and the open finishing afterwards.
const BOUNDED: Duration = TEST_EVENT_BOUND;

/// Serializes this module's tests: the drop seam is one process-global slot.
static SEAM_SLOT: Mutex<()> = Mutex::new(());

/// Arms [`SENTINEL_DROP_SEAM`] for one test and disarms it on drop, panics
/// included, so a failed test cannot leave the global seam armed for others.
struct ArmedDropSeam {
    _serial: MutexGuard<'static, ()>,
}

impl ArmedDropSeam {
    fn arm(seam: SentinelDropSeam) -> Self {
        let serial = SEAM_SLOT.lock().unwrap_or_else(PoisonError::into_inner);
        *SENTINEL_DROP_SEAM
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(seam);
        Self { _serial: serial }
    }
}

impl Drop for ArmedDropSeam {
    fn drop(&mut self) {
        *SENTINEL_DROP_SEAM
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

fn test_config(temp: &tempfile::TempDir) -> CacheConfig {
    CacheConfig {
        cache_root: temp.path().join("cache"),
    }
}

/// The sentinel of `cache`'s lease owner, spelled as `Cache::open` does.
fn sentinel_of(cache: &Cache) -> PathBuf {
    cache
        .state_dir
        .join("processes")
        .join(format!("{}.lock", cache.process.owner()))
}

/// Whether a seam call is for `ours`. The global seam fires for every cache
/// in the test binary; it compares the parent directory canonically in case
/// the sentinel path is ever stored in canonical form.
fn is_our_sentinel(seen: &Path, ours: &Path) -> bool {
    seen.file_name() == ours.file_name()
        && seen.parent().and_then(|dir| dir.canonicalize().ok())
            == ours.parent().and_then(|dir| dir.canonicalize().ok())
}

/// Whether some live owner holds `path`'s flock: a fresh descriptor cannot
/// take it. flock is per open file description, so a holder in this same
/// process still blocks the probe.
fn sentinel_is_held(path: &Path) -> bool {
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open sentinel probe");
    lock_is_held(&probe)
}

/// [`sentinel_is_held`] for use inside the drop seam, where a panic would
/// unwind out of `Drop` on the dropping thread and surface only as the
/// bounded "drop did not finish" timeout. A path it cannot open counts as
/// not held.
fn sentinel_is_held_in_seam(path: &Path) -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map(|probe| lock_is_held(&probe))
        .unwrap_or(false)
}

/// The test that plays the recovering sibling process when its root is set.
const RECOVERY_CHILD_TEST: &str = "byte::race_sentinel_drop::sentinel_drop_recovery_child";
const RECOVERY_CHILD_CACHE_ROOT: &str = "OVSTORAGE_CACHE_TEST_SENTINEL_DROP_CACHE_ROOT";
const RECOVERY_CHILD_REPORT: &str = "ovstorage-cache-sentinel-drop-child: recovered";

/// Bound on the child process starting, recovering and exiting. It starts this
/// test binary afresh, which a loaded machine can make slow.
const CHILD_WAIT: Duration = Duration::from_secs(60);

/// The recovering sibling: a no-op unless [`recover_in_child_process`] started
/// this binary for it. Its open and its `recover()` each run a recovery that
/// takes back every count it finds under an owner whose sentinel is gone.
#[test]
fn sentinel_drop_recovery_child() {
    let Some(cache_root) = std::env::var_os(RECOVERY_CHILD_CACHE_ROOT) else {
        return;
    };
    let cache = Cache::open(CacheConfig {
        cache_root: cache_root.into(),
    })
    .expect("recovery child: open");
    cache.recover().expect("recovery child: recover");
    println!("{RECOVERY_CHILD_REPORT}");
}

/// Open and recover `config`'s root from another process, and wait for it.
fn recover_in_child_process(config: &CacheConfig) {
    let mut child = Command::new(std::env::current_exe().expect("this test binary's path"))
        .args([
            RECOVERY_CHILD_TEST,
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(RECOVERY_CHILD_CACHE_ROOT, &config.cache_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the recovering child");
    let deadline = Instant::now() + CHILD_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the recovering child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the recovering child did not exit within {CHILD_WAIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The child prints a few lines, well under a pipe's buffer, so reading
    // after it exits cannot have stalled it.
    let mut stdout = String::new();
    let mut stderr = String::new();
    let _ = child
        .stdout
        .take()
        .map(|mut out| out.read_to_string(&mut stdout));
    let _ = child
        .stderr
        .take()
        .map(|mut err| err.read_to_string(&mut stderr));
    assert!(
        status.success() && stdout.contains(RECOVERY_CHILD_REPORT),
        "the recovering child failed: {status:?}\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
    );
}

/// `cas_key`'s `cache_entries.lease_count`, read straight from the index.
fn lease_count(state_dir: &Path, cas_key: &str) -> Option<i64> {
    Connection::open(state_dir.join("index.sqlite"))
        .unwrap()
        .query_row(
            "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn open_during_last_sentinel_drop_keeps_the_new_owners_sentinel() {
    // An open landing in the last drop builds a new owner. Were it to share
    // the dying owner's sentinel path, as when sentinels were named by pid, it
    // would block on the old file until the drop let go, and a drop that
    // unlocked before it unlinked would let it lock the old file and then
    // delete it from under it: a live cache with nothing under `processes/`,
    // which a sibling process's recovery judges dead (and so takes its live
    // leases back).
    //
    // The seam fires just before the unlink, with the drop holding the flock,
    // and starts the open there on its own thread. The open takes a sentinel
    // of its own, so it must finish while the seam still holds the drop:
    // waiting on the old file would keep it from finishing until the seam
    // gave up. The final checks require the drop to have removed only its own
    // sentinel, and the live cache to hold its. The seam also records
    // whether the drop still held the flock when it got there, which pins the
    // unlink-before-unlock order itself.
    let temp = tempfile::tempdir().unwrap();
    let config = test_config(&temp);
    let cache = Cache::open(config.clone()).unwrap();
    let sentinel = sentinel_of(&cache);
    assert!(
        sentinel_is_held(&sentinel),
        "setup: the first cache holds its sentinel"
    );

    let child_config = config.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let held_at_seam = Arc::new(AtomicBool::new(false));
    let opened_in_window = Arc::new(AtomicBool::new(false));
    let (opened_tx, opened_rx) = mpsc::channel::<Result<Cache>>();
    let seam_fired = Arc::clone(&fired);
    let seam_held = Arc::clone(&held_at_seam);
    let seam_opened = Arc::clone(&opened_in_window);
    let seam_sentinel = sentinel.clone();
    let _armed = ArmedDropSeam::arm(Arc::new(move |path: &Path| {
        // Once only: the reopened cache's own drop fires this seam again.
        if !is_our_sentinel(path, &seam_sentinel) || seam_fired.swap(true, Ordering::SeqCst) {
            return;
        }
        // Probed before the open is spawned, so the open's own lock cannot
        // be mistaken for the dropper's.
        seam_held.store(sentinel_is_held_in_seam(path), Ordering::SeqCst);
        let config = config.clone();
        let opened_tx = opened_tx.clone();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = opened_tx.send(Cache::open(config));
            let _ = done_tx.send(());
        });
        seam_opened.store(done_rx.recv_timeout(BOUNDED).is_ok(), Ordering::SeqCst);
    }));

    // Dropped on a helper thread so a drop that deadlocks against the blocked
    // open fails this test instead of hanging the run.
    let (dropped_tx, dropped_rx) = mpsc::channel();
    std::thread::spawn(move || {
        drop(cache);
        let _ = dropped_tx.send(());
    });
    dropped_rx
        .recv_timeout(BOUNDED * 2)
        .expect("the last cache drop did not finish");
    assert!(
        fired.load(Ordering::SeqCst),
        "setup: the drop seam never fired for this test's sentinel, so no open raced the drop"
    );
    let reopened = opened_rx
        .recv_timeout(BOUNDED)
        .expect("the racing open did not finish")
        .expect("the racing open failed");

    assert!(
        opened_in_window.load(Ordering::SeqCst),
        "an open during the last drop waited on the dying owner's sentinel; a \
         new owner must take a sentinel of its own"
    );
    let reopened_sentinel = sentinel_of(&reopened);
    assert_ne!(
        reopened_sentinel, sentinel,
        "the open during the drop must be a new owner with a sentinel of its own"
    );
    assert!(
        !sentinel.exists(),
        "the last drop must remove its own sentinel, {}",
        sentinel.display()
    );
    assert!(
        reopened_sentinel.exists() && sentinel_is_held(&reopened_sentinel),
        "the live cache's sentinel {} must be on disk and held; a sibling's \
         recovery takes an owner with none for dead",
        reopened_sentinel.display()
    );
    assert!(
        held_at_seam.load(Ordering::SeqCst),
        "the drop released the sentinel's flock before unlinking it"
    );

    // What a lost sentinel costs: another process's recovery takes the owner
    // for dead and takes the live cache's lease counts back. So lease through
    // the reopened cache and have a sibling process open and recover the
    // roots.
    let entry = reopened
        .put(
            "file://leased-across-a-sibling-recovery",
            b"leased by the reopened cache",
        )
        .unwrap();
    let lease = reopened
        .lease(&entry.cas_key)
        .unwrap()
        .expect("lease the blob just published");
    recover_in_child_process(&child_config);
    assert_eq!(
        lease_count(&child_config.state_dir(), &entry.cas_key),
        Some(1),
        "#776: a sibling process's recovery took back the lease count of the cache \
         that reopened during the last sentinel drop, as if its owner were dead"
    );
    assert!(
        fs::read(&entry.path).is_ok(),
        "the leased blob must stay readable across the sibling's recovery"
    );
    drop(lease);
    drop(reopened);
}

#[test]
fn last_sentinel_drop_unlinks_and_a_later_open_relocks() {
    // Control: the same drop with the open after it rather than inside it.
    // A clean last drop still removes the sentinel, so nothing is left for a
    // recovery to probe, and the next open creates and holds a fresh one for
    // a new owner. Counting the seam's calls also proves the filter matches
    // this test's sentinel, so the race test cannot pass because its seam
    // silently never fired.
    let temp = tempfile::tempdir().unwrap();
    let config = test_config(&temp);
    let cache = Cache::open(config.clone()).unwrap();
    let sentinel = sentinel_of(&cache);

    let fired = Arc::new(AtomicUsize::new(0));
    let seam_fired = Arc::clone(&fired);
    let seam_sentinel = sentinel.clone();
    let armed = ArmedDropSeam::arm(Arc::new(move |path: &Path| {
        if is_our_sentinel(path, &seam_sentinel) {
            seam_fired.fetch_add(1, Ordering::SeqCst);
        }
    }));
    drop(cache);
    drop(armed);

    assert_eq!(
        fired.load(Ordering::SeqCst),
        1,
        "the drop seam fires once, for this test's sentinel"
    );
    assert!(
        !sentinel.exists(),
        "a clean last drop removes {}",
        sentinel.display()
    );
    let reopened = Cache::open(config).unwrap();
    let reopened_sentinel = sentinel_of(&reopened);
    assert_ne!(reopened_sentinel, sentinel, "a later open is a new owner");
    assert!(
        reopened_sentinel.exists() && sentinel_is_held(&reopened_sentinel),
        "a later open creates and holds a fresh sentinel at {}",
        reopened_sentinel.display()
    );
    drop(reopened);
}
