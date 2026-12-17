// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `purge_corrupt_cas` removes a blob that failed verification, unless a
//! lease or pin holds it. Between its pin check and its unlink lies a window:
//! if a sibling cache's `lease()` could commit there, the purge would go on to
//! unlink a file the sibling now holds a lease over, and a raw `lease()`
//! caller would be left holding a dead path.
//!
//! The purge closes that window by running the row drop, the pin check, the
//! unlink and the untrack in one IMMEDIATE transaction. `lease()` takes the
//! same cross-process SQLite write lock for its existence probe and
//! increment, so a sibling either commits first, and the pin check sees its
//! lease and leaves the file alone, or blocks until the purge commits and then
//! finds no tracking row. `lookup` resolves and leases through the same lock,
//! so a raw `lease()` is the narrowest caller to race and the one used here.
//!
//! `purge_seam` fires after the pin check, just before the unlink, while the
//! purge holds the write lock. A sibling started from it must block there.
//!
//! Each race test pins two things. First, the sibling is still waiting when
//! the window closes. A fix that only narrows the window, such as a second pin
//! check just before the unlink, would still let the lease commit inside it
//! and leave the same gap after that check; the final state alone would
//! accept it. Second, the final state, which holds under either ordering: a
//! granted lease names a readable, tracked file, and an ungranted one leaves
//! the blob purged.
//!
//! The in-process sibling is a second `Cache` over the same roots, so a lock
//! scoped to this process (the registry or the shared `CacheProcess`) would
//! hold it off too. Such a lock is not enough, because siblings are usually
//! other processes. One case re-runs this test binary as the sibling, so only
//! a lock other processes honour, SQLite's write lock, passes it.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// How long a seam lets the competitor run. An unguarded lease would commit
/// well inside it; the sibling is instead still waiting for the purge's write
/// lock when it expires, so this only sets how long the window stays open.
const WINDOW: Duration = Duration::from_millis(300);

/// Bound on a competitor starting, and on it finishing once the window has
/// closed.
const FINISH: Duration = TEST_EVENT_BOUND;

/// Bytes both targets publish, so they share one CAS blob.
const BODY: &[u8] = b"shared bytes the purge will find corrupt";

/// The cross-process test. With [`SIBLING_ROOT_ENV`] set it plays the sibling.
const PROCESS_TEST: &str = "purge_does_not_unlink_a_blob_a_sibling_process_leased_in_the_window";

/// The temp root the sibling process opens its cache under.
const SIBLING_ROOT_ENV: &str = "OVSTORAGE_CACHE_757_SIBLING_ROOT";

/// The CAS key the sibling process leases.
const SIBLING_KEY_ENV: &str = "OVSTORAGE_CACHE_757_SIBLING_KEY";

/// Marks the sibling process's reports on stdout. libtest may print the test
/// name earlier on the same line, so it is matched anywhere in a line.
const REPORT: &str = "ovstorage-cache-757-sibling: ";

/// A competitor started inside a seam and collected with bounded waits only.
enum Raced<T> {
    Done(T),
    Pending(mpsc::Receiver<T>),
}

impl<T: Send + 'static> Raced<T> {
    /// Run `competitor` on its own thread and wait up to [`WINDOW`] for it.
    /// Never run it on the seam's thread: that thread holds the write lock
    /// the competitor needs.
    fn start(competitor: impl FnOnce() -> T + Send + 'static) -> Self {
        let (started_tx, started_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-race-sibling".into())
            .spawn(move || {
                let _ = started_tx.send(());
                let _ = tx.send(competitor());
            })
            .expect("spawn sibling thread");
        // Open the window only once the thread runs, so a slow spawn on a
        // loaded runner cannot pass for the sibling being held off.
        started_rx
            .recv_timeout(FINISH)
            .expect("sibling thread started");
        match rx.recv_timeout(WINDOW) {
            Ok(value) => Self::Done(value),
            Err(mpsc::RecvTimeoutError::Timeout) => Self::Pending(rx),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("sibling thread panicked"),
        }
    }

    /// The competitor's result, waiting at most [`FINISH`] more for it.
    fn finish(self) -> T {
        match self {
            Self::Done(value) => value,
            Self::Pending(rx) => rx
                .recv_timeout(FINISH)
                .expect("sibling finished once the purge window closed"),
        }
    }
}

/// How the shared blob is damaged so that reading `file://a` quarantines it.
#[derive(Clone, Copy)]
enum Damage {
    /// Same length, different bytes: only `verify_checksums_on_read` sees it.
    SameLength,
    /// Truncated: the size check alone sees it.
    Truncated,
}

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

fn open_cache(root: &Path, damage: Damage) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            verify_checksums_on_read: matches!(damage, Damage::SameLength),
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

/// Publish [`BODY`] under `file://a` and `file://b`, so both name one blob.
fn shared_blob(cache: &Cache) -> ByteCacheEntry {
    let first = cache.put("file://a", BODY).unwrap();
    let second = cache.put("file://b", BODY).unwrap();
    assert_eq!(first.cas_key, second.cas_key, "both targets share one blob");
    first
}

fn damage_blob(path: &Path, damage: Damage) {
    let bytes = match damage {
        Damage::SameLength => BODY.iter().rev().copied().collect(),
        Damage::Truncated => BODY[..BODY.len() / 2].to_vec(),
    };
    assert_ne!(bytes, BODY);
    damage_cas_blob(path, &bytes);
}

/// `cache_entries.lease_count` for `cas_key`, or `None` if it is untracked.
fn tracked_lease_count(cache: &Cache, cas_key: &str) -> Option<i64> {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

/// Whether `resolved_target` still has an `entries` row.
fn has_entries_row(cache: &Cache, resolved_target: &str) -> bool {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE resolved_target = ?1)",
            params![resolved_target],
            |row| row.get(0),
        )
        .unwrap()
}

/// Read `file://a`, whose blob is damaged, so the purge runs, and start
/// `competitor` from its seam. Returns what the competitor got, once it was
/// shown to be held off for the whole window.
fn purge_racing<T, F>(cache: &Cache, entry: &ByteCacheEntry, competitor: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let competitor = Mutex::new(Some(competitor));
    let raced: Arc<Mutex<Option<Raced<T>>>> = Arc::new(Mutex::new(None));
    let seam_raced = Arc::clone(&raced);
    let seam_key = entry.cas_key.clone();
    cache.set_purge_seam(Arc::new(move |cas_key| {
        if cas_key != seam_key {
            return;
        }
        if let Some(competitor) = competitor.lock().expect("competitor slot").take() {
            *seam_raced.lock().expect("raced slot") = Some(Raced::start(competitor));
        }
    }));

    let read = cache.get("file://a");
    // The purge found the blob unpinned and reached its unlink.
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "purge",
        "get(file://a)",
        &read,
    );
    assert_eq!(
        read.unwrap(),
        None,
        "reading the damaged blob quarantines it"
    );
    // A sibling that finished inside the window got in between the pin check
    // and the unlink, whatever the final state looks like afterwards.
    assert!(
        matches!(raced, Raced::Pending(_)),
        "#757: a sibling lease() committed while the purge sat between its pin \
         check and its unlink; the purge must hold the write lock across that span"
    );
    raced.finish()
}

/// The state the purge left, checked while the sibling still holds whatever
/// it was granted.
fn assert_final_state(cache: &Cache, entry: &ByteCacheEntry, granted: bool) {
    if granted {
        assert!(
            fs::read(&entry.path).is_ok(),
            "#757: a sibling lease() committed inside the corrupt-blob purge \
             window, then the purge unlinked the leased file {}",
            entry.path.display()
        );
        assert!(
            tracked_lease_count(cache, &entry.cas_key).is_some_and(|count| count >= 1),
            "#757: the purge dropped the tracking row of a blob under a live lease"
        );
    } else {
        // The sibling waited the purge out, so the purge must have finished
        // the job: a corrupt blob nobody holds is gone.
        assert!(!entry.path.exists(), "the unleased corrupt blob is purged");
        assert_eq!(
            tracked_lease_count(cache, &entry.cas_key),
            None,
            "the purged blob is untracked"
        );
    }
}

/// Quarantine `file://a`'s damaged blob while a sibling cache leases the same
/// key (as a raw `lease()` caller holding `file://b`'s key would) inside the
/// purge's window.
fn purge_against_sibling_lease(damage: Damage) {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), damage);
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let entry = shared_blob(&cache);
    damage_blob(&entry.path, damage);

    let racer = Arc::clone(&sibling);
    let cas_key = entry.cas_key.clone();
    let lease =
        purge_racing(&cache, &entry, move || racer.lease(&cas_key)).expect("sibling lease call");
    assert_final_state(&cache, &entry, lease.is_some());
}

#[test]
fn purge_does_not_unlink_a_blob_a_sibling_leased_in_the_window() {
    purge_against_sibling_lease(Damage::SameLength);
}

#[test]
fn size_mismatch_purge_does_not_unlink_a_blob_a_sibling_leased_in_the_window() {
    // The same window, reached through the size check rather than the hash:
    // both quarantine triggers end in the one purge.
    purge_against_sibling_lease(Damage::Truncated);
}

/// A sibling cache in another process: this test binary re-run as the
/// sibling role of [`PROCESS_TEST`]. It takes commands on stdin (`go` leases,
/// EOF releases and exits) and reports on stdout.
struct SiblingProcess {
    child: Child,
    commands: Option<ChildStdin>,
    reports: mpsc::Receiver<String>,
}

impl SiblingProcess {
    /// Start the sibling and wait until it has opened the cache, so the purge
    /// window only has to cover its `lease()` call.
    fn spawn(root: &Path, cas_key: &str) -> Self {
        let module = module_path!().split_once("::").unwrap().1;
        let mut child = Command::new(std::env::current_exe().expect("current test binary"))
            .args([
                &format!("{module}::{PROCESS_TEST}"),
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SIBLING_ROOT_ENV, root)
            .env(SIBLING_KEY_ENV, cas_key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the sibling process");
        let stdout = child.stdout.take().expect("sibling stdout");
        let (tx, reports) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-race-sibling-reports".into())
            .spawn(move || {
                // Drain to EOF so the sibling never blocks on a full pipe.
                for line in BufReader::new(stdout).lines().map_while(io::Result::ok) {
                    if let Some((_, report)) = line.split_once(REPORT) {
                        let _ = tx.send(report.to_string());
                    }
                }
            })
            .expect("spawn the report reader");
        let commands = child.stdin.take();
        let sibling = Self {
            child,
            commands,
            reports,
        };
        match sibling.reports.recv_timeout(FINISH) {
            Ok(report) if report == "ready" => sibling,
            // Disconnected with no report: the child ran no test, so check
            // that PROCESS_TEST still names the test.
            other => panic!("the sibling process did not open the cache: {other:?}"),
        }
    }

    /// Have the sibling call `lease()`. Its report: `leased`, `missed` or
    /// `failed: ..`, or `None` if it gave none in time.
    fn lease(&mut self) -> Option<String> {
        let commands = self.commands.as_mut().expect("sibling not released");
        writeln!(commands, "go").expect("signal the sibling process");
        self.reports.recv_timeout(FINISH).ok()
    }

    /// Close the sibling's stdin, which drops its lease, and wait for it to
    /// exit cleanly.
    fn release(mut self) {
        self.commands = None;
        match self.reports.recv_timeout(FINISH) {
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
            other => panic!("the sibling process did not exit once released: {other:?}"),
        }
        // Its stdout has closed, so it has exited and this returns at once.
        let status = self.child.wait().expect("reap the sibling process");
        assert!(status.success(), "the sibling process failed: {status}");
    }
}

impl Drop for SiblingProcess {
    fn drop(&mut self) {
        // A failed assertion must not leave the sibling waiting on stdin.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The sibling process's side of [`PROCESS_TEST`]: open the cache, lease on
/// `go`, report the outcome, and hold the lease until stdin closes.
fn sibling_process_role(root: &Path, cas_key: &str) {
    let report = |event: &str| println!("{REPORT}{event}");
    let sibling = Cache::open(config(root)).expect("the sibling process opens the cache");
    report("ready");
    let mut commands = io::stdin().lines();
    if !matches!(commands.next(), Some(Ok(command)) if command == "go") {
        return;
    }
    let lease = match sibling.lease(cas_key) {
        Ok(Some(lease)) => {
            report("leased");
            Some(lease)
        }
        Ok(None) => {
            report("missed");
            None
        }
        Err(error) => {
            report(&format!("failed: {error}"));
            None
        }
    };
    // Hold the lease while the parent checks the final state.
    while commands.next().is_some_and(|line| line.is_ok()) {}
    drop(lease);
}

#[test]
fn purge_does_not_unlink_a_blob_a_sibling_process_leased_in_the_window() {
    // The same race against a sibling in another process, which a lock scoped
    // to this process (the registry, the shared `CacheProcess`) cannot reach.
    if let (Some(root), Ok(cas_key)) = (
        std::env::var_os(SIBLING_ROOT_ENV),
        std::env::var(SIBLING_KEY_ENV),
    ) {
        sibling_process_role(Path::new(&root), &cas_key);
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let entry = shared_blob(&cache);
    // Started before the damage, so its open-time recovery sees a sound blob.
    let mut sibling = SiblingProcess::spawn(temp.path(), &entry.cas_key);
    damage_blob(&entry.path, Damage::SameLength);

    let (report, sibling) = purge_racing(&cache, &entry, move || (sibling.lease(), sibling));
    let granted = match report.as_deref() {
        Some("leased") => true,
        Some("missed") => false,
        other => panic!("the sibling process's lease() call: {other:?}"),
    };
    assert_final_state(&cache, &entry, granted);
    sibling.release();
}

#[test]
fn purge_keeps_a_blob_leased_before_the_corruption_is_seen() {
    // Control: the pin check is what stops a purge from pulling a file out
    // from under a reader. A lease that commits before it must keep its file,
    // and the purge must not reach its unlink at all. The check runs inside
    // the purge's transaction, so this pins that it still sees a lease
    // committed beforehand. The pin spares only the blob: the purge still
    // commits the drop of the target's row, so the target stops resolving to
    // bytes known to be corrupt and later reads miss and refetch.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entry = shared_blob(&cache);
    let lease = sibling
        .lease(&entry.cas_key)
        .unwrap()
        .expect("the shared blob is tracked");
    damage_blob(&entry.path, Damage::SameLength);

    let fired = Arc::new(AtomicBool::new(false));
    let seam_fired = Arc::clone(&fired);
    cache.set_purge_seam(Arc::new(move |_cas_key| {
        seam_fired.store(true, Ordering::SeqCst);
    }));

    assert_eq!(cache.get("file://a").unwrap(), None);
    assert!(
        !fired.load(Ordering::SeqCst),
        "a leased blob never reaches the purge's unlink"
    );
    assert!(
        fs::read(&entry.path).is_ok(),
        "a blob leased before the purge stays readable"
    );
    assert_eq!(tracked_lease_count(&cache, &lease.cas_key), Some(1));
    assert!(
        !has_entries_row(&cache, &entry.resolved_target),
        "a purge that found the corrupt blob pinned left {}'s row naming it; the \
         row drop must commit even when the pin stops the unlink",
        entry.resolved_target
    );
}

#[test]
fn lease_after_the_purge_finds_no_blob() {
    // Control: with no competitor the purge removes the file and its tracking
    // row together, so a later lease on the key reports a miss instead of
    // pinning a path that is gone, and the sibling target self-heals.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entry = shared_blob(&cache);
    damage_blob(&entry.path, Damage::SameLength);

    assert_eq!(cache.get("file://a").unwrap(), None);
    assert!(!entry.path.exists(), "the corrupt blob is purged");
    assert_eq!(tracked_lease_count(&cache, &entry.cas_key), None);
    assert!(
        sibling.lease(&entry.cas_key).unwrap().is_none(),
        "no lease is granted on a purged blob"
    );
    assert_eq!(sibling.get("file://b").unwrap(), None);
}
