// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A dropped [`Lease`] gives its count back by decrementing
//! `cache_entries.lease_count`, and eviction, pruning and recovery all leave a
//! blob alone while that count is above zero. The failure, before the fix: a
//! release ran as an autocommit on a fresh connection and discarded its error.
//! A release the database refused (the write lock held past the busy timeout,
//! a full disk, an I/O error) then left the count one too high for good, and
//! the blob stayed pinned with no lease out. Only a full reset of every count
//! cleared it, and that reset ran only on a process's first open of the roots
//! while no other process had them open. An always-on sibling, such as a
//! broker, kept it from ever running.
//!
//! So the release runs one IMMEDIATE transaction with a short busy timeout of
//! its own (1 s), and a release that still fails is not
//! dropped. It is queued on the lease's `CacheProcess`:
//! - the next write by any cache sharing that `CacheProcess` drains the queue
//!   first, on that cache's own connection;
//! - the `CacheProcess` drains it once more when it drops;
//! - a release still queued after that belongs to an owner that is gone, and
//!   the next recovery reaps it.
//!
//! Most tests make the release fail through `set_lease_release_fault`, which
//! refuses it the way a failed write would. Each checks that the fault really
//! refused a release, so none passes because its release simply went through.
//! Two tests instead hold the real write lock on a second connection. One
//! shows that the release gives up behind it instead of stalling the thread
//! that drops the lease for SQLite's default 5 s; the other holds it while a
//! lookup drains a queued release first, to show the drain gives up as soon
//! as that release would on its own connection, ahead of the lookup's own
//! wait. Neither puts a clock on the wait it is about: SQLite's busy handler
//! gives up by the sleeps it has asked for, not by the time they took, so on
//! a loaded host a correct 1 s wait can take 2 s and a correct 6 s one 12 s,
//! and a bound tight enough to catch the regression (a release or a drain
//! waiting the connection's 5 s) fails there too. Instead each attempt to run
//! a release reports, through `set_lease_release_attempt_seam`, the busy
//! timeout in effect on the connection it runs on, and the tests assert
//! that: a drain that waited the connection's 5 s reports 5 s, however long
//! the host took.
//!
//! Eviction is the observable. The budget has room for either blob alone but
//! not both, and the released blob is made the least recently used. Once its
//! count is back to zero, the next put evicts it rather than the newer blob;
//! while the count is stuck, eviction skips it and takes the newer blob.
//!
//! The reaping test needs a sibling in another process. Without one,
//! reopening the roots after the owner has gone is this process's first open
//! with no other live process, and a recovery that zeroes every count on such
//! an open (as recovery did before leases were tracked per owner) would hide
//! the lost release: the test would pass without the release ever being
//! settled. A second cache in this process cannot play the sibling, because it
//! would share the owner's `CacheProcess` and keep the owner from ever going
//! away. So the test re-runs this binary as a child that keeps a cache over
//! the same roots open from before the lease until after the checks, as a
//! broker would.

use std::io::{self, BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::*;

/// The blob whose lease is released, then made the least recently used.
const OLDER: &[u8] = b"older bytes, leased and then released";
const OLDER_TARGET: &str = "file://race-778/older";

/// The blob whose put pushes the cache over its budget.
const NEWER: &[u8] = b"newer bytes that push the cache past its cap";
const NEWER_TARGET: &str = "file://race-778/newer";

/// Room for either blob alone but not both, so putting [`NEWER`] after
/// [`OLDER`] evicts exactly one of them.
const BUDGET: u64 = (OLDER.len() + NEWER.len()) as u64 - 1;

/// How long the two write-lock tests' second connection holds the lock at
/// most. Both tests end the hold as soon as the call they watch returns, so a
/// passing run never waits for it; it is what bounds a regression that never
/// gives up on the lock, so it is as short as the correct waits allow. A drain
/// and a lookup together sleep 6 s nominally, and SQLite's busy handler lets
/// a loaded host stretch that (1.7 to 1.9 times on hosted macOS runners), so
/// this leaves five times the nominal wait before the holder would let go
/// early and fail the test for the wrong reason. A hold that does run out is
/// reported as such by [`WriteLockHolder::release`].
const HOLD: Duration = Duration::from_secs(30);

// The write-lock tests check that a release waited under
// `LEASE_RELEASE_BUSY_TIMEOUT` and not under `INDEX_BUSY_TIMEOUT`; that means
// nothing unless the first is the shorter.
const _: () = assert!(LEASE_RELEASE_BUSY_TIMEOUT.as_millis() < INDEX_BUSY_TIMEOUT.as_millis());

/// Bound on waits that end promptly when the code is right: a holder taking
/// the lock, a sibling process starting or exiting.
const BOUNDED: Duration = TEST_EVENT_BOUND;

/// The cross-process test. With [`SIBLING_ROOT_ENV`] set it plays the sibling.
const PROCESS_TEST: &str =
    "a_release_refused_until_its_owner_went_away_is_reaped_while_a_sibling_process_stays_open";

/// The temp root the sibling process opens its cache under.
const SIBLING_ROOT_ENV: &str = "OVSTORAGE_CACHE_778_SIBLING_ROOT";

/// Marks the sibling process's reports on stdout. libtest may print the test
/// name earlier on the same line, so it is matched anywhere in a line.
const REPORT: &str = "ovstorage-cache-778-sibling: ";

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

/// A cache over `root` capped at [`BUDGET`].
fn open_capped(root: &Path) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            max_bytes: Some(BUDGET),
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

/// Make `cache` refuse the first `refusals` releases of `cas_key`, and count
/// the ones it refused. Other keys, and later releases, go through.
fn refuse_releases(cache: &Cache, cas_key: &str, refusals: usize) -> Arc<AtomicUsize> {
    let refused = Arc::new(AtomicUsize::new(0));
    let fault_refused = Arc::clone(&refused);
    let key = cas_key.to_string();
    cache.set_lease_release_fault(Arc::new(move |released| {
        released == key
            && fault_refused
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                    (count < refusals).then_some(count + 1)
                })
                .is_ok()
    }));
    refused
}

/// The busy timeout each attempt to release one key ran under, in order: the
/// attempt made when the lease drops, on a connection of its own, then each
/// retry a drain makes on the cache's connection. The write-lock tests read
/// this where a clock would mislead them. One per cache: the seam it installs
/// is the cache's single attempt seam, so a second recorder would replace the
/// first and starve it.
struct ReleaseAttempts(Arc<Mutex<Vec<Duration>>>);

impl ReleaseAttempts {
    /// Start recording the attempts to release `cas_key` on `cache`, which
    /// must not have a recorder yet.
    fn record(cache: &Cache, cas_key: &str) -> Self {
        let attempts: Arc<Mutex<Vec<Duration>>> = Arc::default();
        let recorded = Arc::clone(&attempts);
        let key = cas_key.to_string();
        // Checked and installed under one lock, so two recorders racing for
        // the same cache cannot both see an empty slot.
        let mut slot = cache.lease_release_attempt_seam.lock().expect("seam lock");
        assert!(
            slot.is_none(),
            "one release-attempt recorder per cache: a second would replace the first's seam"
        );
        *slot = Some(Arc::new(move |attempt: &LeaseReleaseAttempt| {
            if attempt.cas_key == key {
                // The seam also fires from the cache's drop, which runs while
                // a failed assertion unwinds; a poisoned lock must not turn
                // that failure into an abort.
                recorded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(attempt.busy_timeout);
            }
        }));
        drop(slot);
        Self(attempts)
    }

    /// The attempts so far. A copy, so no lock is held across an assertion.
    fn so_far(&self) -> Vec<Duration> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// `cache_entries.lease_count` for `cas_key`, or `None` if it is untracked.
fn tracked_lease_count(cache: &Cache, cas_key: &str) -> Option<i64> {
    lease_count_in(&cache.conn().unwrap(), cas_key)
}

/// [`tracked_lease_count`] read straight from the index, for when no cache
/// over the roots is open. Opening one would run recovery first.
fn lease_count_on_disk(state_dir: &Path, cas_key: &str) -> Option<i64> {
    lease_count_in(
        &Connection::open(state_dir.join("index.sqlite")).unwrap(),
        cas_key,
    )
}

fn lease_count_in(conn: &Connection, cas_key: &str) -> Option<i64> {
    conn.query_row(
        "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
        params![cas_key],
        |row| row.get(0),
    )
    .optional()
    .unwrap()
}

/// Make `resolved_target` the first victim eviction considers.
fn make_least_recently_used(cache: &Cache, resolved_target: &str) {
    let updated = cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE entries SET last_access_unix_ms = 0, updated_unix_ms = 0 \
             WHERE resolved_target = ?1",
            params![resolved_target],
        )
        .unwrap();
    assert_eq!(updated, 1, "setup: {resolved_target} has an entries row");
}

/// Put [`NEWER`] through `capped`, which overflows [`BUDGET`], and check that
/// eviction took `older` (least recently used, its lease released) and kept
/// the newer blob.
fn assert_next_put_evicts(capped: &Cache, older: &ByteCacheEntry) {
    make_least_recently_used(capped, &older.resolved_target);
    capped.put(NEWER_TARGET, NEWER).unwrap();
    let count = tracked_lease_count(capped, &older.cas_key);
    assert!(
        matches!(count, None | Some(0)),
        "#778: a lease release the database refused was never retried: after \
         the next write the released blob still has lease_count {count:?}, so \
         it stays pinned with no lease out"
    );
    assert!(
        !older.path.exists(),
        "#778: eviction kept the least recently used blob {} as if a lease \
         still pinned it, though its only lease was dropped",
        older.path.display()
    );
    assert_eq!(
        capped.get(NEWER_TARGET).unwrap().as_deref(),
        Some(NEWER),
        "#778: eviction took the newer blob in place of the released one"
    );
}

#[test]
fn a_release_the_database_refused_is_retried_by_the_next_write() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path());
    let older = cache.put(OLDER_TARGET, OLDER).unwrap();
    let lease = cache
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    let refused = refuse_releases(&cache, &older.cas_key, 1);

    drop(lease);
    assert_eq!(
        refused.load(Ordering::SeqCst),
        1,
        "setup: the fault refused the lease's release"
    );

    assert_next_put_evicts(&cache, &older);
}

#[test]
fn a_release_the_database_refused_is_retried_by_a_sibling_cache_of_the_same_owner() {
    // The queue belongs to the lease's owner, not to the cache that minted
    // the lease: a lease can outlive its cache, and any cache sharing the
    // owner can drain the queue.
    let temp = tempfile::tempdir().unwrap();
    let minter = Cache::open(config(temp.path())).unwrap();
    let capped = open_capped(temp.path());
    assert!(
        Arc::ptr_eq(&minter.process, &capped.process),
        "setup: both caches share one CacheProcess"
    );
    let older = minter.put(OLDER_TARGET, OLDER).unwrap();
    let lease = minter
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    let refused = refuse_releases(&minter, &older.cas_key, 1);

    drop(lease);
    assert_eq!(
        refused.load(Ordering::SeqCst),
        1,
        "setup: the fault refused the lease's release"
    );

    assert_next_put_evicts(&capped, &older);
}

#[test]
fn a_release_still_queued_when_its_owner_drops_is_drained_by_the_drop() {
    // No cache over the roots writes again before the owner goes away, so
    // only the owner's own drop can retry the release. The count is read
    // straight from the index: opening a cache would run recovery first.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let older = cache.put(OLDER_TARGET, OLDER).unwrap();
    let lease = cache
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    let refused = refuse_releases(&cache, &older.cas_key, 1);

    drop(lease);
    assert_eq!(
        refused.load(Ordering::SeqCst),
        1,
        "setup: the fault refused the lease's release"
    );
    let owner = Arc::downgrade(&cache.process);
    drop(cache);
    assert!(
        owner.upgrade().is_none(),
        "setup: the owner dropped with its last cache and lease"
    );

    let count = lease_count_on_disk(&config(temp.path()).state_dir(), &older.cas_key);
    assert_eq!(
        count,
        Some(0),
        "#778: a refused release was still queued when its owner dropped, and \
         the drop did not retry it, so the released blob keeps lease_count \
         {count:?}"
    );
}

/// A sibling cache in another process: this test binary re-run as the
/// sibling role of [`PROCESS_TEST`]. It opens a cache over the roots, reports
/// `ready` on stdout, and keeps the cache open until its stdin closes.
struct SiblingProcess {
    child: Child,
    commands: Option<ChildStdin>,
    reports: mpsc::Receiver<String>,
}

impl SiblingProcess {
    /// Start the sibling and wait until it has opened its cache.
    fn spawn(root: &Path) -> Self {
        let module = module_path!().split_once("::").unwrap().1;
        let mut child = Command::new(std::env::current_exe().expect("current test binary"))
            .args([
                &format!("{module}::{PROCESS_TEST}"),
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SIBLING_ROOT_ENV, root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the sibling process");
        let stdout = child.stdout.take().expect("sibling stdout");
        let (tx, reports) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-release-sibling-reports".into())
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
        match sibling.reports.recv_timeout(BOUNDED) {
            Ok(report) if report == "ready" => sibling,
            // Disconnected with no report: the child ran no test, so check
            // that PROCESS_TEST still names the test.
            other => panic!("the sibling process did not open the cache: {other:?}"),
        }
    }

    /// Whether the sibling is still running, and so still has the roots open.
    fn is_running(&mut self) -> bool {
        self.child
            .try_wait()
            .expect("poll the sibling process")
            .is_none()
    }

    /// Close the sibling's stdin, which drops its cache, and wait for it to
    /// exit cleanly.
    fn release(mut self) {
        self.commands = None;
        match self.reports.recv_timeout(BOUNDED) {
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

/// The sibling process's side of [`PROCESS_TEST`]: open a cache over the
/// roots and hold it open until stdin closes.
fn sibling_process_role(root: &Path) {
    let sibling = Cache::open(config(root)).expect("the sibling process opens the cache");
    println!("{REPORT}ready");
    for _ in io::stdin().lines().map_while(io::Result::ok) {}
    drop(sibling);
}

#[test]
fn a_release_refused_until_its_owner_went_away_is_reaped_while_a_sibling_process_stays_open() {
    if let Some(root) = std::env::var_os(SIBLING_ROOT_ENV) {
        sibling_process_role(Path::new(&root));
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let older = cache.put(OLDER_TARGET, OLDER).unwrap();
    // Open before the lease and until after the checks, as an always-on
    // sibling would be.
    let mut sibling = SiblingProcess::spawn(temp.path());
    let lease = cache
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    // Every release of this key is refused, so if the owner's drop retries
    // it through the same fault, that retry fails too and only recovery is
    // left to settle it. Either way the count must not outlive the owner.
    let refused = refuse_releases(&cache, &older.cas_key, usize::MAX);

    drop(lease);
    assert!(
        refused.load(Ordering::SeqCst) >= 1,
        "setup: the fault refused the lease's release"
    );
    let owner = Arc::downgrade(&cache.process);
    drop(cache);
    assert!(
        owner.upgrade().is_none(),
        "setup: the owner went away with its last cache and lease"
    );

    // A new owner in this process, with no fault installed. The old owner's
    // sentinel went with it.
    let reopened = open_capped(temp.path());
    assert!(
        sibling.is_running(),
        "setup: the sibling process kept the roots open across the reopen"
    );
    let count = tracked_lease_count(&reopened, &older.cas_key);
    assert_eq!(
        count,
        Some(0),
        "#778: a release refused until its owner went away was not reaped by \
         the next open's recovery while a sibling process kept the roots open; \
         the released blob keeps lease_count {count:?}"
    );
    assert_next_put_evicts(&reopened, &older);
    sibling.release();
}

/// Holds SQLite's write lock on a connection of its own, as a sibling's
/// long write would, until released or until its hold runs out.
struct WriteLockHolder {
    release: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    /// Set by the holder's thread if its hold ran out before it was released.
    lapsed: Arc<AtomicBool>,
}

impl WriteLockHolder {
    /// Take the write lock on `db` for at most [`HOLD`], and return once it
    /// is held.
    fn hold(db: &Path) -> Self {
        let hold = HOLD;
        let db = db.to_path_buf();
        let (held_tx, held) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let lapsed = Arc::new(AtomicBool::new(false));
        let thread_lapsed = Arc::clone(&lapsed);
        let thread = std::thread::Builder::new()
            .name("ovs-release-write-lock".into())
            .spawn(move || {
                let conn = Connection::open(&db).expect("open the holder's connection");
                conn.execute_batch("BEGIN IMMEDIATE")
                    .expect("take the write lock");
                let _ = held_tx.send(());
                // Ends early on release, or when the holder is dropped.
                if released.recv_timeout(hold) == Err(mpsc::RecvTimeoutError::Timeout) {
                    thread_lapsed.store(true, Ordering::SeqCst);
                }
                conn.execute_batch("COMMIT")
                    .expect("release the write lock");
            })
            .expect("spawn the write-lock holder");
        held.recv_timeout(BOUNDED)
            .expect("the holder took the write lock");
        Self {
            release: Some(release),
            thread: Some(thread),
            lapsed,
        }
    }

    /// Let go of the write lock and wait until it is released. Reports
    /// whether the hold had already run out, which means the watched call
    /// returned only because the holder let go, not because it gave up.
    fn release(mut self) -> bool {
        self.finish();
        self.lapsed.load(Ordering::SeqCst)
    }

    fn finish(&mut self) {
        drop(self.release.take());
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the write-lock holder");
        }
    }
}

impl Drop for WriteLockHolder {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Dropping a lease behind another connection's write lock waits for the lock
/// only [`LEASE_RELEASE_BUSY_TIMEOUT`], then queues the decrement: the
/// dropping thread is never stalled for the connection's
/// [`INDEX_BUSY_TIMEOUT`]. The attempt seam shows which timeout the release
/// waited under, and the count shows it queued rather than settling.
#[test]
fn a_release_behind_a_held_write_lock_gives_up_quickly_and_is_retried_by_the_next_write() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let older = cache.put(OLDER_TARGET, OLDER).unwrap();
    let lease = cache
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    let attempts = ReleaseAttempts::record(&cache, &older.cas_key);

    let holder = WriteLockHolder::hold(&config(temp.path()).state_dir().join("index.sqlite"));
    drop(lease);
    let while_held = tracked_lease_count(&cache, &older.cas_key);
    let lapsed = holder.release();

    assert_eq!(
        attempts.so_far(),
        vec![LEASE_RELEASE_BUSY_TIMEOUT],
        "dropping a lease behind another connection's write lock must wait for the lock \
         no longer than a release's own busy timeout, not the connection's \
         {INDEX_BUSY_TIMEOUT:?}, and queue the decrement"
    );
    assert!(
        !lapsed,
        "dropping the lease returned only once the holder's {HOLD:?} ran out: the release \
         waited for the lock instead of giving up"
    );
    assert_eq!(
        while_held,
        Some(1),
        "the release gave up behind the held write lock, so its count stays until the \
         next write drains it"
    );
    cache.put(NEWER_TARGET, NEWER).unwrap();
    assert_eq!(
        tracked_lease_count(&cache, &older.cas_key),
        Some(0),
        "#778: the release that gave up behind the held write lock was not \
         retried by the next write"
    );
}

#[test]
fn draining_a_queued_release_costs_a_lookup_behind_a_held_lock_at_most_a_release_timeout() {
    // A release the index refused is drained at the start of its owner's next
    // write, on that cache's own connection, ahead of the write's own
    // transaction. Behind a write lock a sibling holds for long, as it did when
    // the release was refused, the drain is refused again. Waiting the
    // connection's own 5 s busy timeout for that would hold up the write by a
    // full busy timeout before the write began its own wait: a lookup behind
    // the lock gave up after about 10 s instead of 5. The drain waits only as
    // long as the release did on its own connection, and gives the connection
    // its own busy timeout back before the write starts.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let older = cache.put(OLDER_TARGET, OLDER).unwrap();
    let lease = cache
        .lease(&older.cas_key)
        .unwrap()
        .expect("the older blob is tracked");
    let attempts = ReleaseAttempts::record(&cache, &older.cas_key);
    let refused = refuse_releases(&cache, &older.cas_key, 1);
    drop(lease);
    assert_eq!(
        refused.load(Ordering::SeqCst),
        1,
        "setup: the fault refused the lease's release, so it is queued"
    );

    let holder = WriteLockHolder::hold(&config(temp.path()).state_dir().join("index.sqlite"));
    let started = Instant::now();
    let looked_up = cache.lookup(OLDER_TARGET).map(|hit| hit.is_some());
    let took = started.elapsed();
    let lapsed = holder.release();

    assert_eq!(
        attempts.so_far(),
        vec![LEASE_RELEASE_BUSY_TIMEOUT, LEASE_RELEASE_BUSY_TIMEOUT],
        "with a release queued, the drain's retry of it must wait for the write lock no \
         longer than the release did on its own connection, not the connection's \
         {INDEX_BUSY_TIMEOUT:?}, ahead of the lookup's own wait"
    );
    assert!(
        !lapsed,
        "the lookup returned only once the holder's {HOLD:?} ran out: the drain or the \
         lookup's own write waited for the lock instead of giving up"
    );
    assert!(
        looked_up.is_err(),
        "setup: the lookup's own write must be refused behind the held lock, as the \
         drain's is ({looked_up:?})"
    );
    assert!(
        took >= INDEX_BUSY_TIMEOUT,
        "a lookup behind a held write lock gave up after {took:?}, before its own write \
         could have waited the connection's {INDEX_BUSY_TIMEOUT:?}: the drain left the \
         connection on the shorter timeout"
    );
    let busy_timeout_ms: u64 = cache
        .conn()
        .unwrap()
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        u128::from(busy_timeout_ms),
        INDEX_BUSY_TIMEOUT.as_millis(),
        "the drain must give the cache's connection its own busy timeout back"
    );

    // The release the drain could not settle stays queued, and the next write
    // settles it.
    cache.put(NEWER_TARGET, NEWER).unwrap();
    assert_eq!(
        tracked_lease_count(&cache, &older.cas_key),
        Some(0),
        "the release refused behind the held write lock must stay queued for the next write"
    );
    assert_eq!(
        attempts.so_far().len(),
        3,
        "the next write retried the queued release once more"
    );
}
