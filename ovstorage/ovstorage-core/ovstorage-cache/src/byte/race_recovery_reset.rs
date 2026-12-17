// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recovery must not clear a lease that a live sibling takes while recovery
//! is deciding who is alive.
//!
//! Before the fix, the first open of a cache root in a process ran a recovery
//! that scanned the process sentinels under `processes/`, decided from that
//! scan whether any other process could still hold a lease, and if none
//! could, zeroed every `cache_entries.lease_count`. Nothing tied the decision
//! to the write. A sibling that leased a blob after the scan and before the
//! write lost its count, and from then on eviction and orphan reclaim treated
//! the blob as unpinned: they unlinked a file the sibling's lease promised
//! would stay readable.
//!
//! The fix puts the decision and the write in one IMMEDIATE transaction, and
//! accounts leases per owner so recovery only ever subtracts what a dead
//! owner held. `lease()` and `lookup()` count a lease under the same SQLite
//! write lock, so a sibling's lease is ordered either before the decision,
//! where recovery sees it and keeps it, or after the write, where nothing
//! clears it.
//!
//! The decision seam fires once recovery has decided which owners are dead
//! and before it acts on that decision. A competitor is started there on
//! another thread and waited for only up to a bounded window, so no test
//! hangs. Where the seam fires depends on whether there is anything to act
//! on:
//!
//! - With nothing to settle (no dead owner, no dead v2 process, no excess),
//!   recovery decides from the survey it makes without the write lock, and
//!   fires the seam once it has dropped its connection, with no transaction
//!   open. The first three tests set up exactly that, so the sibling's lease
//!   commits inside the window. They show that recovery no longer zeroes live
//!   counts: before the fix that lease committed in the window too, and the
//!   write that followed cleared it.
//! - With a dead owner's counts to take back, the seam fires inside the
//!   IMMEDIATE transaction that decides again and settles. The planted-work
//!   test plants such an owner on the very blob the sibling leases. The seam
//!   finds the write lock held, the sibling waits for it and its lease lands
//!   once the settle has committed, and the accounting comes out exact: the
//!   dead owner's count and rows gone, the sibling's count kept. The last test
//!   starts a second recovery of the same dead owner from the first one's
//!   seam, while a live owner leases the same blob: the second must wait for
//!   the first's write lock and then find nothing left to settle. Settle
//!   reads a dead owner's count from its rows inside the transaction, so a
//!   second settle of an owner already settled takes nothing by construction;
//!   these tests pin the write lock's ordering, not that.
//!
//! Every test then checks the final state, which must hold under any
//! ordering: the live lease stays counted and its blob readable through
//! another recovery and eviction pressure, and once the lease drops eviction
//! reclaims the blob.
//!
//! The in-process sibling is a second `Cache` over the same roots. It shares
//! this process's `CacheProcess`, so a fix that only consulted state scoped
//! to this process would pass it. The process case therefore runs this test
//! binary again as the sibling. That sibling opens the cache inside the window
//! too: one that was already open when recovery scanned would hold a live
//! sentinel, which kept the old reset from running at all. A process that
//! opens between the scan and the write is the trigger the bug report
//! describes.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// How long the decision seam lets an in-process sibling run. An unguarded
/// lease commits in milliseconds; a guarded one is still waiting for the
/// write lock when this expires.
const WINDOW: Duration = Duration::from_millis(300);

/// How long the decision seam lets a sibling process run. It opens the cache
/// and then leases, so it needs longer than an in-process lease does.
const PROCESS_WINDOW: Duration = Duration::from_secs(1);

/// Bound on a competitor starting, and on it finishing once the window has
/// closed.
const FINISH: Duration = TEST_EVENT_BOUND;

/// The blob the sibling leases.
const LEASED_TARGET: &str = "file://leased-by-a-live-sibling";
const LEASED_BODY: &[u8] = b"bytes a live sibling leases while recovery decides";

/// A second blob whose put drives eviction over the budget.
const PRESSURE_TARGET: &str = "file://eviction-pressure";
const PRESSURE_BODY: &[u8] = b"bytes that push the cache over its budget";

/// The cross-process test. With [`SIBLING_ROOT_ENV`] set it plays the sibling.
const PROCESS_TEST: &str =
    "a_lease_a_sibling_process_takes_inside_the_recovery_decision_window_keeps_its_blob";

/// The temp root the sibling process opens its cache under.
const SIBLING_ROOT_ENV: &str = "OVSTORAGE_CACHE_774_SIBLING_ROOT";

/// Marks the sibling process's reports on stdout. libtest may print the test
/// name earlier on the same line, so it is matched anywhere in a line.
const REPORT: &str = "ovstorage-cache-774-sibling: ";

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

/// The cache under test. A one-byte budget makes every eviction pass reclaim
/// every blob that nothing pins, so whether the leased blob survives depends
/// only on its count, never on LRU order.
fn open_capped(root: &Path) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            max_bytes: Some(1),
            ..CacheOptions::default()
        },
    )
    .unwrap()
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

/// A competitor started inside the decision seam and collected with bounded
/// waits only.
struct InWindow<T> {
    /// Its result, when it arrived inside the window.
    landed: Option<T>,
    late: mpsc::Receiver<T>,
}

impl<T: Send + 'static> InWindow<T> {
    /// Run `competitor` on its own thread and wait up to `window` for it.
    /// Never run it on the seam's thread, which may hold the write lock the
    /// competitor needs.
    fn start(window: Duration, competitor: impl FnOnce() -> T + Send + 'static) -> Self {
        let (started_tx, started_rx) = mpsc::channel();
        let (tx, late) = mpsc::channel();
        std::thread::Builder::new()
            .name("ovs-recovery-sibling".into())
            .spawn(move || {
                let _ = started_tx.send(());
                let _ = tx.send(competitor());
            })
            .expect("spawn the sibling thread");
        // Open the window only once the thread runs, so a slow spawn on a
        // loaded runner is not mistaken for the sibling being held off.
        started_rx
            .recv_timeout(FINISH)
            .expect("the sibling thread started");
        let landed = match late.recv_timeout(window) {
            Ok(value) => Some(value),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the sibling thread panicked"),
        };
        Self { landed, late }
    }

    /// The competitor's result, waiting at most [`FINISH`] more for it.
    fn finish(self) -> T {
        match self.landed {
            Some(value) => value,
            None => self
                .late
                .recv_timeout(FINISH)
                .expect("the sibling finished once the recovery window closed"),
        }
    }
}

/// Run the recovery the first open in a process runs, starting `competitor`
/// from its decision seam, and return what the competitor got.
fn recover_racing<T, F>(cache: &Cache, window: Duration, competitor: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    recover_racing_with(cache, window, || {}, competitor).0
}

/// [`recover_racing`], also running `at_seam` in the decision seam before the
/// competitor starts, and returning with what the competitor got whether it
/// got it inside the window.
fn recover_racing_with<T, F>(
    cache: &Cache,
    window: Duration,
    at_seam: impl Fn() + Send + Sync + 'static,
    competitor: F,
) -> (T, bool)
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let competitor = Mutex::new(Some(competitor));
    let raced: Arc<Mutex<Option<InWindow<T>>>> = Arc::new(Mutex::new(None));
    let seam_raced = Arc::clone(&raced);
    cache.set_recovery_decision_seam(Arc::new(move |_| {
        if let Some(competitor) = competitor.lock().expect("competitor slot").take() {
            at_seam();
            *seam_raced.lock().expect("raced slot") = Some(InWindow::start(window, competitor));
        }
    }));
    let recovered = cache.recover_as_first_open();
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "recovery decision",
        "recover_as_first_open",
        &recovered,
    );
    recovered.unwrap();
    let in_window = raced.landed.is_some();
    (raced.finish(), in_window)
}

/// The pid in the planted dead owner's id. Recovery judges an owner by its
/// sentinel alone, so any pid would do.
const DEAD_PID: u32 = 99_996;

/// Plant on `cas_key`'s blob what an owner that crashed holding one lease on
/// it leaves: its `cas_leases` row, its count in the aggregate and its
/// `process_leases` row. Its id is well formed and has no sentinel, so
/// recovery finds it dead. Returns the id.
fn plant_dead_owner(cache: &Cache, cas_key: &str) -> String {
    let dead = new_owner_id(DEAD_PID, &cache.state_dir);
    let conn = cache.conn().unwrap();
    conn.execute(
        "INSERT INTO cas_leases (cas_key, owner, count) VALUES (?1, ?2, 1)",
        params![cas_key, dead],
    )
    .unwrap();
    conn.execute(
        "UPDATE cache_entries SET lease_count = lease_count + 1 WHERE cas_key = ?1",
        params![cas_key],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO process_leases (pid, started_unix_ms, state_root, owner) \
         VALUES (?1, 0, ?2, ?3)",
        params![DEAD_PID, cache.state_dir.to_string_lossy(), dead],
    )
    .unwrap();
    dead
}

/// Every owner's count on `cas_key`, by owner.
fn owner_counts(cache: &Cache, cas_key: &str) -> Vec<(String, i64)> {
    let conn = cache.conn().unwrap();
    let mut statement = conn
        .prepare("SELECT owner, count FROM cas_leases WHERE cas_key = ?1 ORDER BY owner")
        .unwrap();
    statement
        .query_map(params![cas_key], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// How many `process_leases` rows name `owner`.
fn process_rows(cache: &Cache, owner: &str) -> i64 {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM process_leases WHERE owner = ?1",
            params![owner],
            |row| row.get(0),
        )
        .unwrap()
}

/// Whether some connection holds the write lock on the index at `index`: a
/// fresh connection that does not wait cannot begin an IMMEDIATE transaction.
/// An error other than that refusal is returned as text, for the test to
/// report rather than a seam to panic on.
fn write_lock_is_held(index: &Path) -> std::result::Result<bool, String> {
    let probe = Connection::open(index).map_err(|error| error.to_string())?;
    probe
        .busy_timeout(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    match probe.execute_batch("BEGIN IMMEDIATE") {
        Ok(()) => {
            probe
                .execute_batch("ROLLBACK")
                .map_err(|error| error.to_string())?;
            Ok(false)
        }
        Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
            Ok(true)
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Put the sibling's lease through another recovery and eviction pressure and
/// check that it kept its blob, then drop the lease with `release` and check
/// that eviction reclaims the blob.
fn assert_the_lease_keeps_its_blob(cache: &Cache, entry: &ByteCacheEntry, release: impl FnOnce()) {
    let count_after_recovery = tracked_lease_count(cache, &entry.cas_key);
    cache.recover().unwrap();
    cache.put(PRESSURE_TARGET, PRESSURE_BODY).unwrap();
    cache.gc().unwrap();
    let count_after_pressure = tracked_lease_count(cache, &entry.cas_key);

    assert!(
        fs::read(&entry.path).is_ok(),
        "#774: the blob {} a live sibling leased while recovery was deciding was \
         unlinked while that lease was still held (lease_count {count_after_recovery:?} \
         after recovery); recovery cleared the sibling's count",
        entry.path.display()
    );
    assert!(
        count_after_recovery.is_some_and(|count| count >= 1),
        "#774: recovery cleared the lease_count of a lease a live sibling took while \
         recovery was deciding (found {count_after_recovery:?}, want at least 1)"
    );
    assert!(
        count_after_pressure.is_some_and(|count| count >= 1),
        "#774: the sibling's lease stopped counting under another recovery and \
         eviction pressure (found {count_after_pressure:?}, want at least 1)"
    );

    release();
    cache.gc().unwrap();
    assert!(
        !entry.path.exists(),
        "once the sibling's lease drops nothing else pins {}, so eviction must reclaim \
         it; a count left behind would pin it forever",
        entry.path.display()
    );
}

#[test]
fn a_lease_a_sibling_takes_inside_the_recovery_decision_window_keeps_its_blob() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path());
    // Uncapped, so its put never evicts: the evictions here are the cache
    // under test's.
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let entry = sibling.put(LEASED_TARGET, LEASED_BODY).unwrap();

    let racer = Arc::clone(&sibling);
    let cas_key = entry.cas_key.clone();
    let lease = recover_racing(&cache, WINDOW, move || racer.lease(&cas_key))
        .expect("the sibling's lease() call")
        .expect("the sibling's lease is granted: its blob is tracked and on disk");

    assert_the_lease_keeps_its_blob(&cache, &entry, move || drop(lease));
}

#[test]
fn a_lookup_a_sibling_takes_inside_the_recovery_decision_window_keeps_its_blob() {
    // The same window, reached through `lookup`, which resolves the target and
    // counts its lease in one transaction; a `LocalDelegate` reads this way.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path());
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let entry = sibling.put(LEASED_TARGET, LEASED_BODY).unwrap();

    let racer = Arc::clone(&sibling);
    let lookup = recover_racing(&cache, WINDOW, move || racer.lookup(LEASED_TARGET))
        .expect("the sibling's lookup() call")
        .expect("the sibling's lookup hits");
    assert_eq!(fs::read(&lookup.entry.path).unwrap(), LEASED_BODY);
    let lease = lookup.lease.expect("a hit carries its lease");

    assert_the_lease_keeps_its_blob(&cache, &entry, move || drop(lease));
}

/// A sibling cache in another process: this test binary re-run as the
/// sibling role of [`PROCESS_TEST`]. It waits for `go` on stdin before it
/// opens the cache, then leases, reports, and holds the lease until stdin
/// closes.
struct SiblingProcess {
    child: Child,
    commands: Option<ChildStdin>,
    reports: mpsc::Receiver<String>,
}

impl SiblingProcess {
    /// Start the sibling and wait until it is running and waiting for `go`,
    /// so the window only has to cover its open and its lease.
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
            .name("ovs-recovery-sibling-reports".into())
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
            Ok(report) if report == "waiting" => sibling,
            // Disconnected with no report: the child ran no test, so check
            // that PROCESS_TEST still names the test.
            other => panic!("the sibling process did not start: {other:?}"),
        }
    }

    /// Have the sibling open the cache and lease the blob. Its report:
    /// `leased`, `missed` or `failed: ..`, or `None` if it gave none in time.
    fn open_and_lease(&mut self) -> Option<String> {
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

/// The sibling process's side of [`PROCESS_TEST`]: on `go`, open the cache
/// and lease the blob, report the outcome, and hold the lease until stdin
/// closes.
fn sibling_process_role(root: &Path) {
    let report = |event: &str| {
        println!("{REPORT}{event}");
        let _ = io::stdout().flush();
    };
    report("waiting");
    let mut commands = io::stdin().lines();
    if !matches!(commands.next(), Some(Ok(command)) if command == "go") {
        return;
    }
    let held = Cache::open(config(root)).and_then(|sibling| {
        let lease = sibling.lease(&sha256_hex(LEASED_BODY))?;
        Ok((sibling, lease))
    });
    let held = match held {
        Ok((sibling, Some(lease))) => {
            report("leased");
            Some((sibling, lease))
        }
        Ok((_, None)) => {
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
    drop(held);
}

#[test]
fn a_lease_a_sibling_process_takes_inside_the_recovery_decision_window_keeps_its_blob() {
    if let Some(root) = std::env::var_os(SIBLING_ROOT_ENV) {
        sibling_process_role(Path::new(&root));
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    // Started before anything here opens the roots, so the child holds none of
    // this test's descriptors, and its cache is not yet open when recovery
    // scans the sentinels.
    let mut sibling = SiblingProcess::spawn(temp.path());
    let cache = open_capped(temp.path());
    let entry = {
        let writer = Cache::open(config(temp.path())).unwrap();
        writer.put(LEASED_TARGET, LEASED_BODY).unwrap()
    };

    let (report, sibling) = recover_racing(&cache, PROCESS_WINDOW, move || {
        (sibling.open_and_lease(), sibling)
    });
    assert_eq!(
        report.as_deref(),
        Some("leased"),
        "the sibling process's lease is granted: its blob is tracked and on disk"
    );

    assert_the_lease_keeps_its_blob(&cache, &entry, move || sibling.release());
}

#[test]
fn a_lease_a_sibling_takes_while_recovery_settles_a_dead_owner_on_its_blob_keeps_its_count() {
    // The planted-work variant. A dead owner left a count on the very blob the
    // sibling leases, so recovery's lock-free survey finds work, and recovery
    // takes the write lock, decides again under it and fires the seam inside
    // that transaction. The sibling's lease, started there, must wait for the
    // lock, which recovery holds until it has taken the dead owner's count
    // back and committed, and then count on top of what is left.
    //
    // What this pins is that ordering: the seam fires with the write lock
    // held (`held_at_seam`), and the lease does not commit inside the window
    // (`in_window`). A recovery whose seam fired outside its transaction fails
    // those checks. One that began DEFERRED fails sooner: the lease takes the
    // write lock in the window, and recovery's own write then finds the index
    // locked, so `recover_as_first_open` fails. The counts at the end do
    // not tell those recoveries apart from this one: settle takes each dead
    // owner's count from that owner's own `cas_leases` rows, inside its
    // transaction, so a sibling's lease that got in first would still keep
    // its count. They pin that the settle took back the dead owner's count
    // and nothing else.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path());
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let entry = sibling.put(LEASED_TARGET, LEASED_BODY).unwrap();
    let dead = plant_dead_owner(&cache, &entry.cas_key);
    assert_eq!(
        tracked_lease_count(&cache, &entry.cas_key),
        Some(1),
        "setup: the dead owner's count is the blob's only one"
    );

    let index = cache.state_dir.join("index.sqlite");
    let held_at_seam: Arc<Mutex<Option<std::result::Result<bool, String>>>> = Arc::default();
    let seam_held = Arc::clone(&held_at_seam);
    let racer = Arc::clone(&sibling);
    let cas_key = entry.cas_key.clone();
    let (lease, in_window) = recover_racing_with(
        &cache,
        WINDOW,
        move || *seam_held.lock().unwrap() = Some(write_lock_is_held(&index)),
        move || racer.lease(&cas_key),
    );
    let lease = lease
        .expect("the sibling's lease() call")
        .expect("the sibling's lease is granted: its blob is tracked and on disk");

    assert_eq!(
        *held_at_seam.lock().unwrap(),
        Some(Ok(true)),
        "#774: with a dead owner to settle, the decision seam must fire inside \
         recovery's IMMEDIATE transaction, with the write lock held"
    );
    assert!(
        !in_window,
        "#774: the sibling's lease committed inside the window, while recovery was \
         settling a dead owner's count on the same blob; it must wait for the write \
         lock recovery holds"
    );
    assert_eq!(
        tracked_lease_count(&cache, &entry.cas_key),
        Some(1),
        "#774: recovery must take back the dead owner's count and only that, and the \
         sibling's lease must count on top of what it left"
    );
    assert_eq!(
        owner_counts(&cache, &entry.cas_key),
        vec![(sibling.process.owner().to_owned(), 1)],
        "the aggregate must equal the owners' sum: the sibling's count alone, the dead \
         owner's row gone"
    );
    assert_eq!(
        process_rows(&cache, &dead),
        0,
        "the dead owner's process row must be gone"
    );

    assert_the_lease_keeps_its_blob(&cache, &entry, move || drop(lease));
}

#[test]
fn a_second_recovery_of_one_dead_owner_waits_for_the_first_and_settles_nothing() {
    // A dead owner and a live one both lease one blob. Two recoveries find the
    // dead owner at once, as two processes opening together would: the second
    // starts from the first one's decision seam, inside the first one's
    // transaction, so its lock-free survey still sees the dead owner's rows
    // and it goes for the write lock too. It acts only once it holds the lock,
    // by when the first has taken the dead owner's count back and deleted its
    // rows, so it settles nothing.
    //
    // What this pins is that the second recovery is serialized behind the
    // first one's write lock (`in_window`). Under a DEFERRED begin the second
    // recovery's write gets in first, and the first one's own write then
    // finds the index locked, so `recover_as_first_open` fails before any
    // check here runs.
    //
    // That the second settle takes nothing is true of settle by construction,
    // not something the lock buys: settle reads each dead owner's count from
    // that owner's `cas_leases` rows inside its transaction, and once the
    // first recovery has deleted them there is nothing left to read, whichever
    // survey named the owner. So the count check does not pin the re-survey
    // under the lock either. For owners nothing can, since a dead owner's id
    // never comes back to life; the v2 test in `lease_owners` is what pins
    // it. The count check would catch a settle that subtracted the counts its
    // lock-free survey captured: the second recovery would then take the dead
    // owner's count again, leaving the live owner's lease uncounted for
    // eviction to unlink the blob under it.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path());
    // The second recovery's cache, uncapped so its put never evicts.
    let second = Arc::new(Cache::open(config(temp.path())).unwrap());
    let entry = second.put(LEASED_TARGET, LEASED_BODY).unwrap();
    let live = cache
        .lease(&entry.cas_key)
        .unwrap()
        .expect("the live owner's lease is granted");
    let dead = plant_dead_owner(&cache, &entry.cas_key);
    assert_eq!(
        tracked_lease_count(&cache, &entry.cas_key),
        Some(2),
        "setup: the live owner's count and the dead owner's"
    );

    let racer = Arc::clone(&second);
    let (second_outcome, in_window) =
        recover_racing_with(&cache, WINDOW, || {}, move || racer.recover());
    let second_outcome = second_outcome.expect("the second recovery");
    assert!(
        !in_window,
        "#774: the second recovery, which found the dead owner in its lock-free \
         survey, must wait for the write lock the first one holds ({second_outcome:?})"
    );

    assert_eq!(
        tracked_lease_count(&cache, &entry.cas_key),
        Some(1),
        "#774: two recoveries of one dead owner must take its count back once; \
         the live owner's lease must stay counted"
    );
    assert_eq!(
        owner_counts(&cache, &entry.cas_key),
        vec![(cache.process.owner().to_owned(), 1)],
        "the aggregate must equal the owners' sum: the live owner's count alone"
    );
    assert_eq!(process_rows(&cache, &dead), 0);
    assert_eq!(
        second_outcome.rows_reaped, 0,
        "the second recovery must find nothing left to settle ({second_outcome:?})"
    );

    assert_the_lease_keeps_its_blob(&cache, &entry, move || drop(live));
}
