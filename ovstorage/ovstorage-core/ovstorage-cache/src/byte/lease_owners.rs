// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recovery judges lease owners one by one, by their sentinels.
//!
//! Every `CacheProcess` is a lease owner with an id of its own, and its leases
//! count under that id in `cas_leases` as well as in the aggregate
//! `cache_entries.lease_count`. Recovery takes back a dead owner's counts and
//! leaves a live owner's alone, and it never asks a pid. A v2 process (one
//! still running from before the index moved to schema v3) counts its leases
//! only in the aggregate and holds `processes/<pid>.lock`; what the aggregate
//! holds beyond the owners' sum is cleared only once no such lock is held.
//!
//! - A dead owner whose id carries the pid of a live process (this one) is
//!   still reaped. Pids are reused quickly on Windows, and a container's pid
//!   1 is reused by every restart; neither may keep a dead owner's counts.
//! - A held `<pid>.lock` keeps a v2 process's count in the aggregate through
//!   recovery, pinning its blob. Once the lock is released, the next recovery
//!   clears that count, keeps a live owner's lease on the same blob, and the
//!   blob goes when that lease does.
//! - Recovery surveys without the write lock, and decides again under it
//!   before it acts. A v2 process that starts and leases while recovery waits
//!   for that lock keeps its count: acting on the first survey, which found
//!   no v2 process live, would clear it.
//! - A v2 process is judged dead from its rows, like an owner: a
//!   `process_leases` row with no owner whose `<pid>.lock` is missing or free
//!   is a dead process's. Recovery reaps a dead `<pid>.lock` before the
//!   transaction that deletes the process's rows, so a transaction that then
//!   fails leaves the rows with no sentinel, and the next recovery must still
//!   find them. A released v2 binary writes its row before it creates its
//!   sentinel, though, so a row with no sentinel counts only once it is older
//!   than the setup grace: until then it may be a live process's, opening.
//! - Two owners over one cache root in one process never wait on each
//!   other's sentinel. Two copies of this crate make exactly that: the CLI
//!   links the crate and also loads the plugin-cache cdylib, which carries
//!   another copy with a sentinel registry of its own.
//!
//! The counts are read straight from the index. Eligibility is observed by
//! removing the blob's only `entries` row: the reclaim that follows leaves a
//! blob any count pins and unlinks one nothing pins.

use std::cell::RefCell;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

const TARGET: &str = "file://leased-by-owners";
const BODY: &[u8] = b"bytes several lease owners hold";

/// The pid in the v2 process's sentinel. Distinct from the other tests'.
const V2_PID: u32 = 99_993;

/// How many times [`on_first_lock_wait`]'s handler lets `conn` retry the
/// write lock, a millisecond apart, before giving up as a busy timeout would.
const LOCK_WAIT_ATTEMPTS: i32 = 5_000;

/// Bound on waits that end promptly when the code is right.
const BOUNDED: Duration = TEST_EVENT_BOUND;

fn open(root: &Path) -> Cache {
    Cache::open(CacheConfig {
        cache_root: root.join("cache"),
    })
    .unwrap()
}

/// `cas_key`'s aggregate `lease_count`, or `None` if it is untracked.
fn lease_count(cache: &Cache, cas_key: &str) -> Option<i64> {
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

/// How many `process_leases` rows name `owner`, or, for `None`, how many
/// rows with no owner have `pid`.
fn process_rows(cache: &Cache, owner: Option<&str>, pid: u32) -> i64 {
    let conn = cache.conn().unwrap();
    match owner {
        Some(owner) => conn.query_row(
            "SELECT COUNT(*) FROM process_leases WHERE owner = ?1",
            params![owner],
            |row| row.get(0),
        ),
        None => conn.query_row(
            "SELECT COUNT(*) FROM process_leases WHERE owner IS NULL AND pid = ?1",
            params![pid],
            |row| row.get(0),
        ),
    }
    .unwrap()
}

/// Run `while_waiting` the first time `conn` has to wait for the write lock,
/// then go on waiting, a millisecond per retry and at most
/// [`LOCK_WAIT_ATTEMPTS`] of them. A busy handler is a function pointer, so
/// `while_waiting` is kept in a thread-local: `conn` must be waited on from
/// this thread.
fn on_first_lock_wait(conn: &mut Connection, while_waiting: impl FnOnce() + 'static) {
    thread_local! {
        static WHILE_WAITING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }
    WHILE_WAITING.with(|slot| *slot.borrow_mut() = Some(Box::new(while_waiting)));
    conn.busy_handler(Some(|attempt| {
        if let Some(run) = WHILE_WAITING.with(|slot| slot.borrow_mut().take()) {
            run();
        }
        std::thread::sleep(Duration::from_millis(1));
        attempt < LOCK_WAIT_ATTEMPTS
    }))
    .unwrap();
}

/// Whether some open file description holds `path`'s lock, probed from a
/// fresh one.
fn is_held(path: &Path) -> bool {
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open sentinel probe");
    if probe.try_lock_exclusive().is_ok() {
        let _ = FileExt::unlock(&probe);
        false
    } else {
        true
    }
}

#[test]
fn a_dead_owner_is_reaped_though_a_live_process_has_its_pid() {
    // The dead owner is an earlier run of this very pid (a pid-1 container
    // restarted, say) that crashed holding a lease: its lease and process
    // rows are in the index, its sentinel is gone. A recovery that judged
    // liveness by pid would find this live process and keep the count for
    // good.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
    let own = cache.process.owner().to_owned();
    let pid = std::process::id();
    let dead = new_owner_id(pid, &cache.state_dir);
    {
        let conn = cache.conn().unwrap();
        conn.execute(
            "INSERT INTO cas_leases (cas_key, owner, count) VALUES (?1, ?2, 1)",
            params![entry.cas_key, dead],
        )
        .unwrap();
        conn.execute(
            "UPDATE cache_entries SET lease_count = lease_count + 1 WHERE cas_key = ?1",
            params![entry.cas_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO process_leases (pid, started_unix_ms, state_root, owner) \
             VALUES (?1, 0, ?2, ?3)",
            params![pid, cache.state_dir.to_string_lossy(), dead],
        )
        .unwrap();
    }
    assert!(
        dead.starts_with(&format!("{pid}_")) && own.starts_with(&format!("{pid}_")),
        "setup: both owners carry this process's pid"
    );
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(2));

    // The dry run counts what recovery will take back, and takes nothing.
    let preview = cache.doctor().unwrap();
    assert_eq!(
        preview.rows_reaped, 2,
        "the dry run must count the dead owner's lease row and process row ({preview:?})"
    );
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(2));
    assert_eq!(process_rows(&cache, Some(&dead), pid), 1);

    let outcome = cache.recover().unwrap();
    assert_eq!(
        outcome.rows_reaped, 2,
        "recovery tears down the dead owner's lease row and process row ({outcome:?})"
    );
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(1),
        "recovery must take back the count of a dead owner whose pid a live process has"
    );
    assert_eq!(
        owner_counts(&cache, &entry.cas_key),
        vec![(own.clone(), 1)],
        "the live owner's count stays, the dead one's row goes"
    );
    assert_eq!(process_rows(&cache, Some(&dead), pid), 0);
    assert_eq!(
        process_rows(&cache, Some(&own), pid),
        1,
        "the live owner's process row stays"
    );

    drop(lease);
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(0));
    assert!(owner_counts(&cache, &entry.cas_key).is_empty());
}

#[test]
fn a_held_v2_sentinel_keeps_v2_counts_until_it_is_released() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    // A lease of a live owner, this cache's, on the same blob: clearing the
    // v2 count must keep it.
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
    // A v2 process still running over the roots: its `<pid>.lock` held, its
    // process row with no owner, and a lease it counted in the aggregate only.
    let v2_sentinel = cache
        .state_dir
        .join("processes")
        .join(format!("{V2_PID}.lock"));
    let v2_lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&v2_sentinel)
        .unwrap();
    v2_lock.lock_exclusive().unwrap();
    {
        let conn = cache.conn().unwrap();
        conn.execute(
            "UPDATE cache_entries SET lease_count = lease_count + 1 WHERE cas_key = ?1",
            params![entry.cas_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO process_leases (pid, started_unix_ms, state_root) VALUES (?1, 0, ?2)",
            params![V2_PID, cache.state_dir.to_string_lossy()],
        )
        .unwrap();
    }

    let outcome = cache.recover().unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(2),
        "recovery must keep the count of a v2 process whose sentinel is held ({outcome:?})"
    );
    assert_eq!(process_rows(&cache, None, V2_PID), 1);
    assert!(
        v2_sentinel.exists() && is_held(&v2_sentinel),
        "recovery must leave a live v2 process's sentinel alone"
    );
    // The v2 count alone pins the blob once the live owner's lease drops.
    drop(lease);
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(1));
    cache.remove_index(TARGET).unwrap();
    assert!(
        entry.path.exists(),
        "a blob a live v2 process leased must survive losing its last entries row"
    );

    // The live owner leases it again (it is still tracked and on disk), and
    // then the v2 process dies: its lock released, its sentinel left behind.
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
    FileExt::unlock(&v2_lock).unwrap();
    drop(v2_lock);

    let outcome = cache.recover().unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(1),
        "once no v2 process is live, recovery must clear its count and keep the live \
         owner's ({outcome:?})"
    );
    assert_eq!(
        outcome.rows_reaped, 2,
        "recovery tears down the v2 process's row and rewrites the blob's count ({outcome:?})"
    );
    assert_eq!(process_rows(&cache, None, V2_PID), 0);
    assert!(
        !v2_sentinel.exists(),
        "recovery must reap a dead v2 process's sentinel"
    );
    assert!(
        entry.path.exists(),
        "the live owner's lease still pins the blob"
    );

    drop(lease);
    assert!(
        !entry.path.exists(),
        "with the v2 count cleared, the last lease's release must reclaim the blob"
    );
    assert_eq!(lease_count(&cache, &entry.cas_key), None);
}

#[test]
fn a_v2_lease_taken_while_recovery_waits_for_the_write_lock_keeps_its_count() {
    // The first survey finds a count a dead v2 process left (in the
    // aggregate, under no owner, with no `<pid>.lock`), so recovery has work
    // and goes for the write lock. A writer on a connection of its own holds
    // that lock, and while recovery waits for it a v2 process starts (its
    // `<pid>.lock` held) and leases the same blob, counted in the aggregate
    // only; then the writer lets go. Under the lock, recovery must find that
    // process live and leave the aggregate alone. Acting on its first survey,
    // which found no v2 process, would set the count back to the owners' sum,
    // zero, and eviction would then unlink a blob the v2 process is reading.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE cache_entries SET lease_count = 1 WHERE cas_key = ?1",
            params![entry.cas_key],
        )
        .unwrap();
    let v2_sentinel = cache
        .state_dir
        .join("processes")
        .join(format!("{}.lock", V2_PID + 1));
    let (held_tx, held_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (leased_tx, leased_rx) = mpsc::channel::<File>();
    let writer = {
        let index = cache.state_dir.join("index.sqlite");
        let cas_key = entry.cas_key.clone();
        let v2_sentinel = v2_sentinel.clone();
        std::thread::spawn(move || {
            let conn = Connection::open(index).unwrap();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            held_tx.send(()).unwrap();
            go_rx
                .recv_timeout(BOUNDED)
                .expect("recovery must wait for the write lock");
            // The v2 process: its sentinel held first, then its lease.
            let v2_lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&v2_sentinel)
                .unwrap();
            v2_lock.lock_exclusive().unwrap();
            conn.execute(
                "UPDATE cache_entries SET lease_count = lease_count + 1 WHERE cas_key = ?1",
                params![cas_key],
            )
            .unwrap();
            conn.execute_batch("COMMIT").unwrap();
            leased_tx.send(v2_lock).unwrap();
        })
    };
    held_rx
        .recv_timeout(BOUNDED)
        .expect("the writer took the write lock");
    let v2_lock: Arc<Mutex<Option<File>>> = Arc::default();
    {
        let v2_lock = Arc::clone(&v2_lock);
        on_first_lock_wait(&mut cache.conn().unwrap(), move || {
            let _ = go_tx.send(());
            *v2_lock.lock().unwrap() = leased_rx.recv_timeout(BOUNDED).ok();
        });
    }

    let outcome = cache.recover();
    // Setup: the v2 process must lease while recovery waits for the write
    // lock. Checked before the writer is joined: a writer that recovery never
    // released fails its own wait, and joining it first would hide what
    // recovery returned.
    seam_fired(
        v2_lock.lock().unwrap().is_some().then_some(()),
        "first lock wait",
        "recover",
        &outcome,
    );
    writer.join().expect("the writer");
    cache
        .conn()
        .unwrap()
        .busy_timeout(Duration::from_secs(5))
        .unwrap();
    let outcome = outcome.unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(2),
        "recovery acted on a survey made before it took the write lock, and cleared \
         the count of a v2 process that started while it waited ({outcome:?})"
    );

    // Once that process is gone too, the next recovery clears both counts.
    if let Some(v2_lock) = v2_lock.lock().unwrap().take() {
        release_lock(v2_lock);
    }
    cache.recover().unwrap();
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(0));
    assert!(!v2_sentinel.exists());
}

#[test]
fn a_dead_v2_processs_rows_are_reaped_after_a_recovery_that_reaped_its_sentinel_failed() {
    // A v2 process crashed: its `<pid>.lock` is left free, and its
    // `process_leases` row, which has no owner, is left behind. A recovery
    // reaps the sentinel without the write lock and then fails to delete the
    // row: here its IMMEDIATE transaction cannot begin while a writer on
    // another connection holds the lock, as when a sibling's long write
    // outlasts the busy timeout (an I/O error, or the recovering process
    // being killed in between, leaves the same state). From then on the row
    // is the only trace of the process. A recovery that decided which v2
    // processes are dead from the sentinels its own pass reaped would never
    // look at that pid again, and the row would stay counted in `status()`
    // for good, and uncounted by every dry run.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let pid = V2_PID + 2;
    let v2_sentinel = cache
        .state_dir
        .join("processes")
        .join(format!("{pid}.lock"));
    fs::write(&v2_sentinel, b"").unwrap();
    cache
        .conn()
        .unwrap()
        .execute(
            "INSERT INTO process_leases (pid, started_unix_ms, state_root) VALUES (?1, 0, ?2)",
            params![pid, cache.state_dir.to_string_lossy()],
        )
        .unwrap();

    let writer = Connection::open(cache.state_dir.join("index.sqlite")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    cache.conn().unwrap().busy_timeout(Duration::ZERO).unwrap();
    let failed = cache.recover();
    cache
        .conn()
        .unwrap()
        .busy_timeout(INDEX_BUSY_TIMEOUT)
        .unwrap();
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(
        failed.is_err(),
        "setup: recovery must fail to take the write lock a writer holds ({failed:?})"
    );
    assert!(
        !v2_sentinel.exists(),
        "setup: the failed recovery reaped the dead v2 process's sentinel before it \
         went for the write lock"
    );
    assert_eq!(
        process_rows(&cache, None, pid),
        1,
        "setup: the failed recovery deleted nothing"
    );

    let preview = cache.doctor().unwrap();
    assert_eq!(
        preview.rows_reaped, 1,
        "the dry run must count the row of a dead v2 process whose sentinel is \
         already gone ({preview:?})"
    );
    assert_eq!(
        process_rows(&cache, None, pid),
        1,
        "the dry run deletes nothing"
    );

    let outcome = cache.recover().unwrap();
    assert_eq!(
        process_rows(&cache, None, pid),
        0,
        "recovery must delete the row of a dead v2 process whose sentinel an earlier, \
         failed recovery reaped ({outcome:?})"
    );
    assert_eq!(outcome.rows_reaped, 1, "{outcome:?}");
}

#[test]
fn a_v2_processs_young_row_with_no_sentinel_is_kept_until_the_setup_grace_has_passed() {
    // Every released v2 binary (v0.2.x, v0.3.0) commits its `process_leases`
    // row, which has no owner, before it creates and locks its `<pid>.lock`.
    // A v2 process still opening, which waited out the v3 migration on its
    // busy timeout and then wrote its row, is live with a row and no
    // sentinel. A recovery that judged it by the missing sentinel alone would
    // delete the live process's row, leaving `status()` to undercount it for
    // as long as it runs. Its row is as young as its open, though, and no
    // open spends anywhere near the setup grace between that write and the
    // lock, so a row with no sentinel is a dead process's only once it is
    // older than that.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let pid = V2_PID + 3;
    let v2_sentinel = cache
        .state_dir
        .join("processes")
        .join(format!("{pid}.lock"));
    cache
        .conn()
        .unwrap()
        .execute(
            "INSERT INTO process_leases (pid, started_unix_ms, state_root) VALUES (?1, ?2, ?3)",
            params![pid, unix_ms(), cache.state_dir.to_string_lossy()],
        )
        .unwrap();
    assert!(
        !v2_sentinel.exists(),
        "setup: the v2 process has no sentinel yet"
    );

    let preview = cache.doctor().unwrap();
    assert_eq!(
        preview.rows_reaped, 0,
        "the dry run must not count the young row of a v2 process that may still be \
         opening ({preview:?})"
    );
    let outcome = cache.recover().unwrap();
    assert_eq!(
        process_rows(&cache, None, pid),
        1,
        "recovery must keep the row of a v2 process that wrote it moments ago and has \
         not locked its sentinel yet ({outcome:?})"
    );
    assert_eq!(outcome.rows_reaped, 0, "{outcome:?}");

    // The same row, written longer ago than the grace: whatever wrote it would
    // have locked its sentinel long since, so with none it is a dead one's.
    let past_grace = unix_ms() - STAGING_SETUP_GRACE.as_millis() as i64 - 1_000;
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE process_leases SET started_unix_ms = ?1 WHERE owner IS NULL AND pid = ?2",
            params![past_grace, pid],
        )
        .unwrap();
    let preview = cache.doctor().unwrap();
    assert_eq!(
        preview.rows_reaped, 1,
        "the dry run must count the row of a v2 process with no sentinel once the row is \
         older than the setup grace ({preview:?})"
    );
    let outcome = cache.recover().unwrap();
    assert_eq!(
        process_rows(&cache, None, pid),
        0,
        "recovery must delete the row of a v2 process with no sentinel once the row is \
         older than the setup grace ({outcome:?})"
    );
    assert_eq!(outcome.rows_reaped, 1, "{outcome:?}");
}

#[test]
fn a_release_after_recovery_took_its_owners_counts_back_gives_back_nothing() {
    // An owner whose sentinel was removed from outside the cache reads as
    // dead, and a recovery takes its counts back while its lease still lives.
    // When that lease then drops there is nothing left for it to give back:
    // decrementing the aggregate anyway would take the count of a lease
    // another owner holds, and unpin the blob under that lease.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
    // Another owner, live, as another process would be, leasing the blob too.
    let mut other = open(temp.path());
    other.process = lock_owner_sentinel(
        &other.state_dir.join("processes"),
        new_owner_id(other.process.pid, &other.state_dir),
        other.process.pid,
        unix_ms(),
        other.state_dir.join("index.sqlite"),
    )
    .unwrap();
    let other_lease = other.lease(&entry.cas_key).unwrap().expect("lease minted");
    assert_eq!(lease_count(&cache, &entry.cas_key), Some(2));
    // What recovery does to a dead owner, done here directly: its count out of
    // the aggregate and its row gone.
    {
        let conn = cache.conn().unwrap();
        conn.execute(
            "UPDATE cache_entries SET lease_count = lease_count - 1 WHERE cas_key = ?1",
            params![entry.cas_key],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM cas_leases WHERE owner = ?1",
            params![cache.process.owner()],
        )
        .unwrap();
    }
    assert_eq!(
        owner_counts(&cache, &entry.cas_key),
        vec![(other.process.owner().to_owned(), 1)]
    );

    drop(lease);
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(1),
        "a release whose owner's count was already taken back must not take the count \
         of a lease another owner still holds"
    );
    cache.remove_index(TARGET).unwrap();
    assert!(
        entry.path.exists(),
        "the other owner's lease must still pin the blob"
    );
    drop(other_lease);
    assert!(
        !entry.path.exists(),
        "the last lease's release reclaims the blob no entries row names"
    );
}

#[test]
fn two_owners_over_one_cache_root_in_one_process_never_wait_on_each_other() {
    // Two registry keys stand in for two copies of this crate, each with a
    // registry of its own, over one cache root. When sentinels were named by
    // pid, the second copy's open blocked on the first's lock for as long as
    // the first stayed open; with one per owner, each takes its own at once.
    let temp = tempfile::tempdir().unwrap();
    let processes_root = CacheConfig::new(temp.path().join("cache"))
        .state_dir()
        .join("processes");
    fs::create_dir_all(&processes_root).unwrap();
    let pid = std::process::id();
    let first = process_sentinel(
        &temp.path().join("first copy"),
        &processes_root,
        pid,
        unix_ms(),
    )
    .unwrap();

    let (second_tx, second_rx) = mpsc::channel();
    {
        let processes_root = processes_root.clone();
        let second_key = temp.path().join("second copy");
        std::thread::spawn(move || {
            let _ = second_tx.send(process_sentinel(
                &second_key,
                &processes_root,
                pid,
                unix_ms(),
            ));
        });
    }
    let second = match second_rx.recv_timeout(BOUNDED) {
        Ok(second) => second.expect("the second copy's owner"),
        Err(_) => {
            // Let the blocked open finish before failing.
            drop(first);
            panic!(
                "a second owner over the same cache root in this process waited \
                 {BOUNDED:?} on the first owner's sentinel"
            );
        }
    };

    assert_ne!(first.owner(), second.owner(), "two owners, two ids");
    for process in [&first, &second] {
        let sentinel = processes_root.join(format!("{}.lock", process.owner()));
        assert!(
            is_held(&sentinel),
            "each owner holds a sentinel of its own: {}",
            sentinel.display()
        );
    }
    drop(first);
    drop(second);
    assert_eq!(
        fs::read_dir(&processes_root).unwrap().count(),
        0,
        "each owner's last drop unlinks its own sentinel"
    );
}

#[test]
fn v2_excess_is_not_cleared_while_a_v2_row_is_young() {
    // A released v2 binary writes its row before it creates and locks its
    // sentinel, so while a v2 process is opening no sentinel shows it live.
    // Its row does: no v2 excess is cleared while an owner-less row is younger
    // than the setup grace, and once the row is that old the excess is.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    let pid = V2_PID + 4;
    let conn = cache.conn().unwrap();
    // A v2 count: in the aggregate, with no owner row behind it.
    conn.execute(
        "UPDATE cache_entries SET lease_count = 2 WHERE cas_key = ?1",
        params![entry.cas_key],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO process_leases (pid, started_unix_ms, state_root) VALUES (?1, ?2, ?3)",
        params![pid, unix_ms(), cache.state_dir.to_string_lossy()],
    )
    .unwrap();
    drop(conn);

    cache.recover().unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(2),
        "recovery cleared v2 counts while a v2 process that wrote its row moments ago \
         may not have locked its sentinel yet"
    );

    // A row stamped later than now (the clock was set back since) is just as
    // young.
    let future = unix_ms() + 10 * STAGING_SETUP_GRACE.as_millis() as i64;
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE process_leases SET started_unix_ms = ?1 WHERE owner IS NULL AND pid = ?2",
            params![future, pid],
        )
        .unwrap();
    cache.recover().unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(2),
        "recovery cleared v2 counts while a v2 row was stamped later than now, as a \
         clock set back leaves it"
    );

    let past_grace = unix_ms() - STAGING_SETUP_GRACE.as_millis() as i64 - 1_000;
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE process_leases SET started_unix_ms = ?1 WHERE owner IS NULL AND pid = ?2",
            params![past_grace, pid],
        )
        .unwrap();
    cache.recover().unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(0),
        "once no v2 row is young and no v2 sentinel is held, the v2 excess is cleared"
    );
}

#[cfg(unix)]
#[test]
fn a_release_against_an_index_it_cannot_look_at_is_queued_not_dropped() {
    // A release first asks whether the index is gone, since a gone index took
    // every count with it. A path it cannot look at (here the state dir is
    // swapped for a regular file, so the lookup fails with "not a directory")
    // is not gone: the release is tried, fails, and is queued, and the next
    // write once the root is back gives the count back.
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put(TARGET, BODY).unwrap();
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease");
    let state_dir = cache.state_dir.clone();
    let aside = state_dir.with_extension("aside");

    fs::rename(&state_dir, &aside).unwrap();
    fs::write(&state_dir, b"not a directory").unwrap();
    drop(lease);
    fs::remove_file(&state_dir).unwrap();
    fs::rename(&aside, &state_dir).unwrap();

    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(1),
        "setup: the release against the unreachable index cannot have been settled"
    );
    // Any write drains the queue first.
    cache.put("file://another", b"another blob").unwrap();
    assert_eq!(
        lease_count(&cache, &entry.cas_key),
        Some(0),
        "a release against an index that could not be looked at was dropped rather than \
         queued, so its blob stays pinned with no lease out"
    );
}
