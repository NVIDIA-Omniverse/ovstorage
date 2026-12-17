// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A sibling's recovery in the window between a publication's index rows and
//! its CAS file.
//!
//! A publication writes the `entries` and `cache_entries` rows and links the
//! CAS file. If the rows became visible before the file did, a sibling cache
//! over the same roots that runs `recover()` in between would find a
//! committed row whose file is missing, delete the `entries` row, and its
//! orphan sweep would then reclaim the `cache_entries` row (the unlink's
//! NotFound is tolerated). The publisher would link afterwards and report
//! success, leaving a blob with no row at all. Recovery, eviction and
//! `status` only walk rows, so that blob would never be reclaimed or counted.
//!
//! `put_staged_locked` closes the window by linking the file inside the
//! IMMEDIATE transaction that writes the rows, before it commits: no other
//! connection sees the rows until the file is there. The publish seam fires
//! inside that transaction, after the rows are written and before the link,
//! and starts the competing work on a thread of its own; every assertion is
//! on the final state. Both orderings are reachable. Work that needs no write
//! lock (a recovery with nothing to repair, a plain read) runs its whole
//! course inside the window, against the snapshot from before the
//! publication, and the seam holds the publication until that work has
//! finished. A timed wait there would let a worker the scheduler starts late
//! run after the commit, where the window is closed, and pass whether or not
//! the window was ever open; so those tests also fail when their work did not
//! finish inside it. A recovery with a write to make (a row to repair, a dead
//! lease owner's rows to reap) waits for the publisher's write lock, so the
//! seam waits for it only briefly; it resumes once the rows are committed and
//! the file is in place. The tests that plant such work reach the second
//! ordering; the rest reach the first.
//!
//! The final state alone does not pin the mechanism. Re-upserting the rows
//! after a late link would restore the end state of these interleavings
//! while leaving the window open, so each test also counts the rows the
//! sibling found without their file. Beyond rows a test planted, that count
//! is zero: a committed row always has its file.
//!
//! The sibling is a second `Cache` in this process, because the seams cannot
//! reach a child process. That alone would accept a process-local exclusion
//! (a mutex both publication and recovery take), which leaves the window open
//! to every other process. So one test reads the index from inside the window
//! through a SQLite connection of its own, which no `Cache` or `CacheProcess`
//! lock covers: only the write transaction the publication runs under hides
//! its uncommitted rows from it, as it must from another process.
//!
//! Recovery waiting for the write lock has a consequence of its own. It
//! repairs from a snapshot of `entries` taken before it waits, so after a
//! repoint it can find the blob that snapshot names reclaimed and, deleting
//! by target alone, would delete the target's row, which by then names the
//! new, linked blob. Recovery's repair therefore deletes a row only while it
//! still names the blob found missing (`resolved_target` and `cas_key` both
//! match).
//!
//! Linking before the commit moves the hazard to the commit itself. A COMMIT
//! that fails rolls the rows back with the blob already linked, and a blob
//! the publication created then has no row at all: the strand the window
//! used to leave. So a publication whose COMMIT fails reclaims the blob if
//! its own link created it, rechecking under the write lock that no row has
//! adopted it since, and leaves alone a blob that was already there, which
//! rows of this index may track and which is otherwise the explicit sweep's.
//! When that reclamation fails as well, the publication marker, which is the
//! blob's own file, is the only record that names the rowless blob, so the
//! publication keeps it for a recovery that finds the run dead to settle.
//! The commit-failure tests reach this with a commit hook on the publisher's
//! connection, which turns the publication's COMMIT into a rollback. The
//! publish commit seam, which fires after the link and before COMMIT, arms
//! the hook, so it refuses that COMMIT alone and not the reclamation's own
//! transaction on the same connection, and records what was on disk then:
//! the checks after the failure pin a reclamation and a cleanup, not a put
//! that failed before it linked anything.
//!
//! A publication's own file also reaches the CAS path when it replaces a
//! corrupt or wrong-size file it must not adopt (see `publish_cas`): after
//! the replace, its marker and the CAS path name one file, as after a fresh
//! link. A failed COMMIT on that path must keep the reclaim's recheck: a
//! replacement that other rows track is the good copy they now resolve to,
//! and stays, and one that no row tracks is reclaimed, its tombstone with
//! it. Two tests here pin both.
//!
//! Recovery never walks `sha256/`. Beyond rows, it settles only the
//! publications a dead run of this index left in flight, named by the
//! publication markers in that run's staging dir. The publisher here stays
//! alive while the sibling recovers, so the sibling never settles its staging
//! dir, and each reopen check follows a clean shutdown, which removes every
//! staging dir. A blob stranded in the window survives both, as it would in
//! the field, so only the row checks here catch it. Settling a dead run's
//! publications is pinned in `crash_cleanup`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use super::*;

/// How long the seam waits for work that waits for the publisher's write
/// lock ([`WindowWait::Timed`]). Ample for such work to reach that wait, or
/// to finish if the window were open, and far below the 5 s busy timeout, so
/// it gets the lock once the seam returns instead of failing with
/// SQLITE_BUSY.
const WINDOW_WAIT: Duration = Duration::from_millis(300);

/// Bound on work that needs no write lock finishing inside the window
/// ([`WindowWait::UntilDone`]), and on timed work finishing once the
/// publication under test returns. It exceeds the busy timeout of every
/// connection the work uses (5 s for a sibling cache, 1 s for the outside
/// connection), so work that does wait for the write lock fails with
/// SQLITE_BUSY inside it rather than outlasting it.
const FINISH_WAIT: Duration = TEST_EVENT_BOUND;

/// How long the publish seam holds the publication for the work it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowWait {
    /// Until the work finishes, for at most [`FINISH_WAIT`], and the work
    /// must finish in that time. For work that needs no write lock, which
    /// nothing the publisher holds can delay, so it runs its whole course
    /// inside the window.
    UntilDone,
    /// For at most [`WINDOW_WAIT`]. For work that waits for the publisher's
    /// write lock, which cannot finish while the seam holds the publication.
    Timed,
}

/// The pid in a crashed lease owner's id; its sentinel is planted unlocked,
/// as a crashed process leaves it.
const DEAD_PID: u32 = 99999;

type Outcome<T> = std::result::Result<T, String>;

/// Work started from inside the publish seam, on a thread of its own.
struct InWindow<T> {
    /// Whether the blob was already on disk when the seam fired. Only the
    /// publisher's thread has touched it by then, so this pins where the seam
    /// sits under either ordering of the work it starts.
    linked_at_seam: bool,
    /// How long the seam waited for the work.
    wait: WindowWait,
    /// The result, when the work finished inside the window.
    early: Option<Outcome<T>>,
    done: mpsc::Receiver<Outcome<T>>,
    thread: JoinHandle<()>,
}

type WindowSlot<T> = Arc<Mutex<Option<InWindow<T>>>>;

/// Run `work` in `publisher`'s publish window for `cas_key`, once.
///
/// The seam runs on the publisher's thread with its connection mutex and the
/// SQLite write lock held, so it neither runs `work`
/// synchronously nor panics: either would deadlock against or poison the
/// publisher. It starts `work` on another thread, waits for it as `wait`
/// says, and leaves the rest to [`finish_in_window`].
fn run_in_publish_window<T, F>(
    publisher: &Cache,
    cas_key: String,
    wait: WindowWait,
    work: F,
) -> WindowSlot<T>
where
    T: Send + 'static,
    F: Fn() -> Outcome<T> + Send + Sync + 'static,
{
    let slot: WindowSlot<T> = Arc::new(Mutex::new(None));
    let seam_slot = Arc::clone(&slot);
    let work = Arc::new(work);
    let cache_root = publisher.configured_root.clone();
    publisher.set_publish_link_seam(Arc::new(move |key| {
        let Ok(mut slot) = seam_slot.lock() else {
            return;
        };
        if key != cas_key || slot.is_some() {
            return;
        }
        let linked_at_seam = cas_path(&CacheConfig::new(&cache_root).store_dir(), key)
            .is_ok_and(|path| path.exists());
        let (done_tx, done) = mpsc::channel();
        let work = Arc::clone(&work);
        let thread = std::thread::spawn(move || {
            let _ = done_tx.send(work());
        });
        let early = done
            .recv_timeout(match wait {
                WindowWait::UntilDone => FINISH_WAIT,
                WindowWait::Timed => WINDOW_WAIT,
            })
            .ok();
        *slot = Some(InWindow {
            linked_at_seam,
            wait,
            early,
            done,
            thread,
        });
    }));
    slot
}

/// Collect the result of the work [`run_in_publish_window`] started, once the
/// publication under test has returned.
///
/// `linked_at_seam` is whether the blob must already have been on disk when
/// the seam fired: `false` for fresh content, where the seam has to sit
/// between the row writes and the link or the test never reaches the window
/// (a seam moved past the link would let every test here pass even with the
/// window open), and `true` for content another target already linked.
///
/// Work started with [`WindowWait::UntilDone`] must have finished while the
/// seam held the publication: finishing only after it returned means the
/// work ran, in part at least, against a window already closed.
///
/// `operation` names the publication under test and `result` is what it
/// returned, which a failed check reports.
#[track_caller]
fn finish_in_window<T>(
    slot: &WindowSlot<T>,
    what: &str,
    linked_at_seam: bool,
    operation: &str,
    result: &dyn std::fmt::Debug,
) -> T {
    let in_window = seam_fired(
        slot.lock().unwrap().take(),
        "publish link",
        operation,
        result,
    );
    assert_eq!(
        in_window.linked_at_seam, linked_at_seam,
        "the publish seam must fire after the index rows are written and before \
         the blob is linked; otherwise this test does not reach the #777 window \
         ({operation} returned {result:?})"
    );
    let wait = in_window.wait;
    let outcome = match in_window.early {
        Some(outcome) => outcome,
        // Work that had to finish inside the window gets no further wait: the
        // only result left worth collecting is a panic.
        None => match in_window.done.recv_timeout(match wait {
            WindowWait::UntilDone => Duration::ZERO,
            WindowWait::Timed => FINISH_WAIT,
        }) {
            // The thread dropped its sender without sending, so the work
            // panicked and the thread is unwinding; the join returns at once.
            // Re-raise that panic rather than report work that hangs.
            Err(mpsc::RecvTimeoutError::Disconnected) => match in_window.thread.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => unreachable!("the work's thread sends before it exits"),
            },
            Ok(outcome) if wait == WindowWait::Timed => outcome,
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) if wait == WindowWait::UntilDone => {
                panic!(
                    "{what} did not finish inside the publish window within \
                     {FINISH_WAIT:?}; it needs no write lock, so nothing the \
                     publisher holds may delay it, and work that finishes after the \
                     commit cannot tell an open window from a closed one"
                )
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                "{what} did not finish within {FINISH_WAIT:?} of the publication \
                 returning"
            ),
        },
    };
    in_window.thread.join().expect(what);
    outcome.unwrap_or_else(|error| panic!("{what}: {error}"))
}

/// Run `sibling.recover()` in `publisher`'s publish window for `cas_key`,
/// holding the publication for it as `wait` says.
fn recover_sibling_in_publish_window(
    publisher: &Cache,
    sibling: Arc<Cache>,
    cas_key: String,
    wait: WindowWait,
) -> WindowSlot<RecoveryOutcome> {
    run_in_publish_window(publisher, cas_key, wait, move || {
        sibling.recover().map_err(|error| error.to_string())
    })
}

/// Index rows whose blob is not on disk, as a SQLite connection of its own
/// reads them. Neither a `Cache`'s connection mutex nor anything on the shared
/// `CacheProcess` covers that connection, so it sees what another process's
/// recovery would.
fn rows_without_blob_seen_from_outside(cache_root: &Path) -> Outcome<Vec<String>> {
    let conn = Connection::open(
        CacheConfig::new(cache_root)
            .state_dir()
            .join("index.sqlite"),
    )
    .map_err(|error| error.to_string())?;
    // A WAL reader rarely waits, but a bounded wait keeps a transient lock
    // from failing this read with an unrelated "database is locked".
    conn.busy_timeout(Duration::from_secs(1))
        .map_err(|error| error.to_string())?;
    // One statement, so one read snapshot of both tables.
    let mut statement = conn
        .prepare(
            "SELECT 'entries ' || resolved_target, cas_key FROM entries \
             UNION ALL SELECT 'cache_entries', cas_key FROM cache_entries",
        )
        .map_err(|error| error.to_string())?;
    let rows: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .and_then(|rows| rows.collect())
        .map_err(|error| error.to_string())?;
    let mut without_blob = Vec::new();
    for (row, cas_key) in rows {
        let path = cas_path(&CacheConfig::new(cache_root).store_dir(), &cas_key)
            .map_err(|error| error.to_string())?;
        if !path.exists() {
            without_blob.push(format!("{row} -> {cas_key}"));
        }
    }
    Ok(without_blob)
}

/// Leave `target` with a committed row whose blob is gone, as an older
/// release's crash between commit and link, or a partly wiped cache
/// directory, leaves it. Recovery repairs such a row by deleting it: a write.
///
/// Do not back-date the row. It is written just now, like the publication's
/// own, so a recovery that hid the window behind a time grace (skipping
/// missing-blob rows updated in the last few seconds) skips this row as well,
/// and the repair count in [`assert_repaired_only_the_planted_row`] catches it.
fn plant_missing_blob_row(cache: &Cache, target: &str) {
    let entry = cache.put(target, target.as_bytes()).unwrap();
    fs::remove_file(&entry.path).unwrap();
}

/// The sibling's recovery repaired the one row planted without its blob, and
/// only that one.
fn assert_repaired_only_the_planted_row(outcome: &RecoveryOutcome) {
    match outcome.missing_cas_removed {
        1 => {}
        0 => panic!(
            "the sibling's recovery ({outcome:?}) skipped the planted row whose blob \
             is gone; a recovery that passes over rows it must repair (a time grace \
             for recent rows, say) only hides the publish window"
        ),
        removed => panic!(
            "#777: the sibling's recovery ({outcome:?}) removed {removed} rows where \
             only the planted one lacks its blob, so it also removed the \
             publication's row: committed before its blob was linked, or named in a \
             snapshot that went stale while the recovery waited for the write lock"
        ),
    }
}

/// Leave the sentinel and process row of a crashed lease owner under
/// `state_dir`. Recovery reaps them by deleting the owner's row: a write.
fn plant_dead_sentinel(cache: &Cache, state_dir: &Path) {
    // An owner of its own: recovery judges it by its sentinel, never by pid.
    let owner = new_owner_id(DEAD_PID, state_dir);
    let sentinel = state_dir.join("processes").join(format!("{owner}.lock"));
    fs::write(sentinel, b"").unwrap();
    cache
        .conn()
        .unwrap()
        .execute(
            "INSERT INTO process_leases (pid, started_unix_ms, state_root, owner) \
             VALUES (?1, 0, ?2, ?3)",
            params![DEAD_PID, state_dir.to_string_lossy(), owner],
        )
        .unwrap();
}

/// Every blob under `<cache_root>/ovcache-1/sha256/`, by CAS key, with its size.
fn blobs_on_disk(cache_root: &Path) -> BTreeMap<String, u64> {
    let mut blobs = BTreeMap::new();
    let store_dir = CacheConfig::new(cache_root).store_dir();
    let Ok(shards) = fs::read_dir(store_dir.join("sha256")) else {
        return blobs;
    };
    for shard in shards {
        let shard = shard.unwrap();
        for blob in fs::read_dir(shard.path()).unwrap() {
            let blob = blob.unwrap();
            let cas_key = format!(
                "{}{}",
                shard.file_name().to_string_lossy(),
                blob.file_name().to_string_lossy()
            );
            blobs.insert(cas_key, blob.metadata().unwrap().len());
        }
    }
    blobs
}

/// Blobs on disk that no `cache_entries` row tracks. Every pass that reclaims
/// or budgets blobs walks rows, so these are permanent and unbudgeted.
fn rowless_blobs(cache: &Cache, cache_root: &Path) -> Vec<String> {
    let tracked: BTreeSet<String> = {
        let conn = cache.conn().unwrap();
        let mut statement = conn.prepare("SELECT cas_key FROM cache_entries").unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    };
    blobs_on_disk(cache_root)
        .into_keys()
        .filter(|cas_key| !tracked.contains(cas_key))
        .collect()
}

/// Reopen the roots after every handle has dropped (a clean shutdown, which
/// removes each staging dir, so recovery finds no dead run's publications to
/// settle) and check that the index and the disk agree: no blob lacks a row,
/// `target` resolves to `body`, and the size budget counts every byte under
/// `sha256/`. Recovery never walks `sha256/`, so a rowless blob survives
/// this, which is what makes the strand permanent rather than a transient miss.
fn assert_consistent_after_reopen(config: CacheConfig, target: &str, body: &[u8]) {
    let cache_root = config.cache_root.clone();
    let reopened = Cache::open(config).unwrap();
    reopened.recover().unwrap();
    assert_eq!(
        rowless_blobs(&reopened, &cache_root),
        Vec::<String>::new(),
        "#777: a blob with no cache_entries row survives reopen and recovery"
    );
    assert_eq!(
        reopened.get(target).unwrap().as_deref(),
        Some(body),
        "the published bytes must still resolve after reopen"
    );
    assert_eq!(
        reopened.status().unwrap().total_bytes,
        blobs_on_disk(&cache_root).values().sum::<u64>(),
        "the size budget must count every byte under sha256/"
    );
}

#[test]
fn sibling_recovery_in_the_publish_window_leaves_no_rowless_blob() {
    // A fresh target, with the sibling's recovery run after the publication
    // has written its rows and before the file is linked. Were those rows
    // visible then, the recovery would drop the row as pointing at a missing
    // file and reclaim the tracking row as orphaned, and the publisher would
    // link regardless. The rows are uncommitted until the file is linked, so
    // this read-only recovery finishes inside the window against the
    // snapshot from before the publication and finds nothing to do. It needs
    // no write lock, so the seam holds the publication until it finishes.
    // Asserting that every blob on disk has a tracking row pins the strand,
    // which no later pass repairs.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    let body: &[u8] = b"published in the window";
    let cas_key = sha256_hex(body);

    let recovery = recover_sibling_in_publish_window(
        &publisher,
        sibling,
        cas_key.clone(),
        WindowWait::UntilDone,
    );
    let entry = publisher.put("file://t", body);
    let sibling_outcome = finish_in_window(
        &recovery,
        "sibling recovery",
        false,
        "put(file://t)",
        &entry,
    );
    let entry = entry.unwrap();
    assert_eq!(entry.cas_key, cas_key);
    assert!(entry.path.exists(), "the put reports a linked blob");

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "#777: sibling recovery ({sibling_outcome:?}) in the commit-to-link window \
         left a blob under sha256/ with no cache_entries row; nothing reclaims or \
         budgets it"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "a put that reported success must resolve to the bytes it published"
    );
    // The sibling read inside the window and found no committed row without
    // its file; a late repair of the rows cannot fake that.
    assert_eq!(
        sibling_outcome.missing_cas_removed, 0,
        "#777: the sibling's recovery observed a committed row whose CAS file \
         was not linked yet"
    );

    // Drops the sibling too: the seam closure owns its handle.
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn sibling_recovery_in_the_repoint_window_keeps_the_new_blob_tracked_and_leased() {
    // The same window reached by refreshing an existing target, the common
    // case for a cache. With the repointed row visible before its file, the
    // sibling would drop that row, then reclaim both the new blob's tracking
    // row and the old blob the row stopped naming; the publisher would link
    // the new blob with no row, and through `put_and_lease` its caller would
    // also get no lease for the fill it just made. Inside the window the
    // sibling still sees the old row naming the old, linked blob, so it
    // repairs and reclaims nothing there, and with no write to make it runs
    // its whole course there while the seam holds the publication.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    let old = publisher.put("file://t", b"old body").unwrap();
    let body: &[u8] = b"refreshed in the window";
    let cas_key = sha256_hex(body);

    let recovery = recover_sibling_in_publish_window(
        &publisher,
        sibling,
        cas_key.clone(),
        WindowWait::UntilDone,
    );
    let put = publisher.put_and_lease("file://t", body);
    let sibling_outcome = finish_in_window(
        &recovery,
        "sibling recovery",
        false,
        "put_and_lease(file://t)",
        &put.as_ref().map(|put| &put.entry),
    );
    let put = put.unwrap();
    assert_eq!(put.entry.cas_key, cas_key);

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "#777: sibling recovery ({sibling_outcome:?}) in the commit-to-link window \
         of a repoint left a blob under sha256/ with no cache_entries row"
    );
    assert!(
        put.lease.is_some(),
        "put_and_lease must lease the blob it just published"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "a refreshed target must resolve to the bytes it was refreshed with"
    );
    assert!(
        !old.path.exists(),
        "the blob the row stopped naming is reclaimed, not leaked"
    );
    assert_eq!(
        sibling_outcome.missing_cas_removed, 0,
        "#777: the sibling's recovery observed a committed row whose CAS file \
         was not linked yet"
    );
    // The sibling finished before the commit, so the displaced old blob was
    // still named by the row it read, and the publisher is the one that
    // reclaims it. A sibling that ran after the commit could reclaim it
    // legitimately; this pins that it did not run there.
    assert_eq!(
        sibling_outcome.rows_reaped, 0,
        "the sibling's recovery ({sibling_outcome:?}) reclaimed or reaped something, \
         which inside the window it has nothing to"
    );

    drop(put);
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn sibling_recovery_repairing_a_row_waits_out_the_publish_window() {
    // A row whose blob is gone hands the sibling's recovery a write. With the
    // window open it would repair that row and the publication's alike inside
    // it, stranding the blob as above. Here the repair waits for the
    // publisher's write lock, so the seam's wait expires and the recovery
    // resumes only once the publication has committed with its file linked;
    // it read the rows before that commit, so it never sees the new row.
    // The rest of that pass, its orphan reclaim included, also runs after
    // the commit and must spare the committed blob.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    // Planted after both opens, whose own recovery would repair it first.
    plant_missing_blob_row(&publisher, "file://gone");
    let body: &[u8] = b"published past a repair";
    let cas_key = sha256_hex(body);

    let recovery =
        recover_sibling_in_publish_window(&publisher, sibling, cas_key.clone(), WindowWait::Timed);
    let entry = publisher.put("file://t", body);
    let sibling_outcome = finish_in_window(
        &recovery,
        "sibling recovery",
        false,
        "put(file://t)",
        &entry,
    );
    let entry = entry.unwrap();
    assert_eq!(entry.cas_key, cas_key);

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "#777: sibling recovery ({sibling_outcome:?}) repairing a row in the \
         commit-to-link window left a blob under sha256/ with no cache_entries row"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "a put that reported success must resolve to the bytes it published"
    );
    // Exactly the planted row: the write was made, and the publication's row
    // was never seen without its file. The planted row is as fresh as the
    // publication's, so this is also the check that the window is not hidden
    // behind a time grace: one would skip both rows and leave the count at 0.
    assert_repaired_only_the_planted_row(&sibling_outcome);

    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn sibling_recovery_reaping_a_dead_sentinel_waits_out_the_repoint_window() {
    // The repoint, with a dead lease owner's sentinel and row handing the
    // sibling's recovery a write before it reads any `entries` row. With the
    // window open the reap would go through inside it and the recovery would
    // then strand the new blob as above. Here the reap of the owner's row
    // waits for the publisher's write lock (recovery takes it only once it
    // has found that write to make), and the recovery reads the rows only
    // after the commit, when the new row's file is linked. The rest of that
    // pass, its orphan reclaim included, here too runs after the commit and
    // must spare the committed blob.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    let old = publisher.put("file://t", b"old body").unwrap();
    // Planted after both opens, whose own recovery would reap it first.
    plant_dead_sentinel(&publisher, &config().state_dir());
    let body: &[u8] = b"refreshed past a reap";
    let cas_key = sha256_hex(body);

    let recovery =
        recover_sibling_in_publish_window(&publisher, sibling, cas_key.clone(), WindowWait::Timed);
    let put = publisher.put_and_lease("file://t", body);
    let sibling_outcome = finish_in_window(
        &recovery,
        "sibling recovery",
        false,
        "put_and_lease(file://t)",
        &put.as_ref().map(|put| &put.entry),
    );
    let put = put.unwrap();
    assert_eq!(put.entry.cas_key, cas_key);

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "#777: sibling recovery ({sibling_outcome:?}) reaping a dead sentinel in \
         the commit-to-link window of a repoint left a blob under sha256/ with no \
         cache_entries row"
    );
    assert!(
        put.lease.is_some(),
        "put_and_lease must lease the blob it just published"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "a refreshed target must resolve to the bytes it was refreshed with"
    );
    assert!(
        !old.path.exists(),
        "the blob the row stopped naming is reclaimed, not leaked"
    );
    assert_eq!(
        sibling_outcome.missing_cas_removed, 0,
        "#777: the sibling's recovery observed a committed row whose CAS file \
         was not linked yet"
    );

    drop(put);
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn sibling_recovery_blocked_behind_a_repair_keeps_the_repointed_row() {
    // The repoint, with a row to repair ahead of the target in the recovery's
    // scan: the planted row goes in first, so it comes first in rowid order
    // (and in key order). With the window open the recovery would strand the
    // new blob as above. Here the planted repair waits out the publication,
    // but the recovery's snapshot of `entries`, read before that wait, still
    // names the old blob, which the publisher reclaims once it commits.
    // Finding that blob gone, a repair by target alone would delete the
    // target's row, which by then names the new, linked blob, and a fill
    // that reported success would no longer resolve. Recovery's repair also
    // matches the CAS key, so it leaves the repointed row alone and the
    // repair count stays at the planted row.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    // Planted after both opens, whose own recovery would repair it first.
    plant_missing_blob_row(&publisher, "file://gone");
    let old = publisher.put("file://t", b"old body").unwrap();
    let body: &[u8] = b"refreshed past a repair";
    let cas_key = sha256_hex(body);

    let recovery =
        recover_sibling_in_publish_window(&publisher, sibling, cas_key.clone(), WindowWait::Timed);
    let put = publisher.put_and_lease("file://t", body);
    let sibling_outcome = finish_in_window(
        &recovery,
        "sibling recovery",
        false,
        "put_and_lease(file://t)",
        &put.as_ref().map(|put| &put.entry),
    );
    let put = put.unwrap();
    assert_eq!(put.entry.cas_key, cas_key);

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "#777: sibling recovery ({sibling_outcome:?}) repairing a row in the \
         commit-to-link window of a repoint left a blob under sha256/ with no \
         cache_entries row"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "the sibling's recovery ({sibling_outcome:?}) deleted the refreshed \
         target's row on the strength of a snapshot that still named the old \
         blob; the repair must delete only a row that still names the blob it \
         found missing"
    );
    assert!(
        !old.path.exists(),
        "the blob the row stopped naming is reclaimed, not leaked"
    );
    assert_repaired_only_the_planted_row(&sibling_outcome);

    drop(put);
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn an_outside_connection_in_the_publish_window_sees_no_row_without_its_blob() {
    // The sibling tests race a second `Cache` in this process, so excluding
    // recovery with a process-local lock would pass them and leave the window
    // open to every other process. This test reads the index from inside the
    // window through a connection of its own, which only SQLite's locking
    // reaches. Were the rows committed before the link, it would see them
    // with no blob behind them. They are not committed yet: a WAL reader does
    // not wait for the writer, so it reads the snapshot from before them, and
    // it must find no row without its blob. The seam holds the publication
    // until the read is done, so the read cannot slip past the commit, where
    // it would find the blob linked whether or not the window is open.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"read from outside the window";
    let cas_key = sha256_hex(body);

    let outside_read = run_in_publish_window(
        &publisher,
        cas_key.clone(),
        WindowWait::UntilDone,
        move || rows_without_blob_seen_from_outside(&cache_root),
    );
    let entry = publisher.put("file://t", body);
    let without_blob = finish_in_window(
        &outside_read,
        "the outside connection's read",
        false,
        "put(file://t)",
        &entry,
    );
    let entry = entry.unwrap();
    assert_eq!(entry.cas_key, cas_key);

    assert_eq!(
        without_blob,
        Vec::<String>::new(),
        "#777: a connection outside every Cache read committed index rows whose \
         blob was not linked yet; only the publication's own write transaction \
         keeps them from another process"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(body),
        "a put that reported success must resolve to the bytes it published"
    );
}

#[test]
fn sibling_recovery_in_the_publish_window_is_harmless_once_the_blob_is_linked() {
    // Control: the content is already linked under another target, so the
    // publication's link is a no-op and the window exposes no missing file.
    // The same seam and sibling recovery must leave a consistent cache, and
    // the sibling must find no row without its file, which shows the
    // failures above come from the unlinked file, not the harness.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    let body: &[u8] = b"already linked";
    let first = publisher.put("file://a", body).unwrap();

    // Read-only like the recovery in the first test, so it too runs its
    // whole course inside the window.
    let recovery = recover_sibling_in_publish_window(
        &publisher,
        sibling,
        first.cas_key,
        WindowWait::UntilDone,
    );
    let put = publisher.put("file://b", body);
    let sibling_outcome =
        finish_in_window(&recovery, "sibling recovery", true, "put(file://b)", &put);
    put.unwrap();

    assert_eq!(
        rowless_blobs(&publisher, &cache_root),
        Vec::<String>::new(),
        "an already-linked blob keeps its tracking row"
    );
    for target in ["file://a", "file://b"] {
        assert_eq!(
            publisher.get(target).unwrap().as_deref(),
            Some(body),
            "{target} must resolve to the shared bytes"
        );
    }
    assert_eq!(
        sibling_outcome.missing_cas_removed, 0,
        "an already-linked publication exposes no missing file"
    );
}

/// What a publication whose COMMIT was refused had on disk at that COMMIT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AtCommit {
    /// The blob was at its CAS path.
    blob_linked: bool,
    /// The staged blob was at its publication marker in the publisher's
    /// staging dir.
    marker_present: bool,
}

/// A commit hook [`refuse_publication_commit`] installed.
struct RefusedCommit {
    /// Set by the publish commit seam when it arms the hook.
    armed_by_seam: Arc<AtomicBool>,
    /// Set by the hook when it refuses the COMMIT that follows the seam.
    at_commit: Arc<Mutex<Option<AtCommit>>>,
    refusals: Arc<AtomicUsize>,
}

/// Make the COMMIT of `publisher`'s next publication of `cas_key` fail.
///
/// A commit hook that returns true refuses the COMMIT, and SQLite rolls the
/// transaction back, which is the state a failed COMMIT leaves. The hook is
/// per connection and sees no key, so the publish commit seam arms it: the
/// seam fires once the blob is linked, with the connection and the write lock
/// held, so the next COMMIT on that connection is the publication's. The hook
/// records what is on disk at that COMMIT itself, so a marker removed between
/// the seam and the COMMIT shows. It disarms as it refuses, and the
/// reclamation that follows on the same connection commits normally. Neither
/// the seam nor the hook waits on anything the publisher holds, and neither
/// panics, which would hang or poison the publisher.
fn refuse_publication_commit(publisher: &Cache, cas_key: String) -> RefusedCommit {
    let at_commit = Arc::new(Mutex::new(None));
    let armed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let armed_by_seam = Arc::new(AtomicBool::new(false));
    let refusals = Arc::new(AtomicUsize::new(0));
    let cache_root = publisher.configured_root.clone();
    let staging_root = publisher.staging_root.clone();
    let seam_armed = Arc::clone(&armed);
    let seam_armed_by_seam = Arc::clone(&armed_by_seam);
    let seam_refusals = Arc::clone(&refusals);
    publisher.set_publish_commit_seam(Arc::new(move |key| {
        if key != cas_key || seam_refusals.load(Ordering::SeqCst) > 0 {
            return;
        }
        if let Ok(mut armed) = seam_armed.lock() {
            *armed = Some(key.to_owned());
            seam_armed_by_seam.store(true, Ordering::SeqCst);
        }
    }));
    let hook_refusals = Arc::clone(&refusals);
    let hook_at_commit = Arc::clone(&at_commit);
    publisher
        .conn()
        .unwrap()
        .commit_hook(Some(move || {
            let Some(key) = armed.lock().ok().and_then(|mut armed| armed.take()) else {
                return false;
            };
            if let Ok(mut at_commit) = hook_at_commit.lock() {
                *at_commit = Some(AtCommit {
                    blob_linked: cas_path(&CacheConfig::new(&cache_root).store_dir(), &key)
                        .is_ok_and(|path| path.exists()),
                    marker_present: existing_publication_marker(&staging_root, &key).exists(),
                });
            }
            hook_refusals.fetch_add(1, Ordering::SeqCst);
            true
        }))
        .unwrap();
    RefusedCommit {
        armed_by_seam,
        at_commit,
        refusals,
    }
}

impl RefusedCommit {
    /// Remove the hook once the put under test, `operation`, has returned
    /// `result`, check that it refused exactly one COMMIT, and report what
    /// was on disk at it. A failed check says whether the seam never armed
    /// the hook or the hook, once armed, saw no COMMIT, and what the put
    /// returned. The seam stays installed but records only once, so later
    /// puts of the same content run unhindered.
    #[track_caller]
    fn finish(self, publisher: &Cache, operation: &str, result: &dyn std::fmt::Debug) -> AtCommit {
        publisher
            .conn()
            .unwrap()
            .commit_hook(None::<fn() -> bool>)
            .unwrap();
        seam_fired(
            self.armed_by_seam.load(Ordering::SeqCst).then_some(()),
            "publish commit",
            operation,
            result,
        );
        let at_commit = *self.at_commit.lock().unwrap();
        let at_commit = at_commit.unwrap_or_else(|| {
            panic!(
                "the publish commit seam fired for {operation}, but no COMMIT followed \
                 on the publisher's connection for the hook to refuse; {operation} \
                 returned {result:?}"
            )
        });
        assert_eq!(
            self.refusals.load(Ordering::SeqCst),
            1,
            "the hook must refuse the publication's COMMIT, and only that one; \
             {operation} returned {result:?}"
        );
        at_commit
    }
}

/// The rows of `cache`'s index that name `cas_key`: the targets whose
/// `entries` row does, and whether a `cache_entries` row tracks it.
fn rows_naming(cache: &Cache, cas_key: &str) -> (Vec<String>, bool) {
    let conn = cache.conn().unwrap();
    let mut statement = conn
        .prepare("SELECT resolved_target FROM entries WHERE cas_key = ?1 ORDER BY resolved_target")
        .unwrap();
    let targets = statement
        .query_map(params![cas_key], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let tracked = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cache_entries WHERE cas_key = ?1)",
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap();
    (targets, tracked)
}

/// Names in `cache`'s own staging dir besides its bookkeeping (the owner lock,
/// under either of its names): staged bytes or publication markers a
/// publication left behind.
fn staging_leftovers(cache: &Cache) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&cache.staging_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            !matches!(
                name.as_str(),
                INSTANCE_OWNER_LOCK | INSTANCE_OWNER_LOCK_PENDING
            )
        })
        .collect();
    names.sort();
    names
}

/// The put whose COMMIT was refused reported the failure and cleared what it
/// staged: its publication marker, which a later recovery would otherwise
/// settle against rows that never existed, and the staged bytes themselves.
fn assert_publication_failed_cleanly(
    publisher: &Cache,
    put: Result<ByteCacheEntry>,
    cas_key: &str,
) {
    if let Ok(entry) = put {
        panic!("a put whose COMMIT was refused reported success: {entry:?}");
    }
    assert!(
        !existing_publication_marker(&publisher.staging_root, cas_key).exists(),
        "the failed publication left its marker in the publisher's staging dir"
    );
    assert_eq!(
        staging_leftovers(publisher),
        Vec::<String>::new(),
        "the failed publication left staged files behind"
    );
}

/// `cache`'s index tracks every blob under `cache_root` and its size budget
/// counts every byte there.
fn assert_index_covers_disk(cache: &Cache, cache_root: &Path) {
    assert_eq!(
        rowless_blobs(cache, cache_root),
        Vec::<String>::new(),
        "a blob under sha256/ has no cache_entries row; nothing reclaims or budgets it"
    );
    assert_eq!(
        cache.status().unwrap().total_bytes,
        blobs_on_disk(cache_root).values().sum::<u64>(),
        "the size budget must count every byte under sha256/"
    );
}

#[test]
fn a_publication_whose_commit_fails_reclaims_the_blob_it_linked() {
    // Fresh content, so the publication's own link creates the blob. The
    // COMMIT is refused after that link and the rows roll back, which leaves
    // a blob no row tracks: nothing that walks rows ever reclaims or counts
    // it, and while the publisher lives no recovery settles its marker. So
    // the publication reclaims the blob itself before it reports the
    // failure, and clears its marker and staged bytes. A retry then publishes
    // normally, which shows the rollback left the connection outside any
    // transaction and the staging names free.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"linked, then rolled back";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();
    assert!(!blob.exists());

    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(&publisher, "put(file://t)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the publication linked the blob \
         through its marker, or this test does not reach a rolled-back link"
    );
    assert_publication_failed_cleanly(&publisher, put, &cas_key);

    assert!(
        !blob.exists(),
        "a blob the failed publication linked itself, and no row tracks after \
         the rollback, must be reclaimed"
    );
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "the refused COMMIT must leave no row naming the blob"
    );
    assert_eq!(
        publisher.entry("file://t").unwrap(),
        None,
        "the refused COMMIT must leave the target without a row"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    let retried = publisher.put("file://t", body).unwrap();
    assert!(retried.path.exists(), "a retry links the blob again");
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

#[test]
fn a_failed_commit_spares_a_blob_another_target_tracks() {
    // The content is already linked and tracked under another target, so
    // the publication's link finds the blob in place and creates nothing.
    // When its COMMIT is refused, the rollback restores exactly the rows
    // that tracked the blob before, and the publication leaves the file
    // alone: the other target still resolves through it, and only the
    // target being filled goes without a row.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"shared by two targets";
    let first = publisher.put("file://a", body).unwrap();

    let refused = refuse_publication_commit(&publisher, first.cas_key.clone());
    let put = publisher.put("file://b", body);
    let at_commit = refused.finish(&publisher, "put(file://b)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused with the shared blob in place and the \
         publication's marker staged"
    );
    assert_publication_failed_cleanly(&publisher, put, &first.cas_key);

    assert!(
        first.path.exists(),
        "a failed publication must not unlink a blob it did not create"
    );
    assert_eq!(
        publisher.get("file://a").unwrap().as_deref(),
        Some(body),
        "the other target must still resolve to the shared bytes"
    );
    assert_eq!(
        rows_naming(&publisher, &first.cas_key),
        (vec!["file://a".to_owned()], true),
        "the rollback must restore exactly the rows that tracked the blob before"
    );
    assert_eq!(
        publisher.entry("file://b").unwrap(),
        None,
        "the refused COMMIT must leave the target being filled without a row"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    drop(publisher);
    assert_consistent_after_reopen(config(), "file://a", body);
}

#[test]
fn a_failed_commit_spares_a_blob_it_adopted() {
    // A failed publication reclaims only a blob its own link created. A blob
    // already at the CAS path with no row (one an older release stranded, or
    // one an index started cold over this root left untracked) is adopted by
    // the link, and the rollback must leave it for the explicit sweep.
    let temp = tempfile::tempdir().unwrap();
    let cache_root = temp.path().join("cache");
    let publisher = Cache::open(CacheConfig {
        cache_root: cache_root.clone(),
    })
    .unwrap();
    let body: &[u8] = b"in place before the publication, tracked by no row";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();
    fs::create_dir_all(blob.parent().unwrap()).unwrap();
    fs::write(&blob, body).unwrap();

    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://b", body);
    let at_commit = refused.finish(&publisher, "put(file://b)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused with the adopted blob in place and the \
         publication's marker staged"
    );
    assert_publication_failed_cleanly(&publisher, put, &cas_key);

    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "after the rollback no row names the blob, so only whether the \
         publication's own link created it can keep it from reclaiming it"
    );
    assert_eq!(
        fs::read(&blob).ok().as_deref(),
        Some(body),
        "a failed publication unlinked a blob it adopted rather than created"
    );
}

#[test]
fn a_refresh_whose_commit_fails_keeps_the_target_on_its_old_blob() {
    // Refreshing a target with fresh content: the publication repoints the
    // row and links a new blob, then its COMMIT is refused. The rollback
    // restores the row naming the old blob, so the failed refresh reclaims
    // the new blob it linked and leaves the old one in place: a fill that
    // failed must not cost the target the bytes it already had, nor leave
    // the new bytes behind with no row.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let old_body: &[u8] = b"old body";
    let old = publisher.put("file://t", old_body).unwrap();
    let body: &[u8] = b"refreshed, then rolled back";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();

    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(&publisher, "put(file://t)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the refresh linked its new blob \
         through its marker"
    );
    assert_publication_failed_cleanly(&publisher, put, &cas_key);

    assert!(
        !blob.exists(),
        "the new blob the failed refresh linked, and no row tracks after the \
         rollback, must be reclaimed"
    );
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "the refused COMMIT must leave no row naming the new blob"
    );
    assert!(
        old.path.exists(),
        "a failed refresh must leave the blob its target still names"
    );
    assert_eq!(
        publisher.entry("file://t").unwrap(),
        Some(old),
        "the rollback must leave the target's row naming the old blob"
    );
    assert_eq!(
        publisher.get("file://t").unwrap().as_deref(),
        Some(old_body),
        "a failed refresh must leave the target resolving to its old bytes"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", old_body);
}

#[test]
fn a_failed_commit_spares_a_blob_a_sibling_adopts_before_the_reclaim() {
    // The reclaim after a refused COMMIT runs once the rollback has released
    // the write lock, so another publication of the same content can take the
    // lock first, find the blob already at its CAS path, adopt it and commit a
    // row naming it. The reclaim must therefore recheck, under the write lock,
    // that no row names the blob before it unlinks; unlinking on the strength
    // of "this call created it" would leave the sibling's committed row over a
    // missing file. The sibling publishes from the rollback seam, which fires
    // with the publisher holding neither the write lock nor anything the
    // sibling's own connection needs, so it can run to completion there.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let sibling = Arc::new(Cache::open(config()).unwrap());
    let body: &'static [u8] = b"rolled back, then adopted";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();

    let adopted: Arc<Mutex<Option<Outcome<ByteCacheEntry>>>> = Arc::default();
    let seam_adopted = Arc::clone(&adopted);
    let seam_key = cas_key.clone();
    let seam_sibling = Arc::clone(&sibling);
    publisher.set_publish_rollback_seam(Arc::new(move |key| {
        let Ok(mut adopted) = seam_adopted.lock() else {
            return;
        };
        if key != seam_key || adopted.is_some() {
            return;
        }
        *adopted = Some(
            seam_sibling
                .put("file://adopter", body)
                .map_err(|error| error.to_string()),
        );
    }));
    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(&publisher, "put(file://t)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the publication linked the blob"
    );
    let adopted = seam_fired(
        adopted.lock().unwrap().take(),
        "publish rollback",
        "put(file://t)",
        &put,
    );
    assert_publication_failed_cleanly(&publisher, put, &cas_key);
    let adopted =
        adopted.unwrap_or_else(|error| panic!("the sibling's publication failed: {error}"));
    assert_eq!(adopted.cas_key, cas_key);

    assert!(
        blob.exists(),
        "the failed publication's reclaim unlinked a blob a sibling had adopted \
         and committed a row for; the reclaim must recheck under the write lock"
    );
    assert_eq!(
        sibling.get("file://adopter").unwrap().as_deref(),
        Some(body),
        "the sibling's committed publication must resolve to its bytes"
    );
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (vec!["file://adopter".to_owned()], true),
        "only the sibling's rows name the blob"
    );
    assert_index_covers_disk(&publisher, &cache_root);
}

/// Publish `body` through `publisher` with its COMMIT refused after the link
/// and its reclaim made to fail, so the publication keeps its marker as the
/// only record of the rowless blob. The reclaim's unlink is refused through
/// `refuse_cas_unlink`, which fails it whatever the platform or the process's
/// privileges, and is allowed again before this returns. Returns the blob and
/// the kept marker.
fn keep_a_marker(publisher: &Cache, cache_root: &Path, body: &[u8]) -> (PathBuf, PathBuf) {
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(cache_root).store_dir(), &cas_key).unwrap();
    let refused_unlink = refuse_cas_unlink(&blob);
    let refused = refuse_publication_commit(publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(publisher, "put(file://t)", &put);
    seam_fired(
        refused_unlink.fired(),
        "CAS unlink refusal",
        "put(file://t)",
        &put,
    );
    drop(refused_unlink);
    assert!(
        at_commit.blob_linked && put.is_err(),
        "precondition: the COMMIT was refused after the publication linked its blob"
    );
    assert!(
        blob.exists(),
        "precondition: the reclaim's unlink failed, so the rowless blob is on disk"
    );
    let marker = existing_publication_marker(&publisher.staging_root, &cas_key);
    assert!(
        same_file::is_same_file(&marker, &blob).unwrap_or(false),
        "precondition: the failed publication kept its marker, the blob's own file"
    );
    (blob, marker)
}

#[test]
fn a_kept_marker_survives_a_clean_drop_and_the_reopen_settles_its_blob() {
    // The marker a failed publication keeps is the only record of the rowless
    // blob it linked, so it has to outlive the cache: a clean drop that
    // removed the staging dir would leave that blob untracked for good. The
    // drop keeps the dir instead, and the next open's recovery finds it dead,
    // its owner lock released, and settles the blob from the marker.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let (blob, marker) = keep_a_marker(&publisher, &cache_root, b"kept across a clean drop");
    let staging_root = publisher.staging_root.clone();

    drop(publisher);
    assert!(
        marker.exists(),
        "a clean drop erased the kept marker, the only record of a rowless blob, \
         so no recovery can settle it"
    );

    let reopened = Cache::open(config()).unwrap();
    assert!(
        !blob.exists(),
        "the reopen's recovery must settle the rowless blob the kept marker names"
    );
    assert!(
        !staging_root.exists(),
        "the dropped instance's dir must be reaped once its marker is settled"
    );
    assert_index_covers_disk(&reopened, &cache_root);
}

#[test]
fn a_failed_retry_of_the_same_content_leaves_the_kept_marker() {
    // A retry of the same content in the same instance finds the stranded
    // blob already linked and adopts it; if its COMMIT is refused too, it
    // cleans up its own marker. Were markers named by content alone, that
    // marker would be the kept one, and the cleanup would erase the only
    // record of the rowless blob. Each publication's marker is its own.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"kept, then retried and refused again";
    let (blob, marker) = keep_a_marker(&publisher, &cache_root, body);

    let refused = refuse_publication_commit(&publisher, sha256_hex(body));
    let retry = publisher.put("file://t", body);
    refused.finish(&publisher, "the retry's put(file://t)", &retry);
    assert!(
        retry.is_err(),
        "precondition: the retry's COMMIT was refused too"
    );

    assert!(
        marker.exists() && same_file::is_same_file(&marker, &blob).unwrap_or(false),
        "a failed retry of the same content removed the marker an earlier \
         publication kept, the only record of the rowless blob it linked"
    );
    drop(publisher);
    let reopened = Cache::open(config()).unwrap();
    assert!(
        !blob.exists(),
        "the reopen's recovery must settle the rowless blob the kept marker names"
    );
    assert_index_covers_disk(&reopened, &cache_root);
}

#[test]
fn a_clean_drop_removes_a_leftover_marker_whose_blob_a_row_tracks() {
    // A marker can outlive its publication when the removal after COMMIT
    // fails. It then records nothing (a row tracks the blob), and as a second
    // link it would keep the blob's space alive after eviction unlinks the
    // CAS path, and keep the staging dir. The drop removes it.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.path().join("cache"),
    })
    .unwrap();
    let entry = cache
        .put("file://t", b"committed, marker left over")
        .unwrap();
    let leftover = new_publication_marker(&cache.staging_root, &entry.cas_key);
    fs::hard_link(&entry.path, &leftover).unwrap();
    let staging_root = cache.staging_root.clone();

    drop(cache);

    assert!(
        !leftover.exists(),
        "a clean drop kept a marker whose blob a row tracks, a second link that \
         keeps the blob's space alive past eviction"
    );
    assert!(!staging_root.exists());
}

#[test]
fn a_clean_drop_with_no_kept_marker_removes_its_staging_dir() {
    // Control: only a kept marker holds the dir back.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.path().join("cache"),
    })
    .unwrap();
    cache.put("file://t", b"published and committed").unwrap();
    let staging_root = cache.staging_root.clone();
    drop(cache);
    assert!(!staging_root.exists());
}

#[test]
fn a_failed_commit_whose_reclaim_fails_keeps_its_marker_for_recovery() {
    // Fresh content, so the publication's own link creates the blob, and the
    // COMMIT is refused after that link. The rollback seam then refuses the
    // blob's unlink (`refuse_cas_unlink`), so the reclaim that follows fails
    // it and the blob stays on disk with no row. The publication marker
    // is then the only record that names that blob: recovery settles only
    // what a dead run's markers name and never walks `sha256/`. So the
    // failed publication keeps the marker where it would otherwise clear it,
    // and a recovery that finds the run dead settles the blob from it.
    //
    // The publisher stays open, so the dead run is built beside it from what
    // that dir holds: its index file, an owner
    // lock nothing holds, and the marker, hard-linked so it stays the blob's
    // own file. Settling unlinks a marked blob only when the marker is that
    // file (the run's own link created it), so this also pins that the kept
    // marker is the one the link was made from, not a copy.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"rolled back, and the reclaim refused";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();

    // The guard the rollback seam leaves here lets the unlink succeed again
    // when the test takes and drops it, or when the test unwinds.
    let unlink_refusal: Arc<Mutex<Option<RefusedCasUnlink>>> = Arc::default();
    let seam_refusal = Arc::clone(&unlink_refusal);
    let seam_key = cas_key.clone();
    let seam_blob = blob.clone();
    publisher.set_publish_rollback_seam(Arc::new(move |key| {
        if key != seam_key {
            return;
        }
        if let Ok(mut refusal) = seam_refusal.lock()
            && refusal.is_none()
        {
            *refusal = Some(refuse_cas_unlink(&seam_blob));
        }
    }));
    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(&publisher, "put(file://t)", &put);
    // The rollback seam must refuse the blob's unlink before the reclaim, or
    // this test does not reach a reclaim that fails.
    let refusal = seam_fired(
        unlink_refusal.lock().unwrap().take(),
        "publish rollback",
        "put(file://t)",
        &put,
    );
    seam_fired(refusal.fired(), "CAS unlink refusal", "put(file://t)", &put);
    drop(refusal);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the publication linked the blob \
         through its marker"
    );
    if let Ok(entry) = put {
        panic!("a put whose COMMIT was refused reported success: {entry:?}");
    }
    let marker = existing_publication_marker(&publisher.staging_root, &cas_key);

    assert!(
        blob.exists(),
        "precondition: the reclaim's unlink was refused, so the blob is still on disk"
    );
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "the refused COMMIT must leave no row naming the blob"
    );
    assert!(
        marker.exists(),
        "a failed publication whose reclaim also failed removed its marker, the \
         only record of the rowless blob it linked; no recovery can settle it now"
    );
    assert!(
        same_file::is_same_file(&marker, &blob).unwrap(),
        "the kept marker must be the blob's own file, which is what lets a \
         recovery settle the blob as one this run's link created"
    );
    assert_eq!(
        staging_leftovers(&publisher),
        vec![marker.file_name().unwrap().to_string_lossy().into_owned()],
        "the failed publication must keep its marker and nothing else it staged"
    );

    // Opened before the dead run is planted, so its own recovery does not
    // settle it and the one below reports what it settled.
    let sibling = Cache::open(config()).unwrap();
    let dead_run = CacheConfig::new(&cache_root)
        .store_dir()
        .join("staging")
        .join(format!("{DEAD_PID}-0-0"));
    fs::create_dir_all(&dead_run).unwrap();
    fs::write(dead_run.join(INSTANCE_OWNER_LOCK), b"").unwrap();
    fs::hard_link(&marker, new_publication_marker(&dead_run, &cas_key)).unwrap();

    let settled = sibling.recover().unwrap();
    assert_eq!(
        settled.stranded_publications_reclaimed, 1,
        "a recovery that finds the run dead must settle the blob its kept marker \
         names ({settled:?})"
    );
    assert!(
        !blob.exists(),
        "settling the kept marker must unlink the rowless blob"
    );
    assert!(
        !dead_run.exists(),
        "the dead run's dir must be reaped once its marker is settled"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    let retried = publisher.put("file://t", body).unwrap();
    assert!(retried.path.exists(), "a retry links the blob again");
    drop(sibling);
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}

/// Whether `cas_key` is tombstoned in `cache`'s index.
fn tombstoned(cache: &Cache, cas_key: &str) -> bool {
    is_tombstoned(&cache.conn().unwrap(), cas_key).unwrap()
}

#[test]
fn a_failed_commit_over_a_replaced_blob_another_target_tracks_keeps_the_replacement() {
    // A lookup found the blob two targets share truncated, and its own lease
    // kept its purge from unlinking it, so the file stays at its CAS path,
    // tombstoned, and the other target still names it. The refetch's publish
    // meets that file and replaces it with its own staged copy, so the file
    // at the CAS path is now the publication's own, as after a fresh link.
    // When its COMMIT is refused, the reclaim must still leave that file: the
    // other target's rows track the key, and the file is the good copy they
    // now resolve to. Reclaiming it as a fresh link's would leave those rows
    // naming a file that is gone. The tombstone the replace lifted comes back
    // with the rollback, so the next publish replaces the file again.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"shared, found truncated, then replaced";
    let first = publisher.put("file://a", body).unwrap();
    assert_eq!(
        publisher.put("file://b", body).unwrap().cas_key,
        first.cas_key
    );
    damage_cas_blob(&first.path, &body[..body.len() / 2]);
    assert!(
        publisher.lookup("file://a").unwrap().is_none(),
        "setup: the lookup that found its blob truncated is a miss"
    );
    assert!(
        first.path.exists() && tombstoned(&publisher, &first.cas_key),
        "setup: the lookup's own lease kept the purge from unlinking the blob, \
         and the purge tombstoned it"
    );
    assert_eq!(
        rows_naming(&publisher, &first.cas_key),
        (vec!["file://b".to_owned()], true),
        "setup: the other target still names the truncated blob"
    );

    let refused = refuse_publication_commit(&publisher, first.cas_key.clone());
    let put = publisher.put("file://a", body);
    let at_commit = refused.finish(&publisher, "put(file://a)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the publication replaced the blob \
         through its marker"
    );
    assert_publication_failed_cleanly(&publisher, put, &first.cas_key);

    assert_eq!(
        fs::read(&first.path).ok().as_deref(),
        Some(body),
        "a failed publication that replaced a blob other rows track must leave \
         the replacement in place: those rows name it"
    );
    assert_eq!(
        rows_naming(&publisher, &first.cas_key),
        (vec!["file://b".to_owned()], true),
        "the rollback must restore exactly the rows that tracked the blob before"
    );
    assert!(
        tombstoned(&publisher, &first.cas_key),
        "the rollback must restore the tombstone the replace lifted"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    let retried = publisher.put("file://a", body).unwrap();
    assert_eq!(fs::read(&retried.path).unwrap(), body);
    assert!(
        !tombstoned(&publisher, &first.cas_key),
        "the retry's replace lifts the tombstone"
    );
    drop(publisher);
    // Two targets name one blob from here on, so the size budget, which
    // counts each target's bytes, is not checked against the disk.
    let reopened = Cache::open(config()).unwrap();
    for target in ["file://a", "file://b"] {
        assert_eq!(
            reopened.get(target).unwrap().as_deref(),
            Some(body),
            "{target} must resolve to the replacement after reopen"
        );
    }
    assert_eq!(rowless_blobs(&reopened, &cache_root), Vec::<String>::new());
}

#[test]
fn a_failed_commit_over_a_replaced_file_no_row_tracks_reclaims_the_replacement() {
    // A wrong-size file at the CAS path that no row names, tombstoned: a
    // tombstone can outlive its key's rows, as when a v2 process reclaimed
    // them without knowing of tombstones. The publish replaces the file, so
    // the file is its own, and when its COMMIT is refused nothing tracks the
    // key: the reclaim must unlink the replacement, as it does a fresh link,
    // and lift the tombstone with it, since the file it marked is gone.
    let temp = tempfile::tempdir().unwrap();
    let config = || CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let cache_root = config().cache_root;
    let publisher = Cache::open(config()).unwrap();
    let body: &[u8] = b"replaced over a rowless file, then rolled back";
    let cas_key = sha256_hex(body);
    let blob = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();
    fs::create_dir_all(blob.parent().unwrap()).unwrap();
    fs::write(&blob, &body[..body.len() / 2]).unwrap();
    publisher
        .conn()
        .unwrap()
        .execute(
            "INSERT INTO cas_tombstones (cas_key, marked_unix_ms) VALUES (?1, 1)",
            params![cas_key],
        )
        .unwrap();
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "setup: no row names the file"
    );

    let refused = refuse_publication_commit(&publisher, cas_key.clone());
    let put = publisher.put("file://t", body);
    let at_commit = refused.finish(&publisher, "put(file://t)", &put);
    assert_eq!(
        at_commit,
        AtCommit {
            blob_linked: true,
            marker_present: true,
        },
        "the COMMIT must be refused after the publication replaced the file \
         through its marker"
    );
    assert_publication_failed_cleanly(&publisher, put, &cas_key);

    assert!(
        !blob.exists(),
        "a failed publication that replaced a file no row tracks must reclaim \
         the replacement, as it does a blob its own link created"
    );
    assert!(
        !tombstoned(&publisher, &cas_key),
        "the reclaim that unlinked the file must lift its tombstone"
    );
    assert_eq!(
        rows_naming(&publisher, &cas_key),
        (Vec::new(), false),
        "the refused COMMIT must leave no row naming the blob"
    );
    assert_index_covers_disk(&publisher, &cache_root);

    let retried = publisher.put("file://t", body).unwrap();
    assert_eq!(fs::read(&retried.path).unwrap(), body);
    drop(publisher);
    assert_consistent_after_reopen(config(), "file://t", body);
}
