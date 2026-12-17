// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recovery settling a dead run's publications, and the explicit rowless sweep.
//!
//! A publication links its blob into the CAS inside the IMMEDIATE transaction
//! that writes its rows, so the one way left to strand a blob with no row is a
//! crash between that link and the COMMIT. Just before the link, the
//! publication renames its staged blob to `<cas_key>.<n>.pub` in its instance
//! staging dir, and it removes that name once the rows commit. A dead run's
//! staging dir is therefore the record of what it had in flight. Recovery
//! reaps the dirs whose `.owner` no live cache holds, and for each marker it
//! rechecks the blob under the write lock. It unlinks the blob only if neither
//! a `cache_entries` nor an `entries` row names it and the marker is that very
//! file (the dead run's link created the blob rather than finding it there);
//! either way the marker counts as settled and the dir is reaped. A
//! `cache_root` has one index, so every staging dir under it is that index's
//! to settle. Recovery never walks `sha256/`; that is the explicit sweep's.
//!
//! The tests here pin that (a real crash, a child process aborted between the
//! link and the COMMIT, is in `tests/crash_publication.rs`, a binary of its own
//! so its fork never holds copies of these tests' locks):
//! - settling unlinks only a marked blob no row tracks, and keeps a dir whose
//!   unlink failed for a later pass;
//! - it leaves a blob the dead run adopted rather than created, reaping the
//!   dir all the same;
//! - an open that fails after it created its staging dir (here, failing to
//!   record its process lease) leaves no staging dir or `process_leases` row
//!   behind, and the dir of an open that died before publishing `.owner` is
//!   reaped even under this pid;
//! - `sweep_rowless_blobs`, the explicit full walk, unlinks only valid-key
//!   regular files no row tracks.
//!
//! The recheck and the unlink share one IMMEDIATE transaction, and the unlink
//! comes before that transaction ends, so only the write lock orders them
//! against a same-content publisher on another connection. Three race tests
//! pin that from both sides: a publisher paused between its link and its
//! COMMIT makes settling wait, and a publisher started from inside settling's
//! (or the sweep's) transaction waits for it. Each wait is detected by a busy
//! handler on the waiting connection rather than by a timed window, and every
//! wait is bounded.

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::*;

/// Bound on every wait that a correct cache keeps short: a paused publisher
/// being released, a blocked sibling getting the lock, a thread finishing. Far
/// above what any of them takes when the cache behaves.
const BOUNDED: Duration = TEST_EVENT_BOUND;

/// The pid in the lease owner a planted dead run's dir is named after. The
/// dir's free `.owner` decides its fate, as would the owner's missing
/// sentinel; this pid plays no part.
const DEAD_PID: u32 = 99_995;

type PutResult = std::result::Result<ByteCacheEntry, String>;

/// The two roots most tests here open, under one tempdir.
fn config(temp: &tempfile::TempDir) -> CacheConfig {
    CacheConfig {
        cache_root: temp.path().join("cache"),
    }
}

/// Write `bytes` into the CAS under their own digest with no index row: what a
/// publication that linked its blob and died before COMMIT leaves behind.
fn plant_rowless_blob(cache_root: &Path, bytes: &[u8]) -> PathBuf {
    let path = cas_path(
        &CacheConfig::new(cache_root).store_dir(),
        &sha256_hex(bytes),
    )
    .unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    path
}

/// Content whose digest lands in `shard`.
fn bytes_in_shard(shard: &str, tag: &str) -> Vec<u8> {
    (0_u32..1_000_000)
        .map(|n| format!("{tag} {n}").into_bytes())
        .find(|bytes| sha256_hex(bytes).starts_with(shard))
        .expect("a two-hex-digit shard is hit within a few hundred tries")
}

/// How many of `paths` are still on disk.
fn survivors(paths: &[PathBuf]) -> usize {
    paths.iter().filter(|path| path.exists()).count()
}

/// Plant a file at `relative` under `<cache_root>/ovcache-1/sha256/`.
fn plant_under_sha256(cache_root: &Path, relative: &str) -> PathBuf {
    let path = CacheConfig::new(cache_root)
        .store_dir()
        .join("sha256")
        .join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"not a blob this cache wrote").unwrap();
    path
}

/// Plant three files in `shard` whose joined names are not CAS keys: an
/// uppercase digest, a digest with a `.tmp` suffix, and one hex digit short.
fn plant_not_keys_in_shard(cache_root: &Path, shard: &str) -> Vec<PathBuf> {
    let upper = sha256_hex(b"uppercase").to_ascii_uppercase();
    let suffixed = sha256_hex(b"suffixed");
    let short = sha256_hex(b"one digit short");
    vec![
        plant_under_sha256(cache_root, &format!("{shard}/{}", &upper[2..])),
        plant_under_sha256(cache_root, &format!("{shard}/{}.tmp", &suffixed[2..])),
        plant_under_sha256(cache_root, &format!("{shard}/{}", &short[3..])),
    ]
}

/// Leave the staging dir a crashed run leaves: named after the run's lease
/// owner, whose sentinel is gone, with an empty `.owner` that is unlocked
/// because the kernel dropped the
/// flock with the process, a staged file it never published, and a
/// publication marker for each of `cas_keys`. A marker is the staged blob
/// renamed, and here each is one whose link created the CAS file, so it is a
/// hard link of that file wherever the file exists. A run that adopted a blob
/// already there leaves a copy instead; see [`plant_copied_marker`].
fn plant_dead_run(cache_root: &Path, cas_keys: &[&str]) -> PathBuf {
    let dir = CacheConfig::new(cache_root)
        .store_dir()
        .join("staging")
        .join(instance_staging_name(&new_owner_id(DEAD_PID, cache_root)));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(INSTANCE_OWNER_LOCK), b"").unwrap();
    fs::write(dir.join("never-published.tmp"), b"staged, never published").unwrap();
    for cas_key in cas_keys {
        let marker = new_publication_marker(&dir, cas_key);
        let blob = cas_path(&CacheConfig::new(cache_root).store_dir(), cas_key).unwrap();
        if fs::hard_link(&blob, &marker).is_err() {
            fs::write(&marker, b"").unwrap();
        }
    }
    dir
}

/// Give the dead run in `dir` a marker for `cas_key` that is a copy of the CAS
/// file rather than the file itself: what a publication leaves when its link
/// finds the content already there and adopts that file instead of creating
/// it.
fn plant_copied_marker(dir: &Path, cache_root: &Path, cas_key: &str) -> PathBuf {
    let marker = new_publication_marker(dir, cas_key);
    fs::copy(
        cas_path(&CacheConfig::new(cache_root).store_dir(), cas_key).unwrap(),
        &marker,
    )
    .unwrap();
    marker
}

/// Every `process_leases` row, as `(pid, started_unix_ms, state_root)`, read
/// through a connection of the test's own.
fn process_lease_rows(state_dir: &Path) -> Vec<(i64, i64, String)> {
    let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
    let mut statement = conn
        .prepare(
            "SELECT pid, started_unix_ms, state_root FROM process_leases \
             ORDER BY pid, started_unix_ms",
        )
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

/// Every instance staging dir under `cache_root`, sorted.
fn staging_dirs(cache_root: &Path) -> Vec<PathBuf> {
    let store_dir = CacheConfig::new(cache_root).store_dir();
    let mut dirs: Vec<PathBuf> = fs::read_dir(store_dir.join("staging"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.path())
        .collect();
    dirs.sort();
    dirs
}

/// Whether an `entries` row and a `cache_entries` row name `cas_key`, read
/// through a connection of the test's own, so no cache need be open.
fn rows_naming(state_dir: &Path, cas_key: &str) -> (bool, bool) {
    let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
    let named = |table: &str| -> bool {
        conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE cas_key = ?1)"),
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
    };
    (named("entries"), named("cache_entries"))
}

/// Drop `cas_key`'s `cache_entries` row and nothing else, leaving a blob that
/// only an `entries` row names.
fn untrack(cache: &Cache, cas_key: &str) {
    cache
        .conn()
        .unwrap()
        .execute(
            "DELETE FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
        )
        .unwrap();
}

/// Whether `cas_key` has a `cache_entries` row.
fn is_tracked(cache: &Cache, cas_key: &str) -> bool {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cache_entries WHERE cas_key = ?1)",
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
}

/// Tracked blobs whose file is gone: rows something unlinked from under.
fn tracked_without_file(cache: &Cache, cache_root: &Path) -> Vec<String> {
    let tracked: Vec<String> = {
        let conn = cache.conn().unwrap();
        let mut statement = conn.prepare("SELECT cas_key FROM cache_entries").unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    };
    tracked
        .into_iter()
        .filter(|cas_key| {
            !cas_path(&CacheConfig::new(cache_root).store_dir(), cas_key)
                .unwrap()
                .exists()
        })
        .collect()
}

/// Reports for [`report_blocked`], one slot per test that installs it, so tests
/// running in parallel never see each other's. A static because SQLite takes a
/// busy handler as a plain `fn`.
type BlockedReport = Box<dyn Fn() + Send>;
static BLOCKED: [Mutex<Option<BlockedReport>>; 3] = [const { Mutex::new(None) }; 3];

/// [`BLOCKED`] slot of the settling connection waiting for a paused publisher.
const SETTLER_WAITS: usize = 0;
/// [`BLOCKED`] slot of a sibling publishing inside settling's recheck.
const SIBLING_IN_SETTLE: usize = 1;
/// [`BLOCKED`] slot of a sibling publishing inside the sweep's recheck.
const SIBLING_IN_SWEEP: usize = 2;

/// Busy handler that reports each wait for a lock to slot `SLOT` of
/// [`BLOCKED`], then backs off and retries for about as long as the 5 s
/// `busy_timeout` it replaces. The 1 ms pause is that backoff, not
/// synchronization: the report is the signal.
fn report_blocked<const SLOT: usize>(attempts: i32) -> bool {
    if let Ok(slot) = BLOCKED[SLOT].lock()
        && let Some(report) = slot.as_ref()
    {
        report();
    }
    std::thread::sleep(Duration::from_millis(1));
    attempts < 5_000
}

fn set_blocked_report(slot: usize, report: Option<BlockedReport>) {
    *BLOCKED[slot].lock().unwrap() = report;
}

// ---------------------------------------------------------------------------
// What settling unlinks and what it keeps
// ---------------------------------------------------------------------------

#[test]
fn settling_unlinks_only_a_marked_blob_no_row_tracks() {
    // A marker says a publication was in flight, not that it failed: a crash
    // after the COMMIT and before the marker's removal leaves a marker for a
    // blob a committed row tracks. So a marker only nominates its blob, and
    // the recheck decides. The recheck counts an `entries` row too, because a
    // reader follows that row to the file even when `cache_entries` has lost
    // its own. Each case sits in a dir of its own, and each dir is reaped once
    // its marker is settled, whichever way. A rowless blob no marker names
    // stays: recovery does not walk `sha256/`, so what it cannot attribute to
    // its own dead run is left to the explicit sweep. Every marker here is the
    // blob itself, as when the dead run's link created it, so the recheck alone
    // decides.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config.clone()).unwrap();

    let stranded_body: &[u8] = b"linked by the dead run, never committed";
    let stranded = plant_rowless_blob(&cache_root, stranded_body);
    let committed = cache
        .put("file://committed", b"committed before the crash")
        .unwrap();
    let entries_only = cache
        .put("file://entries-only", b"named only by an entries row")
        .unwrap();
    untrack(&cache, &entries_only.cas_key);
    assert_eq!(
        rows_naming(&config.state_dir(), &entries_only.cas_key),
        (true, false),
        "precondition: only an entries row names this blob"
    );
    let unmarked = plant_rowless_blob(&cache_root, b"rowless, but no marker names it");
    let stranded_dir = plant_dead_run(&cache_root, &[&sha256_hex(stranded_body)]);
    let committed_dir = plant_dead_run(&cache_root, &[&committed.cas_key]);
    let entries_only_dir = plant_dead_run(&cache_root, &[&entries_only.cas_key]);

    let outcome = cache.recover().unwrap();

    assert_eq!(
        outcome.stranded_publications_reclaimed, 1,
        "exactly the one marked blob no row tracks is reclaimed"
    );
    assert!(
        !stranded.exists(),
        "a marked blob neither cache_entries nor entries names must be unlinked"
    );
    assert_eq!(
        cache.get("file://committed").unwrap().as_deref(),
        Some(&b"committed before the crash"[..]),
        "a marked blob whose rows committed before the crash must be kept"
    );
    assert_eq!(
        cache.get("file://entries-only").unwrap().as_deref(),
        Some(&b"named only by an entries row"[..]),
        "a marked blob an entries row names must be kept even with no \
         cache_entries row"
    );
    assert!(
        unmarked.exists(),
        "recovery must not walk sha256/: a rowless blob no dead run marked is \
         not its to judge"
    );
    for dir in [&stranded_dir, &committed_dir, &entries_only_dir] {
        assert!(
            !dir.exists(),
            "a dead run's dir must be reaped once its marker is settled: {}",
            dir.display()
        );
    }
}

#[test]
fn settling_leaves_a_blob_the_dead_run_adopted() {
    // A rowless blob the dead run's link found already in place (one an older
    // release stranded, or one an index that was started cold over this root
    // left untracked) was not that run's to reclaim: its marker is a copy, not
    // the file. Settling leaves it for the explicit sweep, and unlinks only
    // the blob the run's own link created.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let adopted_body: &[u8] = b"in place before the dead run linked it";
    let adopted = plant_rowless_blob(&cache_root, adopted_body);
    let created_body: &[u8] = b"linked by the dead run itself, never committed";
    let created = plant_rowless_blob(&cache_root, created_body);
    let dir = plant_dead_run(&cache_root, &[&sha256_hex(created_body)]);
    let copy = plant_copied_marker(&dir, &cache_root, &sha256_hex(adopted_body));
    assert!(
        !same_file::is_same_file(&copy, &adopted).unwrap(),
        "precondition: the adopted blob's marker is a copy, not the file"
    );

    let outcome = cache.recover().unwrap();

    assert_eq!(
        outcome.stranded_publications_reclaimed, 1,
        "only the blob the dead run created is reclaimed"
    );
    assert!(
        !created.exists(),
        "a rowless blob the dead run's own link created must be unlinked"
    );
    assert_eq!(
        fs::read(&adopted).ok().as_deref(),
        Some(adopted_body),
        "settling must leave bytes the dead run adopted rather than created"
    );
    assert!(
        !dir.exists(),
        "a dead dir is reaped once its markers are settled, a blob left or not"
    );
}

#[test]
fn a_dead_run_whose_unlink_fails_keeps_its_dir_for_a_later_pass() {
    // The dead dir is the only record of which blob the run stranded, so it is
    // removed only once every marker in it is settled. A refused unlink
    // (`refuse_cas_unlink`) makes settling fail: the dir, its marker and the
    // blob all stay, and once the refusal is lifted the next recovery settles
    // them.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(&temp)).unwrap();
    let cache_root = cache.configured_root.clone();
    let body: &[u8] = b"stranded, and its unlink refused";
    let cas_key = sha256_hex(body);
    let blob = plant_rowless_blob(&cache_root, body);
    let dir = plant_dead_run(&cache_root, &[&cas_key]);

    let refusal = refuse_cas_unlink(&blob);
    let refused = cache.recover();
    seam_fired(refusal.fired(), "CAS unlink refusal", "recover", &refused);
    drop(refusal);
    let refused = refused.unwrap();

    assert_eq!(
        refused.stranded_publications_reclaimed, 0,
        "a recovery whose unlink was refused reported the dead run's blob reclaimed"
    );
    assert!(blob.exists(), "precondition: the unlink failed");
    assert!(
        existing_publication_marker(&dir, &cas_key).exists(),
        "a dead dir whose unlink failed must keep its marker for a later pass"
    );

    let settled = cache.recover().unwrap();

    assert_eq!(
        settled.stranded_publications_reclaimed, 1,
        "the next recovery must settle the marker the failed one kept"
    );
    assert!(!blob.exists());
    assert!(!dir.exists());
}

// ---------------------------------------------------------------------------
// Settling against a same-content publisher
// ---------------------------------------------------------------------------

#[test]
fn settling_waits_for_a_same_content_publisher_between_its_link_and_commit() {
    // A live publisher of the content a dead run stranded adopts the stranded
    // file: its link finds the name taken and accepts it. It does so inside
    // its IMMEDIATE transaction, so between that link and its COMMIT the file
    // is on disk and its rows are invisible to every other connection.
    // Settling in that span sees the marked blob as rowless, and only a
    // recheck that waits for the write lock sees the row the publisher is
    // about to commit. Unlinking without waiting would leave that row naming
    // a missing file.
    //
    // The publisher pauses at its pre-commit seam holding the lock, and the
    // settler's busy handler is what releases it. So the publisher commits
    // only because settling's transaction is waiting for its lock, and
    // nothing here is timed. A settler that never waits never releases it:
    // the publisher then leaves its pause unreleased, once the report is
    // withdrawn after recovery returns or the pause times out, and the test
    // records which.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let publisher = Arc::new(Cache::open(config.clone()).unwrap());
    let settler = Cache::open(config).unwrap();
    let body: &'static [u8] = b"stranded by a dead run, then republished";
    let cas_key = sha256_hex(body);
    let blob = plant_rowless_blob(&cache_root, body);
    let dir = plant_dead_run(&cache_root, &[&cas_key]);

    let (paused_tx, paused) = mpsc::channel::<bool>();
    let (release_tx, release) = mpsc::channel::<()>();
    let release = Mutex::new(release);
    let released: Arc<Mutex<Option<bool>>> = Arc::default();
    {
        let released = Arc::clone(&released);
        let cas_key = cas_key.clone();
        publisher.set_publish_commit_seam(Arc::new(move |key| {
            if key != cas_key {
                return;
            }
            let linked = cas_path(&CacheConfig::new(&cache_root).store_dir(), key)
                .is_ok_and(|path| path.exists());
            let _ = paused_tx.send(linked);
            let by_settler = release
                .lock()
                .is_ok_and(|release| release.recv_timeout(BOUNDED).is_ok());
            if let Ok(mut released) = released.lock() {
                *released = Some(by_settler);
            }
        }));
    }
    let rechecked: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let rechecked = Arc::clone(&rechecked);
        settler.set_rowless_unlink_seam(Arc::new(move |key| {
            if let Ok(mut rechecked) = rechecked.lock() {
                rechecked.push(key.to_owned());
            }
        }));
    }
    set_blocked_report(
        SETTLER_WAITS,
        Some(Box::new(move || {
            let _ = release_tx.send(());
        })),
    );
    settler
        .conn()
        .unwrap()
        .busy_handler(Some(report_blocked::<SETTLER_WAITS>))
        .unwrap();

    let (done_tx, done) = mpsc::channel::<PutResult>();
    let put = {
        let publisher = Arc::clone(&publisher);
        std::thread::spawn(move || {
            let _ = done_tx.send(
                publisher
                    .put("file://republished", body)
                    .map_err(|error| error.to_string()),
            );
        })
    };
    // Precondition: the publisher must reach its pre-commit seam. When it does
    // not, its put has nothing to wait for, so what it returned is reported.
    let linked_at_pause = match paused.recv_timeout(BOUNDED) {
        Ok(linked) => linked,
        Err(_) => seam_fired(
            None,
            "publish commit",
            "put(file://republished)",
            &done.recv_timeout(BOUNDED),
        ),
    };
    let outcome = settler.recover();
    set_blocked_report(SETTLER_WAITS, None);
    // Precondition: settling must recheck the marked blob.
    seam_fired(
        rechecked.lock().unwrap().contains(&cas_key).then_some(()),
        "rowless unlink",
        "recover",
        &outcome,
    );
    let outcome = outcome.unwrap();
    let published = done
        .recv_timeout(BOUNDED)
        .expect("the publisher must finish once released");
    put.join().expect("publisher thread");
    let entry = published.expect("publisher put");

    assert!(
        linked_at_pause,
        "precondition: the blob is on disk while the publisher is paused"
    );
    assert_eq!(
        *released.lock().unwrap(),
        Some(true),
        "the publisher was not released by settling waiting for its write lock: \
         settling's recheck ran without the lock the publisher held across its \
         link and its COMMIT"
    );
    assert_eq!(
        outcome.stranded_publications_reclaimed, 0,
        "settling must not reclaim a blob whose publisher committed a row for it \
         while settling waited"
    );
    assert!(
        blob.exists(),
        "settling unlinked a blob a live publisher adopted and then committed"
    );
    assert_eq!(entry.cas_key, cas_key);
    assert!(is_tracked(&settler, &cas_key));
    assert_eq!(
        settler.get("file://republished").unwrap().as_deref(),
        Some(body),
        "a put that reported success must resolve to its bytes"
    );
    assert!(
        !dir.exists(),
        "a dead dir whose only marker names a now-tracked blob is settled and reaped"
    );
}

/// What a sibling's put, started inside a rowless candidate's transaction,
/// reports back.
enum SiblingEvent {
    /// The sibling's connection is waiting for the write lock.
    Blocked,
    /// The sibling's put returned.
    Done(PutResult),
}

/// A sibling's put started from inside the rowless-unlink seam.
struct SiblingInWindow {
    /// Whether the sibling reported waiting for the lock before its put returned.
    blocked: bool,
    /// The put's result, when it returned while the candidate was rechecked.
    early: Option<PutResult>,
    events: mpsc::Receiver<SiblingEvent>,
    thread: JoinHandle<()>,
}

/// What the rowless-unlink seam started, and what the remover's connection saw
/// when the candidate's transaction ended.
#[derive(Default)]
struct RowlessWindow {
    sibling: Option<SiblingInWindow>,
    /// The candidate's file, set by the seam and taken by the next COMMIT or
    /// ROLLBACK on the remover's connection: the end of the candidate's
    /// transaction.
    pending: Option<PathBuf>,
    /// Whether the candidate's file was still on disk when that transaction
    /// ended.
    file_at_end: Option<bool>,
}

type WindowSlot = Arc<Mutex<RowlessWindow>>;

/// Publish `body` under `target` through `sibling` while `remover` is
/// rechecking the rowless candidate `cas_key`, once, and record whether the
/// candidate's file was still there when the remover's transaction ended.
///
/// The seam runs on the remover's thread with its connection mutex and the
/// write lock held, so it neither publishes synchronously nor panics: either
/// would deadlock against or poison the remover. It starts the put on another
/// thread and waits, bounded, for the first thing the sibling reports: that
/// its connection is waiting for the lock (its busy handler, slot `SLOT`), or
/// that its put returned. The rest is left to [`finish_sibling_put`].
fn publish_in_rowless_window<const SLOT: usize>(
    remover: &Cache,
    sibling: Arc<Cache>,
    cas_key: String,
    target: &'static str,
    body: &'static [u8],
) -> WindowSlot {
    let window: WindowSlot = Arc::default();
    let (events_tx, events) = mpsc::channel();
    let blocked_tx = events_tx.clone();
    set_blocked_report(
        SLOT,
        Some(Box::new(move || {
            let _ = blocked_tx.send(SiblingEvent::Blocked);
        })),
    );
    sibling
        .conn()
        .unwrap()
        .busy_handler(Some(report_blocked::<SLOT>))
        .unwrap();
    let candidate = cas_path(&remover.store_dir, &cas_key).unwrap();
    let events = Mutex::new(Some(events));
    let seam_window = Arc::clone(&window);
    remover.set_rowless_unlink_seam(Arc::new(move |key| {
        let Ok(mut window) = seam_window.lock() else {
            return;
        };
        if key != cas_key || window.sibling.is_some() {
            return;
        }
        let Some(events) = events.lock().ok().and_then(|mut events| events.take()) else {
            return;
        };
        let done_tx = events_tx.clone();
        let sibling = Arc::clone(&sibling);
        let thread = std::thread::spawn(move || {
            let put = sibling.put(target, body).map_err(|error| error.to_string());
            let _ = done_tx.send(SiblingEvent::Done(put));
        });
        let (blocked, early) = match events.recv_timeout(BOUNDED) {
            Ok(SiblingEvent::Blocked) => (true, None),
            Ok(SiblingEvent::Done(put)) => (false, Some(put)),
            Err(_) => (false, None),
        };
        window.sibling = Some(SiblingInWindow {
            blocked,
            early,
            events,
            thread,
        });
        window.pending = Some(candidate.clone());
    }));
    // The commit hook runs before COMMIT releases the write lock, and the
    // rollback hook as ROLLBACK releases it, ahead of anything the remover
    // does next. Either way it sees the file as the blocked sibling finds it
    // when it wakes.
    let mut conn = remover.conn().unwrap();
    let on_commit = Arc::clone(&window);
    conn.commit_hook(Some(move || {
        note_transaction_end(&on_commit);
        false
    }))
    .unwrap();
    let on_rollback = Arc::clone(&window);
    conn.rollback_hook(Some(move || note_transaction_end(&on_rollback)))
        .unwrap();
    drop(conn);
    window
}

/// Record whether the seam's candidate survived to the end of its
/// transaction. Runs inside SQLite's commit or rollback, so it must not panic.
fn note_transaction_end(window: &Mutex<RowlessWindow>) {
    if let Ok(mut window) = window.lock()
        && let Some(candidate) = window.pending.take()
    {
        window.file_at_end = Some(candidate.exists());
    }
}

/// Collect the sibling's put once the remover under test (`what`) returned
/// `result`, and check that the remover held the write lock across its
/// recheck and its unlink.
#[track_caller]
fn finish_sibling_put(
    window: &WindowSlot,
    what: &str,
    result: &dyn std::fmt::Debug,
) -> ByteCacheEntry {
    let (sibling, file_at_end) = {
        let mut window = window.lock().unwrap();
        let sibling = seam_fired(window.sibling.take(), "rowless unlink", what, result);
        (sibling, window.file_at_end)
    };
    let SiblingInWindow {
        blocked,
        early,
        events,
        thread,
    } = sibling;
    let finished_early = early.is_some();
    let put = match early {
        Some(put) => put,
        None => {
            let deadline = Instant::now() + BOUNDED;
            loop {
                match events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(SiblingEvent::Done(put)) => break put,
                    Ok(SiblingEvent::Blocked) => {}
                    Err(error) => panic!(
                        "the sibling's put did not return within {BOUNDED:?} of {what} \
                         ending its recheck: {error}"
                    ),
                }
            }
        }
    };
    thread.join().expect("sibling put thread");
    assert!(
        !finished_early,
        "the sibling published while {what} was rechecking the candidate: the recheck \
         and the unlink do not hold the write lock (sibling put: {put:?})"
    );
    assert!(
        blocked,
        "the sibling's publication neither waited for the write lock nor returned \
         within {BOUNDED:?} of {what} starting its recheck"
    );
    assert_ne!(
        file_at_end, None,
        "{what}'s transaction for the candidate never committed or rolled back on \
         the cache's connection"
    );
    assert_eq!(
        file_at_end,
        Some(false),
        "{what}'s transaction for the candidate ended with its file still on disk: \
         the unlink ran after COMMIT or ROLLBACK gave up the write lock, so a \
         sibling's publication can commit a row for the key and adopt the file in \
         between, and the unlink then deletes it"
    );
    put.unwrap_or_else(|error| panic!("sibling put: {error}"))
}

#[test]
fn settling_unlinks_under_the_write_lock_a_same_content_publisher_waits_for() {
    // The other side of the recheck. Once settling's transaction holds the
    // write lock, a sibling publishing the same content must wait for it:
    // publishers link inside their own IMMEDIATE transaction, and a sibling
    // that committed in between would adopt the file settling is about to
    // unlink. So the recheck and the unlink share the transaction, and the
    // unlink lands before it ends. The sibling starts from the rowless-unlink
    // seam, inside that transaction; its busy handler reports the wait, the
    // commit hook records the candidate's file as the transaction ends, and
    // the sibling then finds the file gone and links its own copy, so the row
    // it commits has its file.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let settler = Cache::open(config.clone()).unwrap();
    let sibling = Arc::new(Cache::open(config).unwrap());
    let body: &'static [u8] = b"stranded, then republished mid-settle";
    let cas_key = sha256_hex(body);
    plant_rowless_blob(&cache_root, body);
    let dir = plant_dead_run(&cache_root, &[&cas_key]);

    let window = publish_in_rowless_window::<SIBLING_IN_SETTLE>(
        &settler,
        Arc::clone(&sibling),
        cas_key.clone(),
        "file://republished",
        body,
    );
    let outcome = settler.recover();
    set_blocked_report(SIBLING_IN_SETTLE, None);
    let entry = finish_sibling_put(&window, "settling", &outcome);
    let outcome = outcome.unwrap();

    assert_eq!(entry.cas_key, cas_key);
    assert_eq!(
        outcome.stranded_publications_reclaimed, 1,
        "settling found the marked blob rowless under the write lock, so it reclaims it"
    );
    assert_eq!(
        tracked_without_file(&settler, &cache_root),
        Vec::<String>::new(),
        "settling unlinked a blob a sibling published during it: a committed \
         cache_entries row now names a missing file"
    );
    assert_eq!(
        sibling.get("file://republished").unwrap().as_deref(),
        Some(body),
        "a put that reported success during settling must resolve to its bytes"
    );
    assert!(!dir.exists());
}

// ---------------------------------------------------------------------------
// Staging dirs of opens that failed or died
// ---------------------------------------------------------------------------

#[test]
fn doctor_counts_a_dead_runs_stranded_publication_and_leaves_it() {
    // Recovery settles a dead run's stranded publication, unlinking its blob,
    // so the dry run must count it, or the dry run previews nothing and
    // the next open deletes a blob. The count must also leave everything in
    // place for the recovery that follows to settle.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let body: &[u8] = b"stranded by a dead run, previewed before settling";
    let blob = plant_rowless_blob(&cache_root, body);
    let cas_key = sha256_hex(body);
    let dir = plant_dead_run(&cache_root, &[&cas_key]);

    let preview = cache.doctor().unwrap();
    assert_eq!(
        preview.stranded_publications_reclaimed, 1,
        "the dry run must count the stranded publication recovery would settle ({preview:?})"
    );
    assert!(
        blob.exists() && dir.exists(),
        "the dry run must not settle anything"
    );

    let settled = cache.recover().unwrap();
    assert_eq!(settled.stranded_publications_reclaimed, 1);
    assert!(!blob.exists() && !dir.exists());
}

#[test]
fn a_failed_open_leaves_no_staging_dir_or_process_lease_behind() {
    // Open creates its instance staging dir before steps that can still fail,
    // such as recording its `process_leases` row. A dir left by an open that
    // failed reads as a dead run's, and a stream of failing opens would accrete
    // them until some recovery reaps them, so until the cache owns the dir,
    // open removes it on failure. A trigger that aborts every insert into
    // `process_leases` makes that one step fail; the error's message shows the
    // open got that far. Once the trigger is dropped, the cache opens.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    // A first open lays down the schema the trigger attaches to.
    drop(Cache::open(config.clone()).unwrap());
    let conn = Connection::open(config.state_dir().join("index.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER refuse_process_lease BEFORE INSERT ON process_leases \
         BEGIN SELECT RAISE(ABORT, 'process lease refused by the test'); END;",
    )
    .unwrap();

    let failed = Cache::open(config.clone())
        .err()
        .expect("precondition: an open whose process lease cannot be recorded fails");

    assert!(
        failed
            .message()
            .contains("process lease refused by the test"),
        "precondition: the open failed at its process_leases insert: {}",
        failed.message()
    );
    assert_eq!(
        staging_dirs(&config.cache_root),
        Vec::<PathBuf>::new(),
        "a failed open must remove the staging dir it created"
    );
    assert_eq!(
        process_lease_rows(&config.state_dir()),
        Vec::<(i64, i64, String)>::new(),
        "a failed open must not record a process lease"
    );

    conn.execute_batch("DROP TRIGGER refuse_process_lease;")
        .unwrap();
    let cache = Cache::open(config.clone()).unwrap_or_else(|error| {
        panic!(
            "the cache must open once its process lease can be recorded: {}",
            error.message()
        )
    });
    assert_eq!(
        staging_dirs(&config.cache_root),
        vec![cache.staging_root.clone()]
    );
}

#[test]
fn a_dir_whose_open_died_before_publishing_owner_is_reaped_under_this_pid() {
    // Open locks its owner file as `.owner.pending` and renames it to `.owner`
    // once it holds the lock, so an open that dies in between leaves a dir
    // with only a free `.owner.pending`. These are v2 runs' dirs, whose name
    // carries the pid of the run that died, which in a fixed-PID container is
    // this process's own: the free lock, not the pid, marks the dir dead, once
    // it has been free for longer than an open takes between creating
    // `.owner.pending` and locking it. A held `.owner.pending` is an open
    // still in progress, and a free one younger than that grace may be one in
    // that instant: both dirs are spared. A dir named after a lease owner is
    // the next test's.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(&temp)).unwrap();
    let staging_parent = cache.store_dir.join("staging");
    let pid = std::process::id();
    let died = staging_parent.join(format!("{pid}-1-0"));
    fs::create_dir_all(&died).unwrap();
    fs::write(died.join(INSTANCE_OWNER_LOCK_PENDING), b"").unwrap();
    fs::write(died.join("never-published.tmp"), b"staged").unwrap();
    backdate_past_setup_grace(&died.join(INSTANCE_OWNER_LOCK_PENDING));
    let opening = staging_parent.join(format!("{pid}-2-0"));
    let held = acquire_pending_owner(&opening);
    backdate_past_setup_grace(&opening.join(INSTANCE_OWNER_LOCK_PENDING));
    // Just created and not locked yet: an open between its two steps.
    let creating = staging_parent.join(format!("{pid}-3-0"));
    fs::create_dir_all(&creating).unwrap();
    fs::write(creating.join(INSTANCE_OWNER_LOCK_PENDING), b"").unwrap();

    cache.recover().unwrap();

    assert!(
        !died.exists(),
        "a dir with only a free `.owner.pending` past the setup grace must be \
         reaped even under this process's pid"
    );
    assert!(
        opening.exists(),
        "a dir whose `.owner.pending` is held belongs to an open in progress"
    );
    assert!(
        creating.exists(),
        "a free `.owner.pending` younger than the setup grace may be an open \
         between creating it and locking it"
    );

    drop(held);
    cache.recover().unwrap();

    assert!(
        !opening.exists(),
        "once its `.owner.pending` is free the dir is a dead open's"
    );
}

#[test]
fn a_dir_named_after_a_lease_owner_is_judged_by_that_owners_sentinel() {
    // A dir named after a lease owner was created once that owner's sentinel
    // was locked, and the open setting it up holds the owner until `.owner`
    // is published. So until then the owner decides. A dir whose owner is
    // gone is a dead open's at once: no setup grace, though its free
    // `.owner.pending` is too young for one, and though the owner id carries
    // this process's pid. A live owner's dir is spared while its
    // `.owner.pending` is held or younger than the grace; once that has been
    // free past the grace, the open that made the dir is dead even though its
    // owner lives on.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(&temp)).unwrap();
    let staging_parent = cache.store_dir.join("staging");
    let gone_owner = new_owner_id(std::process::id(), &cache.state_dir);
    let live_owner = cache.process.owner();
    // An open whose owner died between creating `.owner.pending` and locking
    // it: no sentinel left, nothing past the grace.
    let died = staging_parent.join(instance_staging_name(&gone_owner));
    fs::create_dir_all(&died).unwrap();
    fs::write(died.join(INSTANCE_OWNER_LOCK_PENDING), b"").unwrap();
    fs::write(died.join("never-published.tmp"), b"staged").unwrap();
    // A sibling cache of the live owner, opening.
    let opening = staging_parent.join(instance_staging_name(live_owner));
    let held = acquire_pending_owner(&opening);
    backdate_past_setup_grace(&opening.join(INSTANCE_OWNER_LOCK_PENDING));
    // A sibling cache of the live owner between creating its `.owner.pending`
    // and locking it.
    let creating = staging_parent.join(instance_staging_name(live_owner));
    fs::create_dir_all(&creating).unwrap();
    fs::write(creating.join(INSTANCE_OWNER_LOCK_PENDING), b"").unwrap();

    cache.recover().unwrap();

    assert!(
        !died.exists(),
        "a dir whose lease owner is gone must be reaped at once, without the setup grace"
    );
    assert!(
        opening.exists(),
        "a live owner's dir whose `.owner.pending` is held belongs to an open in progress"
    );
    assert!(
        creating.exists(),
        "a live owner's dir with a free `.owner.pending` younger than the setup grace \
         may be an open between creating it and locking it"
    );

    drop(held);
    cache.recover().unwrap();

    assert!(
        !opening.exists(),
        "once its `.owner.pending` has been free past the setup grace the dir is a dead \
         open's, though its owner lives on"
    );
}

/// Make `path` look older than [`STAGING_SETUP_GRACE`].
///
/// Opened for writing although nothing is written: on Windows `set_modified`
/// is `SetFileTime`, which needs `FILE_WRITE_ATTRIBUTES` on the handle, and a
/// read-only open fails it with "Access is denied". Unix checks the caller's
/// ownership of the file rather than the descriptor's mode, so either open
/// works there. The extra handle does not disturb a `.owner.pending` the test
/// holds locked: a byte-range lock refuses other handles' I/O on its range,
/// not their opens or attribute changes.
fn backdate_past_setup_grace(path: &Path) {
    let then = SystemTime::now() - STAGING_SETUP_GRACE * 2;
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(then)
        .unwrap();
}

/// Create `dir` as an open in progress has it: its `.owner.pending` held.
fn acquire_pending_owner(dir: &Path) -> File {
    fs::create_dir_all(dir).unwrap();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(INSTANCE_OWNER_LOCK_PENDING))
        .unwrap();
    file.lock_exclusive().unwrap();
    file
}

// ---------------------------------------------------------------------------
// The explicit sweep
// ---------------------------------------------------------------------------

/// A staging dir a running process of an older release holds: named the way
/// that release names one (`<pid>-<unix_ms>-<seq>`, no lease owner of this
/// index), with its `.owner` locked by the returned file.
fn hold_older_release_staging(cache_root: &Path) -> (PathBuf, File) {
    let dir = CacheConfig::new(cache_root)
        .store_dir()
        .join("staging")
        .join("4242-1700000000000-0");
    fs::create_dir_all(&dir).unwrap();
    let owner = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(INSTANCE_OWNER_LOCK))
        .unwrap();
    owner.lock_exclusive().unwrap();
    (dir, owner)
}

#[test]
fn sweep_refuses_while_a_process_of_an_older_release_holds_a_staging_dir() {
    // An older release keeps its index outside the root, so every blob it
    // tracks or has leased looks rowless here. Its live staging dir is what
    // shows it: the sweep refuses, naming the dir, and unlinks nothing until
    // the process is gone.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let theirs = plant_rowless_blob(&cache_root, b"tracked by an older release's own index");
    let (dir, owner) = hold_older_release_staging(&cache_root);

    let refused = cache
        .sweep_rowless_blobs()
        .expect_err("a sweep beside a live older-release process must refuse");
    assert_eq!(refused.code(), ErrorCode::Unsupported);
    assert!(
        refused.message().contains(&dir.display().to_string())
            && refused.message().contains("older release"),
        "the refusal names the staging dir and what to stop: {}",
        refused.message()
    );
    assert!(theirs.exists(), "a refused sweep must unlink nothing");

    // The older process exits: its lock goes with it, and its dir is a dead
    // run's, which is no one's evidence.
    release_lock(owner);
    assert_eq!(cache.sweep_rowless_blobs().unwrap(), 1);
    assert!(!theirs.exists());
}

/// A live staging dir of a sibling process: named after a lease owner of its
/// own (not this process's), with its `.owner` locked by the returned file,
/// and, when `registered`, that owner's sentinel under the index's
/// `processes/`, as an open of the same index leaves it.
fn hold_sibling_process_staging(cache_root: &Path, registered: bool) -> (PathBuf, File) {
    let owner = new_owner_id(DEAD_PID + 1, &CacheConfig::new(cache_root).state_dir());
    if registered {
        let processes = CacheConfig::new(cache_root).state_dir().join("processes");
        fs::create_dir_all(&processes).unwrap();
        fs::write(processes.join(format!("{owner}.lock")), b"").unwrap();
    }
    let dir = CacheConfig::new(cache_root)
        .store_dir()
        .join("staging")
        .join(instance_staging_name(&owner));
    fs::create_dir_all(&dir).unwrap();
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(INSTANCE_OWNER_LOCK))
        .unwrap();
    lock.lock_exclusive().unwrap();
    (dir, lock)
}

#[test]
fn sweep_runs_beside_a_live_sibling_process_of_the_same_index() {
    // A sibling in another process (a broker beside a second process sweeping) uses the
    // same index: its owner's sentinel is under this index's `processes/`,
    // its blobs carry rows here, and the write lock orders its publications
    // against the sweep. Its live staging dir is no reason to refuse.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let (_dir, lock) = hold_sibling_process_staging(&cache_root, true);
    let stray = plant_rowless_blob(&cache_root, b"rowless beside a live sibling process");

    let swept = cache.sweep_rowless_blobs();

    assert_eq!(
        swept.unwrap_or_else(|error| panic!(
            "a same-index sibling must not stop the sweep: {error}"
        )),
        1
    );
    assert!(!stray.exists());
    release_lock(lock);
}

#[test]
fn sweep_refuses_beside_a_live_staging_dir_whose_owner_this_index_does_not_know() {
    // The same shape of dir, but no sentinel for its owner under this
    // index's `processes/`: the process that holds it keeps its index
    // somewhere else, so it is refused like an older release's.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let (dir, lock) = hold_sibling_process_staging(&cache_root, false);
    let theirs = plant_rowless_blob(&cache_root, b"tracked by an index elsewhere");

    let refused = cache.sweep_rowless_blobs().unwrap_err();

    assert_eq!(refused.code(), ErrorCode::Unsupported);
    assert!(
        refused.message().contains(&dir.display().to_string()),
        "{}",
        refused.message()
    );
    assert!(theirs.exists());
    release_lock(lock);
}

#[test]
fn sweep_stops_before_the_next_unlink_when_an_older_release_appears_mid_sweep() {
    // The check before the sweep finds nothing; an older-release process
    // opens the root while the sweep runs. The recheck before each unlink
    // sees it, and the sweep returns the refusal without unlinking the blob
    // it was deciding or any after it.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config).unwrap();
    let strays = [
        plant_rowless_blob(&cache_root, b"first rowless blob of the sweep"),
        plant_rowless_blob(&cache_root, b"second rowless blob of the sweep"),
    ];
    let held: Arc<Mutex<Option<File>>> = Arc::default();
    let rechecked = Arc::new(AtomicUsize::new(0));
    {
        let held = Arc::clone(&held);
        let rechecked = Arc::clone(&rechecked);
        // Runs with the cache's connection and write lock held, so it records
        // rather than panics.
        cache.set_rowless_unlink_seam(Arc::new(move |_key| {
            if rechecked.fetch_add(1, Ordering::SeqCst) == 0
                && let Ok(mut held) = held.lock()
            {
                *held = Some(hold_older_release_staging(&cache_root).1);
            }
        }));
    }

    let swept = cache.sweep_rowless_blobs();

    assert_seam_fired_times(
        rechecked.load(Ordering::SeqCst),
        1,
        "rowless unlink",
        "sweep_rowless_blobs",
        &swept,
    );
    let refused = swept.expect_err("an older release appearing mid-sweep must stop it");
    assert_eq!(refused.code(), ErrorCode::Unsupported);
    assert_eq!(
        survivors(&strays),
        strays.len(),
        "the sweep must unlink neither the blob it was deciding nor any after it"
    );
    if let Some(lock) = held.lock().unwrap().take() {
        release_lock(lock);
    }
}

#[test]
fn sweep_unlinks_rowless_blobs_and_keeps_every_blob_a_row_tracks() {
    // The explicit sweep is for what recovery cannot attribute to a dead run
    // of this release, such as blobs older releases stranded. It walks
    // `sha256/` and unlinks a file only when no row names it. Every kind of
    // row counts: a committed blob's, a leased blob's whose entry was
    // invalidated (a lease promises the path stays readable), and a blob only
    // an `entries` row names. Names that are not CAS paths are not its to
    // judge, including a wrong-width shard whose two halves join to a valid
    // key. Strays in several shards, one beside the tracked blobs, must all
    // go.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let cache = Cache::open(config.clone()).unwrap();
    let tracked = cache.put("file://tracked", b"tracked bytes").unwrap();
    let leased = cache.put("file://leased", b"leased bytes").unwrap();
    let lease = cache.lease(&leased.cas_key).unwrap().expect("lease minted");
    cache.remove_index("file://leased").unwrap();
    assert_eq!(
        rows_naming(&config.state_dir(), &leased.cas_key),
        (false, true),
        "precondition: the lease keeps only the leased blob's tracking row"
    );
    let entries_only = cache
        .put("file://entries-only", b"named only by an entries row")
        .unwrap();
    untrack(&cache, &entries_only.cas_key);
    let shard = &tracked.cas_key[..2];
    let mut strays = vec![plant_rowless_blob(
        &cache_root,
        &bytes_in_shard(shard, "beside the tracked blob"),
    )];
    for other in ["00", "5a", "ff"] {
        strays.push(plant_rowless_blob(
            &cache_root,
            &bytes_in_shard(other, "stray"),
        ));
    }
    let wide = sha256_hex(b"wrong shard width");
    let mut not_keys = plant_not_keys_in_shard(&cache_root, shard);
    not_keys.push(plant_under_sha256(&cache_root, "README"));
    not_keys.push(plant_under_sha256(
        &cache_root,
        &format!("{}/{}", &wide[..3], &wide[3..]),
    ));

    let swept = cache.sweep_rowless_blobs().unwrap();

    assert_eq!(swept, strays.len() as u64);
    assert_eq!(
        survivors(&strays),
        0,
        "the sweep must unlink every valid-key file no row names"
    );
    for (what, path) in [
        ("committed", &tracked.path),
        ("leased", &leased.path),
        ("entries-only", &entries_only.path),
    ] {
        assert!(
            path.exists(),
            "the sweep must keep a {what} blob: {}",
            path.display()
        );
    }
    for path in &not_keys {
        assert!(
            path.exists(),
            "the sweep must leave a name that is not a CAS path alone: {}",
            path.display()
        );
    }
    assert_eq!(
        fs::read(&leased.path).ok().as_deref(),
        Some(&b"leased bytes"[..]),
        "a leased blob must stay readable for the lease's lifetime"
    );
    assert_eq!(
        cache.get("file://entries-only").unwrap().as_deref(),
        Some(&b"named only by an entries row"[..])
    );
    assert_eq!(
        cache.sweep_rowless_blobs().unwrap(),
        0,
        "a second sweep finds nothing left to unlink"
    );
    drop(lease);
}

#[test]
#[cfg(unix)]
fn sweep_never_follows_a_symlink_out_of_sha256() {
    // The walk takes no lock and unlinks paths derived from the names it
    // finds, so a symlink under `sha256/` must not lead it outside the CAS. A
    // symlinked shard dir is not walked, so the file behind it, whose name
    // joins with the shard's to a valid key, survives. A symlink at a blob
    // path is not a blob and is left as it is. A real stray in a shard of its
    // own shows the sweep ran.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(&temp)).unwrap();
    let sha256 = cache.store_dir.join("sha256");
    fs::create_dir_all(&sha256).unwrap();

    let behind_key = sha256_hex(b"behind a symlinked shard");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let behind = outside.join(&behind_key[2..]);
    fs::write(&behind, b"not the cache's to delete").unwrap();
    std::os::unix::fs::symlink(&outside, sha256.join(&behind_key[..2])).unwrap();

    let linked_key = sha256_hex(b"a symlink at a blob path");
    assert_ne!(linked_key[..2], behind_key[..2], "precondition: two shards");
    let target = temp.path().join("outside-file");
    fs::write(&target, b"not the cache's to delete either").unwrap();
    let link = cas_path(&cache.store_dir, &linked_key).unwrap();
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let stray_shard = (0_u8..=255)
        .map(|n| format!("{n:02x}"))
        .find(|shard| *shard != behind_key[..2] && *shard != linked_key[..2])
        .unwrap();
    let stray = plant_rowless_blob(
        &cache.configured_root,
        &bytes_in_shard(&stray_shard, "stray"),
    );

    let swept = cache.sweep_rowless_blobs().unwrap();

    assert_eq!(swept, 1, "only the real stray is a rowless blob");
    assert!(!stray.exists());
    assert!(
        behind.exists(),
        "the sweep followed a symlinked shard out of sha256/ and unlinked {}",
        behind.display()
    );
    assert!(
        fs::symlink_metadata(&link).is_ok() && target.exists(),
        "a symlink at a blob path is not a blob; the sweep must leave it and its \
         target alone"
    );
}

#[test]
fn sweep_unlinks_under_the_write_lock_a_same_content_publisher_waits_for() {
    // The sweep builds its candidate list from a snapshot of the rows and an
    // unlocked walk, so a sibling can publish a candidate's content after
    // both. As in settling, the recheck and the unlink share one IMMEDIATE
    // transaction, and the unlink lands before it ends. The sibling starts
    // from the rowless-unlink seam inside that transaction; its busy handler
    // reports the wait, and the commit hook records the candidate's file as
    // the transaction ends. The row the sibling then commits must have its
    // file.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let cache_root = config.cache_root.clone();
    let sweeper = Cache::open(config.clone()).unwrap();
    let sibling = Arc::new(Cache::open(config).unwrap());
    let body: &'static [u8] = b"rowless, then published mid-sweep";
    let cas_key = sha256_hex(body);
    plant_rowless_blob(&cache_root, body);

    let window = publish_in_rowless_window::<SIBLING_IN_SWEEP>(
        &sweeper,
        Arc::clone(&sibling),
        cas_key.clone(),
        "file://published-mid-sweep",
        body,
    );
    let swept = sweeper.sweep_rowless_blobs();
    set_blocked_report(SIBLING_IN_SWEEP, None);
    let entry = finish_sibling_put(&window, "the sweep", &swept);
    let swept = swept.unwrap();

    assert_eq!(entry.cas_key, cas_key);
    assert_eq!(
        swept, 1,
        "the sweep found the blob rowless under the write lock, so it unlinks it"
    );
    assert_eq!(
        tracked_without_file(&sweeper, &cache_root),
        Vec::<String>::new(),
        "the sweep unlinked a blob a sibling published during it: a committed \
         cache_entries row now names a missing file"
    );
    assert_eq!(
        sibling
            .get("file://published-mid-sweep")
            .unwrap()
            .as_deref(),
        Some(body),
        "a put that reported success during the sweep must resolve to its bytes"
    );
}
