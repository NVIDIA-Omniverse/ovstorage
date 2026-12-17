// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! What size-pressure eviction reports, and what its failures cost.
//!
//! `evict_to_limit` picks victims under the connection mutex and evicts each
//! one in an IMMEDIATE transaction of its own: it checks the pin again, drops
//! the row while it still names the blob selected, and reclaims the blob when
//! no other row names it. Three things go wrong around that.
//!
//! First, the telemetry. `Observer::on_eviction(SizePressure, size)` feeds
//! `cache_evicted_bytes_total`, and it fires once for every victim row, not
//! once for every blob that left the disk. A victim whose blob another target
//! still names, or that a lease taken after victim selection holds, or whose
//! unlink was refused, keeps its bytes on disk; reporting them as evicted
//! makes the metric over-count exactly when the cache is under pressure. Only
//! a blob actually reclaimed may be reported. The leased cases land a lease on
//! either side of the victim's transaction: the eviction seam fires once the
//! look without the write lock has found the victim unpinned and before the
//! transaction begins, where only the pin check under the lock can still see
//! the lease, and the drop seam fires inside the transaction, where the lease
//! has to wait for the unlink to commit and then miss. Each lease runs on its
//! own thread and is waited for with a bound, and the assertions compare what
//! was reported with what the final state shows was unlinked.
//!
//! The same blob can also be reported twice, or by no evicter at all. Who
//! reports it is settled by the transaction that removes it, and four races
//! meet there. Two caches on connections of their own
//! select victims from the same snapshot, and the one whose
//! DELETE finds a victim's row already gone must not report that blob, and
//! must read the indexed total again rather than subtract bytes it did not
//! free: with a fill landed since its snapshot, the stale total reads as
//! within budget while the cache is still over it. A sibling may instead have
//! repointed the victim's target at another blob, perhaps leased, since the
//! selection: the DELETE must leave that row alone, because the pin check
//! under the lock looked at the old blob, and the old blob is the repoint's
//! to reclaim, not the evicter's to report. Two evicters that each drop one
//! of two rows sharing a blob must not both see its last reference go, which
//! is why a victim's row drop and its reference check share one transaction.
//! And nothing may get between the last reference going and the unlink. When
//! the reclaim ran in a transaction of its own, a sibling's open-time recovery
//! could reclaim the blob in between, and a sibling's fill of the same content
//! could adopt the file there, for a sibling evicter to evict and report it
//! before the evicter's own reclaim reported the same unlink again. Those
//! tests start the sibling on either side of where that window was: before
//! the victim's transaction begins, or inside it, where the write lock makes
//! the sibling wait for the unlink. The selection, eviction and drop seams
//! fire inside `drop_eviction_victims`, so each race runs in the same order
//! every time.
//!
//! Second, a reclamation failure. When the unlink of a victim's blob fails,
//! `evict_to_limit` returns the error. Its callers have already committed
//! their own work: a `put` whose rows are published then reports failure for
//! a fill that succeeded, and `Cache::open`, which runs eviction last, refuses
//! to open a cache that is otherwise fine. Such an error must be logged and
//! skipped, and the blob left tracked so a later pass reclaims it. The unlink
//! is refused with `refuse_cas_unlink`, which fails it like a denied
//! permission without depending on file modes, so these tests mean the same
//! thing as root and on Windows.
//!
//! Third, the storage-full mapping. Every staging and CAS write maps its I/O
//! error through `map_io`, which recognizes a full disk only by the raw
//! `ENOSPC` code and only on unix. A full disk elsewhere, or any error that
//! carries `ErrorKind::StorageFull` without that code, becomes `Transient`,
//! which tells the caller to retry a write that cannot succeed. The mapping
//! must key on the error kind.
//!
//! Two tests are labeled controls and pass before the fix: an unleased,
//! unshared victim is reported with its size, and a raw `ENOSPC` still maps
//! to `ResourceExhausted`. They pin what a fix must keep while it narrows the
//! reporting and widens the mapping.

use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// How long a seam lets the sibling's competitor run before eviction goes on.
/// Where nothing holds the write lock, as at the eviction seam, the competitor
/// finishes well inside it. Inside a victim's transaction, as at the drop
/// seam, it cannot finish until that transaction commits.
const WINDOW: Duration = Duration::from_millis(300);

/// Bound on the sibling's competitor finishing once the window has closed.
const FINISH: Duration = TEST_EVENT_BOUND;

/// The byte budget every capped cache here runs under.
const BUDGET: u64 = 5;

/// The victim's bytes. Three, so a size-pressure event for the victim is
/// distinguishable from one for [`NEW_BYTES`].
const VICTIM_BYTES: &[u8] = b"vvv";

/// The bytes whose put pushes the cache over [`BUDGET`] and evicts the victim.
const NEW_BYTES: &[u8] = b"nnnn";

/// Records every `on_eviction` call, in order.
#[derive(Default)]
struct EvictionRecorder {
    evictions: Mutex<Vec<(EvictionReason, u64)>>,
}

impl Observer for EvictionRecorder {
    fn on_eviction(&self, reason: EvictionReason, bytes: u64) {
        self.evictions.lock().unwrap().push((reason, bytes));
    }
}

impl EvictionRecorder {
    /// The byte counts of the size-pressure events seen so far.
    fn size_pressure(&self) -> Vec<u64> {
        self.evictions
            .lock()
            .unwrap()
            .iter()
            .filter(|(reason, _)| *reason == EvictionReason::SizePressure)
            .map(|(_, bytes)| *bytes)
            .collect()
    }
}

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

fn open_capped(root: &Path, max_bytes: u64, recorder: Option<&Arc<EvictionRecorder>>) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            max_bytes: Some(max_bytes),
            observer: recorder.map(|recorder| Arc::clone(recorder) as Arc<dyn Observer>),
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

/// Make `target` the least recently used row, so it is the first victim.
fn make_lru(cache: &Cache, target: &str) {
    let updated = cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE entries SET last_access_unix_ms = 0 WHERE resolved_target = ?1",
            params![target],
        )
        .unwrap();
    assert_eq!(updated, 1, "setup: {target} must have a row to backdate");
}

fn has_entries_row(cache: &Cache, target: &str) -> bool {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE resolved_target = ?1)",
            params![target],
            |row| row.get(0),
        )
        .unwrap()
}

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

/// A competitor started inside a seam and collected with bounded waits only.
enum Raced<T> {
    Done(T),
    Pending(mpsc::Receiver<T>),
}

impl<T: Send + 'static> Raced<T> {
    /// Run `competitor` on its own thread and wait up to [`WINDOW`] for it.
    fn start(competitor: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(competitor());
        });
        match rx.recv_timeout(WINDOW) {
            Ok(value) => Self::Done(value),
            Err(_) => Self::Pending(rx),
        }
    }

    /// The competitor's result, waiting up to [`FINISH`] if it was still
    /// running when the window closed.
    fn finish(self) -> T {
        match self {
            Self::Done(value) => value,
            Self::Pending(rx) => rx
                .recv_timeout(FINISH)
                .expect("the sibling's competitor must finish once eviction is done"),
        }
    }
}

#[test]
fn an_unleased_victim_is_reported_as_evicted_bytes() {
    // Control: green before the fix. The fix must keep reporting this case.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    cache.put("file://new", NEW_BYTES).unwrap();

    assert!(
        !victim.path.exists(),
        "setup: the unleased victim's blob must be reclaimed by eviction"
    );
    assert_eq!(
        recorder.size_pressure(),
        vec![victim.size],
        "eviction reclaimed the victim's {}-byte blob and must report exactly \
         those bytes as size pressure",
        victim.size
    );
}

#[test]
fn a_victim_leased_after_selection_is_not_reported_as_evicted_bytes() {
    // The eviction seam fires once the look without the write lock has found
    // the victim unpinned, and before the victim's transaction begins. Nothing
    // holds the write lock there, so the sibling's lease commits inside the
    // window, and only the pin check under the lock still stands between it
    // and the unlink.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    type LeaseRace = Raced<Result<Option<Lease>>>;
    let raced: Arc<Mutex<Option<LeaseRace>>> = Arc::default();
    let seam_raced = Arc::clone(&raced);
    let victim_key = victim.cas_key.clone();
    cache
        .eviction_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key| {
            let mut slot = seam_raced.lock().unwrap();
            if cas_key != victim_key || slot.is_some() {
                return;
            }
            let sibling = Arc::clone(&sibling);
            let cas_key = cas_key.to_owned();
            *slot = Some(Raced::start(move || sibling.lease(&cas_key)));
        }));

    let put = cache.put("file://new", NEW_BYTES);
    cache.eviction_seam.lock().unwrap().take();
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "eviction",
        "put(file://new)",
        &put,
    );
    put.expect("the put that triggered eviction must succeed");
    let lease = raced.finish().expect("the sibling's lease must not fail");

    let victim_kept = victim.path.exists();
    if lease.is_some() {
        assert!(
            victim_kept,
            "the sibling was granted a lease on the victim's blob, so eviction \
             must have kept the file"
        );
        assert!(
            has_entries_row(&cache, "file://victim"),
            "the victim's transaction found the lease and must have passed the \
             victim over, row and all"
        );
    }
    // Passed over, the victim leaves the cache over budget, and the row that
    // triggered the eviction goes in its place. Its four bytes tell its event
    // apart from the victim's three.
    let victim_reports = recorder
        .size_pressure()
        .into_iter()
        .filter(|bytes| *bytes == victim.size)
        .count();
    assert_eq!(
        victim_reports,
        usize::from(!victim_kept),
        "size-pressure eviction must report only blobs it reclaimed: the \
         victim's {}-byte blob was {} after a lease taken between victim \
         selection and the victim's transaction, yet eviction reported {:?} \
         (cache_evicted_bytes_total over-counts kept blobs, #757)",
        victim.size,
        if victim_kept { "kept" } else { "reclaimed" },
        recorder.size_pressure()
    );
    drop(lease);
}

#[test]
fn a_lease_waiting_on_a_victims_transaction_misses_and_the_victim_is_reported() {
    // The drop seam fires inside the victim's transaction, once its row is
    // gone and before the blob is reclaimed. The write lock is held there, so
    // the sibling's lease waits out the window and runs only once the unlink
    // has committed. It must miss, not be granted on a path that is gone, and
    // the victim's bytes left the disk, so eviction reports them.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    type LeaseRace = Raced<Result<Option<Lease>>>;
    let raced: Arc<Mutex<Option<LeaseRace>>> = Arc::default();
    let seam_raced = Arc::clone(&raced);
    let victim_key = victim.cas_key.clone();
    cache
        .eviction_drop_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key: &str| {
            let mut slot = seam_raced.lock().unwrap();
            if cas_key != victim_key || slot.is_some() {
                return;
            }
            let sibling = Arc::clone(&sibling);
            let cas_key = cas_key.to_owned();
            *slot = Some(Raced::start(move || sibling.lease(&cas_key)));
        }));

    let put = cache.put("file://new", NEW_BYTES);
    cache.eviction_drop_seam.lock().unwrap().take();
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "eviction drop",
        "put(file://new)",
        &put,
    );
    put.expect("the put that triggered eviction must succeed");
    assert!(
        matches!(raced, Raced::Pending(_)),
        "the sibling's lease must wait for the victim's transaction, which holds \
         the write lock"
    );
    let lease = raced.finish().expect("the sibling's lease must not fail");

    assert!(
        lease.is_none(),
        "the sibling's lease ran once eviction had unlinked the victim's blob, \
         and must miss rather than hand out a path that is gone"
    );
    assert!(
        !victim.path.exists(),
        "setup: eviction must reclaim the unleased victim's blob"
    );
    assert_eq!(
        recorder.size_pressure(),
        vec![victim.size],
        "eviction unlinked the victim's {}-byte blob before the waiting lease \
         ran, and must report exactly those bytes (#757)",
        victim.size
    );
}

#[test]
fn a_victim_whose_blob_another_target_still_names_is_not_reported_as_evicted_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    // Two rows of the shared blob plus the new one are over budget; dropping
    // one of the shared rows is enough to fit.
    let budget = 2 * VICTIM_BYTES.len() as u64 + NEW_BYTES.len() as u64 - 1;
    let cache = open_capped(temp.path(), budget, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    let keeper = cache.put("file://keeper", VICTIM_BYTES).unwrap();
    assert_eq!(
        victim.cas_key, keeper.cas_key,
        "setup: both targets must share one blob"
    );
    make_lru(&cache, "file://victim");

    cache.put("file://new", NEW_BYTES).unwrap();

    assert!(
        !has_entries_row(&cache, "file://victim"),
        "setup: eviction must drop the least recently used row"
    );
    assert_eq!(
        cache.get("file://keeper").unwrap().as_deref(),
        Some(VICTIM_BYTES),
        "setup: the target that still names the shared blob must keep it"
    );
    assert!(victim.path.exists());
    assert_eq!(
        recorder.size_pressure(),
        Vec::<u64>::new(),
        "eviction dropped the victim's row but the shared {}-byte blob stayed \
         on disk for another target; no size-pressure event may report those \
         bytes as evicted (cache_evicted_bytes_total over-counts shared blobs, #757)",
        victim.size
    );
}

#[test]
fn a_victim_whose_unlink_is_refused_is_not_reported_as_evicted_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);

    // Whether this put reports the refusal is the next test's concern.
    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );

    assert!(
        victim.path.exists(),
        "setup: the refused unlink must leave the victim's blob on disk"
    );
    assert_eq!(
        recorder.size_pressure(),
        Vec::<u64>::new(),
        "eviction could not unlink the victim's {}-byte blob, so it reclaimed \
         nothing; no size-pressure event may report those bytes as evicted (#757)",
        victim.size
    );
    drop(refused);
}

#[test]
fn a_put_whose_rows_committed_is_not_failed_by_a_refused_eviction_unlink() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path(), BUDGET, None);
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);

    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );

    let entry = put.unwrap_or_else(|error| {
        panic!(
            "the put's rows and blob were published before eviction ran, so a \
             refused unlink of another blob must be logged and skipped, not \
             returned from the put: {error:?}"
        )
    });
    assert!(
        has_entries_row(&cache, "file://new"),
        "the successful put's row must be present"
    );
    assert_eq!(
        cache.get("file://new").unwrap().as_deref(),
        Some(NEW_BYTES),
        "the successful put's blob must be readable"
    );
    assert_eq!(fs::read(&entry.path).unwrap(), NEW_BYTES);
    assert!(
        victim.path.exists(),
        "the refused unlink must leave the victim's blob on disk"
    );
    assert!(
        is_tracked(&cache, &victim.cas_key),
        "a blob eviction failed to unlink must stay tracked, or no later pass \
         can find it"
    );

    // Skipped, not forgotten: once the unlink is allowed, a later pass
    // reclaims the blob.
    drop(refused);
    cache.recover().unwrap();
    cache.gc().unwrap();
    assert!(
        !victim.path.exists(),
        "a later recovery and gc pass must reclaim the blob the refused unlink kept"
    );
    assert_eq!(cache.get("file://new").unwrap().as_deref(), Some(NEW_BYTES));
}

#[test]
fn open_succeeds_when_its_startup_eviction_hits_a_refused_unlink() {
    let temp = tempfile::tempdir().unwrap();
    let victim = {
        let uncapped = Cache::open(config(temp.path())).unwrap();
        let victim = uncapped.put("file://victim", VICTIM_BYTES).unwrap();
        uncapped.put("file://kept", NEW_BYTES).unwrap();
        make_lru(&uncapped, "file://victim");
        victim
    };
    let refused = refuse_cas_unlink(&victim.path);

    let reopened = Cache::open_with_options(
        config(temp.path()),
        CacheOptions {
            max_bytes: Some(BUDGET),
            ..CacheOptions::default()
        },
    );

    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "the capped reopen",
        &reopened.as_ref().map(|_| ()),
    );
    let cache = reopened.unwrap_or_else(|error| {
        panic!(
            "open's startup eviction could not unlink the least recently used \
             blob; that must be logged and skipped, not fail the open of an \
             otherwise healthy cache: {error:?}"
        )
    });
    assert_eq!(
        cache.get("file://kept").unwrap().as_deref(),
        Some(NEW_BYTES),
        "the entry eviction did not choose must stay readable"
    );
    assert!(
        victim.path.exists(),
        "the refused unlink must leave the victim's blob on disk"
    );
    drop(refused);
}

#[test]
fn a_victim_two_evicters_select_at_once_is_reported_by_only_one_of_them() {
    // Two caches over one pair of roots, each on a connection of its own.
    // Each reads the indexed total and the
    // LRU order before it takes the write lock, so both can pick the same
    // victim, and only one of their DELETEs removes its row.
    let temp = tempfile::tempdir().unwrap();
    let recorders = [
        Arc::new(EvictionRecorder::default()),
        Arc::new(EvictionRecorder::default()),
    ];
    let caches = recorders
        .each_ref()
        .map(|recorder| Arc::new(open_capped(temp.path(), BUDGET, Some(recorder))));
    let victim = {
        let uncapped = Cache::open(config(temp.path())).unwrap();
        let victim = uncapped.put("file://victim", VICTIM_BYTES).unwrap();
        uncapped.put("file://kept", NEW_BYTES).unwrap();
        make_lru(&uncapped, "file://victim");
        victim
    };

    // A third connection holds the write lock, so both passes select from the
    // same snapshot and then queue on the victim's DELETE.
    let holder = Connection::open(
        CacheConfig::new(temp.path().join("cache"))
            .state_dir()
            .join("index.sqlite"),
    )
    .unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let passes = caches.each_ref().map(|cache| {
        let cache = Arc::clone(cache);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(cache.gc());
        });
        rx
    });
    // Long enough for both passes to reach the DELETE, well inside the index's
    // busy timeout. A pass that arrives late selects after the other one has
    // committed and finds nothing to evict, which this test tolerates: it can
    // only miss the race, never report a false failure.
    std::thread::sleep(Duration::from_secs(1));
    holder.execute_batch("COMMIT").unwrap();
    for pass in passes {
        pass.recv_timeout(FINISH)
            .expect("both gc passes must finish once the write lock is free")
            .expect("both gc passes must succeed");
    }

    assert!(
        !victim.path.exists(),
        "setup: eviction must reclaim the least recently used blob"
    );
    let reported = recorders
        .each_ref()
        .map(|recorder| recorder.size_pressure());
    assert_eq!(
        reported.iter().flatten().sum::<u64>(),
        victim.size,
        "one {}-byte blob left the disk, so the two evicters together must \
         report its bytes exactly once; they reported {reported:?} \
         (cache_evicted_bytes_total double-counts concurrent evictions, #757)",
        victim.size
    );
    assert_eq!(
        caches[0].get("file://kept").unwrap().as_deref(),
        Some(NEW_BYTES),
        "the cache fit its budget once the victim was gone; the evicter whose \
         DELETE found the victim's row already removed must not go on to evict \
         the next row as well"
    );
}

#[test]
fn a_sibling_recovery_during_a_victims_transaction_neither_reaps_nor_hides_it() {
    // A sibling's recovery (a second
    // host process) reclaims every tracked blob no row names and nothing
    // leases. With the victim's row drop and its reclaim in separate
    // transactions, the victim's blob was exactly that in between, so the
    // recovery could unlink it first, and the evicter then had to report a
    // blob it had not unlinked. Started inside the victim's transaction, the
    // recovery finds the victim's row still there, or waits for the write
    // lock and finds the blob gone: either way it reaps nothing, and the
    // evicter, whose transaction removed the blob, reports it once.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    type RecoveryRace = Raced<Result<RecoveryOutcome>>;
    let raced: Arc<Mutex<Option<RecoveryRace>>> = Arc::default();
    let seam_raced = Arc::clone(&raced);
    let victim_key = victim.cas_key.clone();
    cache
        .eviction_drop_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key: &str| {
            let mut slot = seam_raced.lock().unwrap();
            if cas_key != victim_key || slot.is_some() {
                return;
            }
            let sibling = Arc::clone(&sibling);
            *slot = Some(Raced::start(move || sibling.recover()));
        }));

    let put = cache.put("file://new", NEW_BYTES);
    cache.eviction_drop_seam.lock().unwrap().take();
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "eviction drop",
        "put(file://new)",
        &put,
    );
    put.expect("the put that triggered eviction must succeed");
    let outcome = raced.finish().expect("the sibling's recovery must succeed");

    assert!(
        !victim.path.exists(),
        "setup: the victim's blob must be gone once eviction and the sibling's \
         recovery have both run"
    );
    assert!(
        !is_tracked(&cache, &victim.cas_key),
        "setup: nothing may track the victim's blob once it is gone"
    );
    assert_eq!(
        outcome.rows_reaped, 0,
        "the sibling's recovery ran against the victim's transaction and must \
         find nothing of the victim's to reap: {outcome:?}"
    );
    assert_eq!(
        recorder.size_pressure(),
        vec![victim.size],
        "size pressure removed the victim's {}-byte blob, and a sibling's \
         recovery racing the eviction must not hide that: the evicter whose \
         transaction unlinked it must report it exactly once \
         (cache_evicted_bytes_total under-counts the recovery race, #757)",
        victim.size
    );
}

/// Set `target`'s last access, to fix its place in the LRU order.
fn set_last_access(cache: &Cache, target: &str, unix_ms: i64) {
    let updated = cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE entries SET last_access_unix_ms = ?2 WHERE resolved_target = ?1",
            params![target, unix_ms],
        )
        .unwrap();
    assert_eq!(updated, 1, "setup: {target} must have a row to backdate");
}

fn indexed_total(cache: &Cache) -> u64 {
    indexed_bytes(&cache.conn().unwrap()).unwrap()
}

#[test]
fn an_evicter_whose_victim_a_sibling_evicted_first_reads_the_total_again() {
    // Two victims of three bytes and a four-byte keeper against a five-byte
    // budget. Between this pass's selection and its first DELETE, a sibling
    // evicts and reclaims the first victim, and a four-byte fill lands. This
    // pass's DELETE of the first victim then matches nothing. Its snapshot
    // total (10) less that victim (3) would read 7, and dropping the second
    // victim would bring it to 4 and stop the pass, while the real total is
    // 3 + 4 + 4 - 3 = 8. Only a fresh read sees that the keeper must go too.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let first = sibling.put("file://first", b"aaa").unwrap();
    let second = sibling.put("file://second", b"bbb").unwrap();
    let kept = sibling.put("file://kept", NEW_BYTES).unwrap();
    for (age, target) in ["file://first", "file://second", "file://kept"]
        .into_iter()
        .enumerate()
    {
        set_last_access(&sibling, target, age as i64);
    }
    const LATE_BYTES: &[u8] = b"llll";

    let fired = Arc::new(Mutex::new(false));
    let seam_flag = Arc::clone(&fired);
    let seam_sibling = Arc::clone(&sibling);
    let first_key = first.cas_key.clone();
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            let mut fired = seam_flag.lock().unwrap();
            if *fired {
                return;
            }
            *fired = true;
            // What a sibling evicter does with the first victim: drop its
            // row, then reclaim the blob it was the last to name. Nothing
            // holds the write lock where the seam fires.
            {
                let conn = seam_sibling.conn().unwrap();
                conn.execute(
                    "DELETE FROM entries WHERE resolved_target = 'file://first'",
                    [],
                )
                .unwrap();
                assert_eq!(
                    seam_sibling
                        .reclaim_unreferenced_cas(&conn, &first_key)
                        .unwrap(),
                    CasReclaim::Reclaimed,
                    "setup: the sibling must reclaim the first victim's blob"
                );
            }
            // And a fill that lands after this pass's snapshot. The sibling is
            // uncapped, so the fill does not evict.
            seam_sibling.put("file://late", LATE_BYTES).unwrap();
        }));

    let gc = cache.gc();
    cache.eviction_selection_seam.lock().unwrap().take();
    seam_fired(
        fired.lock().unwrap().then_some(()),
        "eviction selection",
        "gc",
        &gc,
    );
    gc.expect("the gc pass must succeed");

    assert!(
        !first.path.exists(),
        "setup: the sibling reclaimed the first victim"
    );
    assert!(
        has_entries_row(&cache, "file://late"),
        "the fill that landed after selection was never this pass's victim"
    );
    assert!(
        indexed_total(&cache) <= BUDGET,
        "the pass whose first DELETE found the row already gone must read the \
         total again and keep evicting while the cache is over budget; the \
         cache was left at {} bytes against a {BUDGET}-byte budget, kept row \
         present: {} (a stale running total stops eviction early, #757)",
        indexed_total(&cache),
        has_entries_row(&cache, "file://kept"),
    );
    assert_eq!(
        recorder.size_pressure(),
        vec![second.size, kept.size],
        "this pass removed the second victim and the keeper and must report \
         exactly those; the first victim's {}-byte blob was the sibling's \
         eviction, not this one (#757)",
        first.size
    );
}

#[test]
fn a_blob_two_evicters_each_drop_a_row_of_is_reported_once() {
    // Two rows share one blob, and two caches on connections of their own
    // each drop one of them. If the drop and the "does any row still name the
    // blob" check were separate statements, the second evicter could drop the
    // other row and check in between this one's drop and its check: both
    // checks then find no row, and both evicters take the blob's last
    // reference for their own. The drop seam fires in exactly that gap and
    // starts the sibling's whole pass there.
    let temp = tempfile::tempdir().unwrap();
    let recorders = [
        Arc::new(EvictionRecorder::default()),
        Arc::new(EvictionRecorder::default()),
    ];
    let [cache, sibling] = recorders
        .each_ref()
        .map(|recorder| Arc::new(open_capped(temp.path(), BUDGET, Some(recorder))));
    let shared = {
        let uncapped = Cache::open(config(temp.path())).unwrap();
        let shared = uncapped.put("file://one", VICTIM_BYTES).unwrap();
        let other = uncapped.put("file://two", VICTIM_BYTES).unwrap();
        assert_eq!(
            shared.cas_key, other.cas_key,
            "setup: both targets must share one blob"
        );
        uncapped.put("file://kept", NEW_BYTES).unwrap();
        for (age, target) in ["file://one", "file://two", "file://kept"]
            .into_iter()
            .enumerate()
        {
            set_last_access(&uncapped, target, age as i64);
        }
        shared
    };

    type GcRace = Raced<Result<()>>;
    let raced: Arc<Mutex<Option<GcRace>>> = Arc::default();
    let seam_raced = Arc::clone(&raced);
    let seam_sibling = Arc::clone(&sibling);
    let shared_key = shared.cas_key.clone();
    cache
        .eviction_drop_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key: &str| {
            let mut slot = seam_raced.lock().unwrap();
            if cas_key != shared_key || slot.is_some() {
                return;
            }
            let sibling = Arc::clone(&seam_sibling);
            *slot = Some(Raced::start(move || sibling.gc()));
        }));

    let gc = cache.gc();
    cache.eviction_drop_seam.lock().unwrap().take();
    let raced = seam_fired(raced.lock().unwrap().take(), "eviction drop", "gc", &gc);
    gc.expect("the gc pass must succeed");
    raced.finish().expect("the sibling's gc pass must succeed");

    assert!(
        !shared.path.exists(),
        "setup: once both rows are evicted the shared blob must be reclaimed"
    );
    let reported = recorders
        .each_ref()
        .map(|recorder| recorder.size_pressure());
    assert_eq!(
        reported.iter().flatten().sum::<u64>(),
        shared.size,
        "one {}-byte blob left the disk, so the two evicters together must \
         report its bytes exactly once; they reported {reported:?} (two \
         evicters each saw the shared blob's last reference go, #757)",
        shared.size
    );
}

#[test]
fn a_victim_republished_and_evicted_by_a_sibling_in_its_eviction_window_is_reported_once() {
    // The window: an evicter has dropped its victim's last row, and has not
    // unlinked the blob yet. A sibling's fill of the same content there adopts
    // the file still at the CAS path, and a sibling evicter that then evicts
    // that fill sees the blob's last reference go a second time. If both
    // evicters report the blob, one unlink is counted twice. The eviction
    // seam fired in that window. With the drop and the unlink in one
    // transaction the window is closed, and the seam fires before the
    // victim's transaction begins instead: the sibling's pass then drops both
    // rows naming the blob and reclaims it, and this evicter's DELETE finds
    // the victim's row gone and reports nothing. The other side of the
    // transaction is `a_fill_of_a_victims_content_during_its_transaction_links_its_own_copy`.
    let temp = tempfile::tempdir().unwrap();
    let recorders = [
        Arc::new(EvictionRecorder::default()),
        Arc::new(EvictionRecorder::default()),
    ];
    let cache = open_capped(temp.path(), BUDGET, Some(&recorders[0]));
    // One byte under this cache's budget, so the sibling's pass goes on to
    // evict the republished row once the victim's row is gone, and stops
    // before the row that triggered this cache's eviction.
    let sibling = Arc::new(open_capped(temp.path(), BUDGET - 1, Some(&recorders[1])));
    let publisher = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    let fired = Arc::new(Mutex::new(false));
    let seam_flag = Arc::clone(&fired);
    let victim_key = victim.cas_key.clone();
    cache
        .eviction_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key| {
            let mut fired = seam_flag.lock().unwrap();
            if cas_key != victim_key || *fired {
                return;
            }
            *fired = true;
            // Nothing holds the write lock where the seam fires, so the
            // publication and the sibling's whole pass complete here.
            let copy = publisher
                .put("file://copy", VICTIM_BYTES)
                .expect("the sibling's fill must succeed");
            assert_eq!(
                copy.cas_key, victim_key,
                "setup: the sibling's fill must be the victim's content"
            );
            make_lru(&publisher, "file://copy");
            sibling.gc().expect("the sibling's gc pass must succeed");
        }));

    let put = cache.put("file://new", NEW_BYTES);
    cache.eviction_seam.lock().unwrap().take();
    seam_fired(
        fired.lock().unwrap().then_some(()),
        "eviction",
        "put(file://new)",
        &put,
    );
    put.expect("the put that triggered eviction must succeed");

    assert!(
        !victim.path.exists(),
        "setup: the victim's blob must be gone once both evicters have run"
    );
    assert_eq!(
        cache.get("file://new").unwrap().as_deref(),
        Some(NEW_BYTES),
        "setup: neither evicter may evict past the victim's blob"
    );
    let reported = recorders
        .each_ref()
        .map(|recorder| recorder.size_pressure());
    assert_eq!(
        reported.iter().flatten().sum::<u64>(),
        victim.size,
        "one {}-byte blob left the disk once, so the two evicters together must \
         report its bytes exactly once; they reported {reported:?} (a blob \
         republished and evicted between an evicter's row drop and its unlink \
         is counted twice, #757)",
        victim.size
    );
}

#[test]
fn a_fill_of_a_victims_content_during_its_transaction_links_its_own_copy() {
    // Inside the victim's transaction, between its row drop and the unlink,
    // is where a fill of the same content would adopt the file the reclaim is
    // about to delete, leaving the fill's row naming a missing blob, and
    // where it could be evicted and reported in turn before this evicter
    // reported the same unlink. The drop seam fires there, with the write
    // lock held, so the fill has to wait: it finds the file gone, links its
    // own copy, and the evicter reports the one unlink it made.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let publisher = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    type FillRace = Raced<Result<ByteCacheEntry>>;
    let raced: Arc<Mutex<Option<FillRace>>> = Arc::default();
    let seam_raced = Arc::clone(&raced);
    let seam_publisher = Arc::clone(&publisher);
    let victim_key = victim.cas_key.clone();
    cache
        .eviction_drop_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |cas_key: &str| {
            let mut slot = seam_raced.lock().unwrap();
            if cas_key != victim_key || slot.is_some() {
                return;
            }
            let publisher = Arc::clone(&seam_publisher);
            *slot = Some(Raced::start(move || {
                publisher.put("file://copy", VICTIM_BYTES)
            }));
        }));

    let put = cache.put("file://new", NEW_BYTES);
    cache.eviction_drop_seam.lock().unwrap().take();
    let raced = seam_fired(
        raced.lock().unwrap().take(),
        "eviction drop",
        "put(file://new)",
        &put,
    );
    put.expect("the put that triggered eviction must succeed");
    assert!(
        matches!(raced, Raced::Pending(_)),
        "the sibling's fill must wait for the victim's transaction, which holds \
         the write lock"
    );
    let copy = raced.finish().expect("the sibling's fill must succeed");
    assert_eq!(
        copy.cas_key, victim.cas_key,
        "setup: the sibling's fill must be the victim's content"
    );

    assert_eq!(
        recorder.size_pressure(),
        vec![victim.size],
        "eviction unlinked the victim's {}-byte blob before the fill could \
         adopt it, and must report that one unlink (#757)",
        victim.size
    );
    assert_eq!(
        fs::read(&copy.path).expect("the fill's row names the blob, so its file must be on disk"),
        VICTIM_BYTES,
        "the fill ran after the unlink and must have linked its own copy"
    );
    assert_eq!(
        publisher.get("file://copy").unwrap().as_deref(),
        Some(VICTIM_BYTES),
        "the fill's target must resolve to its bytes"
    );
}

/// The aggregate lease count on `cas_key`'s blob.
fn lease_count(cache: &Cache, cas_key: &str) -> i64 {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn an_evicter_leaves_a_victim_target_a_sibling_repointed_after_selection_alone() {
    // A victim three bytes, a keeper four, against a five-byte budget. Between
    // this pass's selection and its first DELETE, a sibling repoints the
    // victim's target at a one-byte replacement and leases it; its put
    // reclaims the old blob the target stopped naming. The replacement brings
    // the cache within budget. A DELETE keyed on the target alone removes the
    // replacement's row although the pin check under the lock looked at the
    // old blob, and the reclaim that follows finds the old blob already gone
    // and reports its bytes all the same.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let victim = sibling.put("file://victim", VICTIM_BYTES).unwrap();
    sibling.put("file://kept", NEW_BYTES).unwrap();
    set_last_access(&sibling, "file://victim", 0);
    set_last_access(&sibling, "file://kept", 1);
    const REPLACEMENT: &[u8] = b"r";

    let replaced: Arc<Mutex<Option<(ByteCacheEntry, Lease)>>> = Arc::default();
    let seam_replaced = Arc::clone(&replaced);
    let seam_sibling = Arc::clone(&sibling);
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            let mut replaced = seam_replaced.lock().unwrap();
            if replaced.is_some() {
                return;
            }
            // Nothing holds the write lock where the seam fires.
            let replacement = seam_sibling
                .put("file://victim", REPLACEMENT)
                .expect("the sibling's repoint must succeed");
            let lease = seam_sibling
                .lease(&replacement.cas_key)
                .expect("the sibling's lease must not fail")
                .expect("setup: the replacement must be on disk to lease");
            *replaced = Some((replacement, lease));
        }));

    let gc = cache.gc();
    cache.eviction_selection_seam.lock().unwrap().take();
    let (replacement, lease) = seam_fired(
        replaced.lock().unwrap().take(),
        "eviction selection",
        "gc",
        &gc,
    );
    gc.expect("the gc pass must succeed");

    assert!(
        !victim.path.exists(),
        "setup: the sibling's repoint must reclaim the blob the target stopped naming"
    );
    assert_eq!(
        cache.get("file://victim").unwrap().as_deref(),
        Some(REPLACEMENT),
        "the evicter selected the target while it named the old blob, and must \
         not drop the row a sibling repointed at a new one since"
    );
    assert!(
        replacement.path.exists(),
        "the replacement's blob is leased and must stay on disk"
    );
    assert_eq!(
        lease_count(&cache, &replacement.cas_key),
        1,
        "the sibling's lease on the replacement must be left alone"
    );
    assert_eq!(
        recorder.size_pressure(),
        Vec::<u64>::new(),
        "the cache fit its budget once the replacement landed, and the old \
         {}-byte blob was the sibling's repoint to reclaim, not this pass's; \
         eviction must report nothing (#757)",
        victim.size
    );
    drop(lease);
}

#[test]
fn a_blob_already_reclaimed_is_not_reported_reclaimed_again() {
    // Two callers can each find the same blob unreferenced: two lease
    // releases, two recoveries, a recovery and a lease release. Only the call
    // that untracked it reclaimed it; a second call finds no file and no
    // tracking row, and must not count it again.
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let blob = cache.put("file://blob", VICTIM_BYTES).unwrap();
    let conn = cache.conn().unwrap();
    conn.execute(
        "DELETE FROM entries WHERE resolved_target = 'file://blob'",
        [],
    )
    .unwrap();
    // A key that is not a digest takes the branch that drops the tracking row
    // without touching the filesystem.
    conn.execute(
        "INSERT INTO cache_entries (cas_key, size) VALUES ('not-a-digest', 1)",
        [],
    )
    .unwrap();

    for cas_key in [blob.cas_key.as_str(), "not-a-digest"] {
        assert_eq!(
            cache.reclaim_unreferenced_cas(&conn, cas_key).unwrap(),
            CasReclaim::Reclaimed,
            "setup: the first reclaim of the unreferenced {cas_key} must act"
        );
        assert_eq!(
            cache.reclaim_unreferenced_cas(&conn, cas_key).unwrap(),
            CasReclaim::AlreadyGone,
            "{cas_key} was already reclaimed and untracked; a second reclaim \
             must report that another call untracked it, or recovery counts \
             the row twice (#757)"
        );
    }
    assert!(!blob.path.exists(), "setup: the blob must be unlinked");
}

#[test]
fn a_storage_full_error_without_an_os_code_maps_to_resource_exhausted() {
    // The kind a full disk carries on every platform; on Windows the raw code
    // is ERROR_DISK_FULL, never ENOSPC.
    let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
    assert_eq!(full.raw_os_error(), None, "setup: no raw OS code");

    let mapped = map_io(full);

    assert_eq!(
        mapped.code(),
        ErrorCode::ResourceExhausted,
        "a staging or CAS write that fails with ErrorKind::StorageFull must map \
         to ResourceExhausted, not a retryable code; got {mapped:?}"
    );
}

#[cfg(unix)]
#[test]
fn an_enospc_error_still_maps_to_resource_exhausted() {
    // Control: green before the fix. Keying the mapping on the error kind
    // must keep the raw ENOSPC case.
    let mapped = map_io(std::io::Error::from_raw_os_error(libc::ENOSPC));
    assert_eq!(
        mapped.code(),
        ErrorCode::ResourceExhausted,
        "ENOSPC from a staging or CAS write must map to ResourceExhausted; got {mapped:?}"
    );
}

#[test]
fn an_eviction_walk_over_pinned_rows_takes_no_write_lock() {
    // A cache stuck over budget, every row leased, walks the whole victim
    // list on every fill. Each pinned row is passed over on a look taken
    // without the write lock, so the walk neither waits for nor contends with
    // a sibling's write: here a sibling holds the write lock throughout, so a
    // walk that took it would fail with SQLITE_BUSY once its busy timeout,
    // counted in the handler's own sleeps rather than wall time, ran out.
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    // Published and leased through an uncapped cache, so no eviction runs
    // before both leases are out; the capped cache then walks them.
    let filler = Cache::open(config.clone()).unwrap();
    let first = filler.put("file://first", b"first").unwrap();
    let first_lease = filler.lease(&first.cas_key).unwrap().expect("lease first");
    let second = filler.put("file://second", b"second").unwrap();
    let second_lease = filler
        .lease(&second.cas_key)
        .unwrap()
        .expect("lease second");
    let cache = Cache::open_with_options(
        config.clone(),
        CacheOptions {
            max_bytes: Some(BUDGET),
            ..CacheOptions::default()
        },
    )
    .unwrap();

    let holder = Connection::open(config.state_dir().join("index.sqlite")).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let (done_tx, done) = mpsc::channel();
    let walker = std::thread::spawn(move || {
        let result = cache.gc();
        let _ = done_tx.send(result.map(|_| ()));
        cache
    });
    let outcome = done.recv_timeout(FINISH);
    holder.execute_batch("COMMIT;").unwrap();
    let cache = walker.join().expect("walker thread");
    let result = outcome.expect("the eviction walk never finished");

    result.expect(
        "an eviction walk over pinned rows must not wait on a sibling's write lock: pinned \
         rows must be passed over without taking it",
    );
    assert!(first.path.exists() && second.path.exists());
    drop((first_lease, second_lease, cache, filler));
}

#[test]
fn a_victim_whose_commit_fails_after_its_unlink_reads_as_a_miss_and_recovery_repairs_it() {
    // A victim's blob is unlinked inside the transaction that drops its rows,
    // before COMMIT, so no publisher can adopt the file between the two. A
    // COMMIT that fails after the unlink rolls the rows back over a file that
    // is gone: a tracking row with no blob. That is the one state the failure
    // can leave, and every reader takes it for a miss and recovery repairs
    // it, as it does any missing blob; nothing reads bytes a row does not name.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");

    let refused = Arc::new(AtomicUsize::new(0));
    let hook_refused = Arc::clone(&refused);
    let victim_path = victim.path.clone();
    cache
        .conn()
        .unwrap()
        .commit_hook(Some(move || {
            // Only the commit that follows the victim's unlink.
            !victim_path.exists() && hook_refused.fetch_add(1, Ordering::SeqCst) == 0
        }))
        .unwrap();
    let fill = cache.put("file://new", NEW_BYTES);
    cache
        .conn()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();

    // The eviction's COMMIT after the victim's unlink must be refused, once.
    assert_seam_fired_times(
        refused.load(Ordering::SeqCst),
        1,
        "eviction commit refusal",
        "put(file://new)",
        &fill,
    );
    let fill = fill.expect("a refused eviction commit must not fail the put whose rows committed");
    assert!(
        !victim.path.exists() && has_entries_row(&cache, "file://victim"),
        "setup: the rollback restored the victim's row over its unlinked blob"
    );

    // A later eviction pass that drops the victim's row again finds its blob
    // gone and only untracks it: those bytes left the disk with the failed
    // commit, not by this pass, so it must not report them.
    cache.gc().unwrap();
    assert_eq!(
        recorder.size_pressure(),
        Vec::<u64>::new(),
        "an eviction pass reported a blob as evicted bytes that it only untracked; \
         the file was already gone"
    );
    assert!(
        cache.get("file://victim").unwrap().is_none(),
        "a row whose blob a failed eviction commit unlinked must read as a miss"
    );
    cache.recover().unwrap();
    assert!(
        !has_entries_row(&cache, "file://victim") && !is_tracked(&cache, &victim.cas_key),
        "recovery must repair the rows the failed eviction commit left over a missing blob"
    );
    assert_eq!(
        cache.get("file://new").unwrap().as_deref(),
        Some(NEW_BYTES),
        "the fill whose eviction failed must stay readable"
    );
    assert!(fill.path.exists());
}

#[test]
fn an_eviction_whose_unlink_is_refused_is_reclaimed_and_reported_by_a_later_write() {
    // A hold that outlasts the unlink's retry under the write lock, as a
    // refusal stands for one: the reclaim is deferred, not dropped.
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);

    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );
    if let Err(error) = &put {
        panic!("setup: a refused eviction unlink must not fail the put: {error:?}");
    }
    assert!(
        victim.path.exists() && is_tracked(&cache, &victim.cas_key),
        "setup: the refused unlink must leave the victim's blob on disk and tracked"
    );
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![victim.cas_key.clone()],
        "the refused eviction must defer the blob's reclaim"
    );
    // A write while the hold lasts retries it and keeps it deferred.
    let refusals = refused.refusals();
    let retried = cache.gc();
    assert_seam_fired_times(
        refused.refusals(),
        refusals + 1,
        "CAS unlink refusal",
        "gc",
        &retried,
    );
    retried.unwrap();
    assert!(victim.path.exists());
    assert_eq!(cache.deferred_reclaim_keys(), vec![victim.cas_key.clone()]);
    assert_eq!(recorder.size_pressure(), Vec::<u64>::new());

    drop(refused);
    let still_deferred = cache.write_until_deferred_reclaims_land();

    assert_eq!(
        still_deferred,
        Vec::<String>::new(),
        "a reclaimed blob must leave the queue"
    );
    assert!(
        !victim.path.exists() && !is_tracked(&cache, &victim.cas_key),
        "a write after the hold ends must reclaim the deferred blob"
    );
    assert_eq!(
        recorder.size_pressure(),
        vec![victim.size],
        "the deferred eviction's bytes must be reported once, when they leave the disk"
    );
}

#[test]
fn a_deferred_reclaim_still_refused_at_its_deadline_is_left_tracked_for_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), BUDGET, Some(&recorder));
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);
    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );
    put.unwrap();
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![victim.cas_key.clone()],
        "setup: the refused eviction must defer the blob's reclaim"
    );
    // The deferral runs out: the next retry is the last, whatever the
    // clock says.
    cache.expire_deferred_reclaims();

    let refusals = refused.refusals();
    let retried = cache.gc();
    assert_seam_fired_times(
        refused.refusals(),
        refusals + 1,
        "CAS unlink refusal",
        "gc",
        &retried,
    );
    retried.unwrap();
    assert_eq!(
        cache.deferred_reclaim_keys(),
        Vec::<String>::new(),
        "a reclaim refused at its deadline must stop being retried"
    );
    drop(refused);
    cache.gc().unwrap();
    assert!(
        victim.path.exists() && is_tracked(&cache, &victim.cas_key),
        "a reclaim no longer retried must leave the blob tracked, not lose it"
    );

    // Recovery's own unlink retries a hold under the lock, as every first
    // attempt does; a blob a scanner still holds stays for the next one.
    let mut wait = crate::fs_retry::HeldWait::new(HELD_FILE_WAIT);
    while victim.path.exists() && !wait.expired() {
        cache.recover().unwrap();
        if victim.path.exists() {
            wait.pause();
        }
    }
    assert!(
        !victim.path.exists() && !is_tracked(&cache, &victim.cas_key),
        "recovery must reclaim the tracked blob no row names"
    );
}

#[test]
fn a_deferred_reclaim_whose_blob_is_named_again_leaves_the_queue_and_the_blob() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path(), BUDGET, None);
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);
    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );
    put.unwrap();
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![victim.cas_key.clone()],
        "setup: the refused eviction must defer the blob's reclaim"
    );
    drop(refused);

    // A sibling over the same roots publishes the same content under another
    // target, adopting the tracked file, before this cache writes again.
    let sibling = Cache::open(config(temp.path())).unwrap();
    let again = sibling.put("file://again", VICTIM_BYTES).unwrap();
    assert_eq!(again.cas_key, victim.cas_key);

    // This cache's next write retries the reclaim and finds the blob named,
    // which takes no unlink, so no hold can change the outcome.
    let lease = cache.lease(&again.cas_key).unwrap();
    assert!(lease.is_some(), "the named blob must still be leasable");
    drop(lease);

    assert_eq!(
        cache.deferred_reclaim_keys(),
        Vec::<String>::new(),
        "a reclaim whose blob a row names again must leave the queue"
    );
    assert_eq!(
        sibling.get("file://again").unwrap().as_deref(),
        Some(VICTIM_BYTES),
        "a blob a row names again must stay readable"
    );
}

#[test]
fn a_deferred_reclaim_whose_blob_another_pass_untracked_leaves_the_file_alone() {
    // Only a tracking row makes the file at a CAS path the reclaim's to
    // unlink: once another pass has reclaimed the blob and dropped its row,
    // whatever is at the path belongs to something else, such as a crashed
    // publication's rowless blob, which recovery settles from its marker.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path(), BUDGET, None);
    let victim = cache.put("file://victim", VICTIM_BYTES).unwrap();
    make_lru(&cache, "file://victim");
    let refused = refuse_cas_unlink(&victim.path);
    let put = cache.put("file://new", NEW_BYTES);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "put(file://new)",
        &put,
    );
    put.unwrap();
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![victim.cas_key.clone()],
        "setup: the refused eviction must defer the blob's reclaim"
    );
    drop(refused);
    // Another pass drops the tracking row, and a file no row tracks is at the
    // path, as a publication that linked it and crashed before its COMMIT
    // would leave it.
    cache
        .conn()
        .unwrap()
        .execute(
            "DELETE FROM cache_entries WHERE cas_key = ?1",
            params![victim.cas_key],
        )
        .unwrap();
    assert!(victim.path.exists(), "setup: the file is at the CAS path");

    cache.gc().unwrap();

    assert_eq!(
        cache.deferred_reclaim_keys(),
        Vec::<String>::new(),
        "a reclaim whose blob is no longer tracked must leave the queue"
    );
    assert!(
        victim.path.exists(),
        "a deferred retry must not unlink a file this index no longer tracks"
    );
}

#[test]
fn a_lease_release_whose_reclaim_is_refused_is_reclaimed_by_a_later_write() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path(), u64::MAX, None);
    let entry = cache.put("file://leased", VICTIM_BYTES).unwrap();
    let lease = cache
        .lease(&entry.cas_key)
        .unwrap()
        .expect("setup: lease the blob");
    cache.remove_index("file://leased").unwrap();
    assert!(
        entry.path.exists(),
        "setup: the lease must keep the blob of a removed row"
    );
    let refused = refuse_cas_unlink(&entry.path);

    drop(lease);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "drop(lease)",
        &"a lease drop returns nothing",
    );
    assert!(
        entry.path.exists() && is_tracked(&cache, &entry.cas_key),
        "setup: the refused unlink must leave the released blob on disk and tracked"
    );
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![entry.cas_key.clone()],
        "the release's refused reclaim must be deferred on the minting cache"
    );

    drop(refused);
    assert_eq!(
        cache.write_until_deferred_reclaims_land(),
        Vec::<String>::new(),
        "the reclaim must land once the hold ends"
    );
    assert!(
        !entry.path.exists() && !is_tracked(&cache, &entry.cas_key),
        "a write after the hold ends must reclaim the released blob"
    );
}
