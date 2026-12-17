// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A reader that finds a row's blob missing or corrupt drops that row, and it
//! does so after the read, from what the read saw. In between, a sibling cache
//! over the same roots can repoint the target at a fresh, linked blob. A drop
//! that deleted by target alone would then delete the sibling's fill: the next
//! read would miss and refetch content that was just written, and the fresh
//! blob would sit unreferenced until recovery reclaimed it.
//!
//! Both drops therefore delete the row only while it still names the blob the
//! reader judged, matching `cas_key` as well as `resolved_target`:
//! `drop_orphan_entry` for a missing blob, and the purge `quarantine_corrupt`
//! runs for a corrupt one. The purge still removes the corrupt blob itself
//! unless a lease holds it, since the file is bad whichever rows name it; the
//! guard spares only the repointed row.
//!
//! `orphan_drop_seam` and `quarantine_seam` fire with the target after the
//! read and before the reader takes its connection. The reader holds no
//! connection, transaction or key lock there: `get_entry` takes no key lock,
//! and `lookup` has committed its lease and released its connection before it
//! reads. So nothing holds the sibling's put off, and it runs to completion
//! inside the window. It runs on a thread of its own with a bounded wait all
//! the same, so a change that made the reader hold a lock there fails these
//! tests instead of hanging them. Each race test checks that the repoint
//! landed before the drop, then that the target still resolves to the
//! sibling's bytes, which is what the guard pins. The controls make the same
//! reads with no repoint, which shows the guard still matches the row it is
//! there to drop.
//!
//! A purge whose unlink fails commits the row drop anyway and returns the
//! error. The target stops naming the corrupt blob, so the next read misses
//! and refetches instead of failing on it again. The blob keeps its tracking
//! row, the only record that it exists, so recovery or a later purge can
//! still reclaim it once the unlink succeeds. Those tests make the unlink
//! fail with `refuse_cas_unlink`, which refuses it inside the cache rather
//! than through directory permissions, so they run the same as root and on
//! Windows.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use super::*;

const TARGET: &str = "file://stale-row/target";

/// A second target naming the same blob as [`TARGET`].
const SHARED: &str = "file://stale-row/shared";

/// What [`TARGET`] names when the reader reads it.
const OLD: &[u8] = b"bytes the reader finds missing or corrupt";

/// What the sibling repoints [`TARGET`] at inside the window.
const NEW: &[u8] = b"fresh bytes a sibling publishes in between";

/// Bound on the sibling's repoint. Nothing holds it off where these seams
/// fire, so it finishes far inside this; the bound only turns a reader that
/// holds a lock there into a failure instead of a hang.
const REPOINT_WAIT: Duration = TEST_EVENT_BOUND;

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

/// The cache whose read finds the blob bad. With `verify` it re-hashes every
/// blob it reads, so same-length damage reaches the quarantine.
fn open_reader(root: &Path, verify: bool) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            verify_checksums_on_read: verify,
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

/// Overwrite `path` with bytes of the same length that do not hash to its key.
fn corrupt(path: &Path) {
    let damaged: Vec<u8> = OLD.iter().rev().copied().collect();
    assert_ne!(damaged, OLD);
    damage_cas_blob(path, &damaged);
}

/// The CAS key `target`'s `entries` row names, if it has one.
fn row_key(cache: &Cache, target: &str) -> Option<String> {
    cache.entry(target).unwrap().map(|entry| entry.cas_key)
}

/// Whether `cache_entries` tracks `cas_key`.
fn tracked(cache: &Cache, cas_key: &str) -> bool {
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

/// A seam that only records that it fired for `key`.
fn recorder(key: &str) -> (ReclaimSeam, Arc<AtomicBool>) {
    let fired = Arc::new(AtomicBool::new(false));
    let seam_fired = Arc::clone(&fired);
    let key = key.to_owned();
    let seam: ReclaimSeam = Arc::new(move |seen| {
        if seen == key {
            seam_fired.store(true, Ordering::SeqCst);
        }
    });
    (seam, fired)
}

/// The sibling's put of [`NEW`], started inside the reader's window.
struct Repoint {
    /// The put's result, when it finished before the seam returned.
    landed: Option<Result<ByteCacheEntry>>,
    done: mpsc::Receiver<Result<ByteCacheEntry>>,
    thread: JoinHandle<()>,
}

type RepointSlot = Arc<Mutex<Option<Repoint>>>;

/// A seam that, the first time it fires for [`TARGET`], has `sibling`
/// repoint the target at [`NEW`] and waits for that put to finish.
fn repoint_from_seam(sibling: Arc<Cache>) -> (ReclaimSeam, RepointSlot) {
    let slot: RepointSlot = Arc::default();
    let seam_slot = Arc::clone(&slot);
    let armed = AtomicBool::new(true);
    let seam: ReclaimSeam = Arc::new(move |target| {
        if target != TARGET || !armed.swap(false, Ordering::SeqCst) {
            return;
        }
        let sibling = Arc::clone(&sibling);
        let (done_tx, done) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("ovs-race-repoint".into())
            .spawn(move || {
                let _ = done_tx.send(sibling.put(TARGET, NEW));
            })
            .expect("spawn the sibling's repoint");
        let landed = done.recv_timeout(REPOINT_WAIT).ok();
        if let Ok(mut slot) = seam_slot.lock() {
            *slot = Some(Repoint {
                landed,
                done,
                thread,
            });
        }
    });
    (seam, slot)
}

/// The entry the sibling's repoint wrote, once it is shown to have landed
/// inside the window, before the reader's drop ran. `operation` is the
/// reader's read and `result` what it returned, which a seam that did not
/// fire reports.
#[track_caller]
fn landed_repoint(
    slot: &RepointSlot,
    seam: &str,
    operation: &str,
    result: &dyn std::fmt::Debug,
) -> ByteCacheEntry {
    let repoint = seam_fired(slot.lock().unwrap().take(), seam, operation, result);
    let Some(repointed) = repoint.landed else {
        // Collect the put, bounded, so the thread is not left behind.
        let late = repoint.done.recv_timeout(REPOINT_WAIT);
        let _ = repoint.thread.join();
        panic!(
            "the sibling's repoint did not finish inside the reader's window, so the \
             reader holds something there that a put waits for: {late:?}"
        );
    };
    repoint.thread.join().expect("sibling thread");
    let entry = repointed.expect("the sibling's repoint");
    assert_eq!(
        entry.cas_key,
        sha256_hex(NEW),
        "setup: the sibling repoints"
    );
    entry
}

#[test]
fn orphan_drop_keeps_a_repoint_that_lands_after_the_read() {
    // The reader finds the blob gone and is about to drop the row naming it;
    // the sibling repoints the target at fresh bytes first. The drop matches
    // the old key only, so it removes nothing and the fresh fill survives.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), false);
    // Opened before the blob goes missing, so its open-time recovery has
    // nothing to repair.
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let old = reader.put(TARGET, OLD).unwrap();
    fs::remove_file(&old.path).unwrap();
    let (seam, repoint) = repoint_from_seam(Arc::clone(&sibling));
    reader.set_orphan_drop_seam(seam);

    let read = reader.get_entry(TARGET);
    let new = landed_repoint(&repoint, "orphan drop", "get_entry(TARGET)", &read);
    assert!(
        read.unwrap().is_none(),
        "the read that found the blob missing is a miss"
    );
    assert_eq!(
        row_key(&reader, TARGET),
        Some(new.cas_key),
        "the reader's orphan drop deleted the row a sibling repointed after the read; \
         it must delete only while the row still names the missing blob"
    );
    assert_eq!(reader.get(TARGET).unwrap().as_deref(), Some(NEW));
    assert_eq!(sibling.get(TARGET).unwrap().as_deref(), Some(NEW));
}

#[test]
fn orphan_drop_without_a_repoint_drops_the_row_and_leaves_its_tracking_row() {
    // Control: with nothing in the window the row still names the missing
    // blob, so the drop matches it. The drop leaves the blob's tracking row
    // on purpose, since a reader cannot tell a reclaimed blob from one an
    // older release has not linked yet, and recovery reclaims it instead.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), false);
    let old = reader.put(TARGET, OLD).unwrap();
    fs::remove_file(&old.path).unwrap();
    let (seam, fired) = recorder(TARGET);
    reader.set_orphan_drop_seam(seam);

    // Setup: the read reaches the orphan drop.
    let read = reader.get_entry(TARGET);
    seam_fired(
        fired.load(Ordering::SeqCst).then_some(()),
        "orphan drop",
        "get_entry(TARGET)",
        &read,
    );
    assert!(read.unwrap().is_none());
    assert_eq!(
        row_key(&reader, TARGET),
        None,
        "the drop removes the row that still names the missing blob"
    );
    assert!(
        tracked(&reader, &old.cas_key),
        "the reader leaves the missing blob's tracking row to recovery"
    );

    let outcome = reader.recover().unwrap();
    assert_eq!(
        outcome.missing_cas_removed, 0,
        "the reader already dropped the row, so recovery has none to repair"
    );
    assert_eq!(outcome.rows_reaped, 1, "recovery reclaims the tracking row");
    assert!(!tracked(&reader, &old.cas_key));
}

#[test]
fn quarantine_keeps_a_repoint_that_lands_after_the_read() {
    // The reader finds the blob corrupt and is about to purge it; the sibling
    // repoints the target at good bytes first. The purge's row drop matches
    // the corrupt key only, so the repointed row survives. A second target
    // still names the corrupt blob, which keeps the sibling's put from
    // reclaiming it as the blob the target stopped naming, so the purge is
    // what removes it: the guard narrows the row drop, not the unlink.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), true);
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let old = reader.put(TARGET, OLD).unwrap();
    assert_eq!(reader.put(SHARED, OLD).unwrap().cas_key, old.cas_key);
    corrupt(&old.path);
    let (seam, repoint) = repoint_from_seam(Arc::clone(&sibling));
    reader.set_quarantine_seam(seam);
    let (purge_seam, purge_unlinked) = recorder(&old.cas_key);
    reader.set_purge_seam(purge_seam);

    let read = reader.get_entry(TARGET);
    let new = landed_repoint(&repoint, "quarantine", "get_entry(TARGET)", &read);
    // The purge reaches its unlink although the target's row names another
    // blob by then.
    seam_fired(
        purge_unlinked.load(Ordering::SeqCst).then_some(()),
        "purge",
        "get_entry(TARGET)",
        &read,
    );
    assert!(
        read.unwrap().is_none(),
        "the read that found the blob corrupt is a miss"
    );
    assert_eq!(
        row_key(&reader, TARGET),
        Some(new.cas_key),
        "the quarantine deleted the row a sibling repointed after the read; it must \
         delete only while the row still names the corrupt blob"
    );
    assert_eq!(reader.get(TARGET).unwrap().as_deref(), Some(NEW));

    assert!(!old.path.exists(), "the corrupt blob is purged");
    assert!(!tracked(&reader, &old.cas_key), "and untracked");
    assert_eq!(
        row_key(&reader, SHARED),
        Some(old.cas_key),
        "the purge drops only the reader's row"
    );
    assert!(
        reader.get_entry(SHARED).unwrap().is_none(),
        "the other target self-heals to a miss"
    );
    assert_eq!(row_key(&reader, SHARED), None);
}

#[test]
fn lookup_quarantine_keeps_a_repoint_that_lands_after_the_read() {
    // The same window reached through `lookup`, which leases the blob before
    // it reads it. The lease keeps the sibling's put from reclaiming the
    // corrupt blob and the purge from unlinking it. Releasing it as the
    // lookup reports its miss reclaims the blob, which nothing names by then.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), true);
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let old = reader.put(TARGET, OLD).unwrap();
    corrupt(&old.path);
    let (seam, repoint) = repoint_from_seam(Arc::clone(&sibling));
    reader.set_quarantine_seam(seam);

    let lookup = reader.lookup(TARGET);
    let new = landed_repoint(
        &repoint,
        "quarantine",
        "lookup(TARGET)",
        &lookup
            .as_ref()
            .map(|lookup| lookup.as_ref().map(|lookup| &lookup.entry)),
    );
    assert!(
        lookup.unwrap().is_none(),
        "the lookup that found its leased blob corrupt is a miss"
    );
    assert_eq!(
        row_key(&reader, TARGET),
        Some(new.cas_key.clone()),
        "the lookup's quarantine deleted the row a sibling repointed after the read"
    );
    assert!(
        !old.path.exists(),
        "the corrupt blob goes once the lookup's lease is released"
    );
    assert!(!tracked(&reader, &old.cas_key));

    let hit = reader
        .lookup(TARGET)
        .unwrap()
        .expect("the repointed target hits");
    assert_eq!(fs::read(&hit.entry.path).unwrap(), NEW);
    assert_eq!(
        hit.lease.as_ref().map(|lease| &lease.cas_key),
        Some(&new.cas_key)
    );
}

#[test]
fn quarantine_without_a_repoint_drops_the_row_and_purges_the_blob() {
    // Control: with nothing in the window the row still names the corrupt
    // blob, so the purge drops it along with the blob and its tracking row.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), true);
    let old = reader.put(TARGET, OLD).unwrap();
    assert_eq!(reader.put(SHARED, OLD).unwrap().cas_key, old.cas_key);
    corrupt(&old.path);
    let (seam, fired) = recorder(TARGET);
    reader.set_quarantine_seam(seam);

    // Setup: the read reaches the quarantine.
    let read = reader.get_entry(TARGET);
    seam_fired(
        fired.load(Ordering::SeqCst).then_some(()),
        "quarantine",
        "get_entry(TARGET)",
        &read,
    );
    assert!(read.unwrap().is_none());
    assert_eq!(
        row_key(&reader, TARGET),
        None,
        "the purge drops the row that still names the corrupt blob"
    );
    assert!(!old.path.exists(), "the corrupt blob is purged");
    assert!(!tracked(&reader, &old.cas_key), "and untracked");
    assert!(reader.get_entry(SHARED).unwrap().is_none());
    assert_eq!(row_key(&reader, SHARED), None);
}

/// Corrupt [`TARGET`]'s blob, refuse its unlink, and read it twice. The
/// first read's purge cannot unlink and reports that; the second read
/// misses. Returns the corrupt entry and the refusal, which lets the unlink
/// succeed again once it drops.
fn quarantine_with_a_failing_unlink(
    reader: &Cache,
    shared: bool,
) -> (ByteCacheEntry, RefusedCasUnlink) {
    let old = reader.put(TARGET, OLD).unwrap();
    if shared {
        assert_eq!(reader.put(SHARED, OLD).unwrap().cas_key, old.cas_key);
    }
    corrupt(&old.path);
    let refused = refuse_cas_unlink(&old.path);

    let read = reader.get_entry(TARGET);
    seam_fired(
        refused.fired(),
        "CAS unlink refusal",
        "get_entry(TARGET)",
        &read,
    );
    let error = read.expect_err("the purge reports the unlink it could not make");
    assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error}");
    assert_eq!(
        row_key(reader, TARGET),
        None,
        "the purge commits its row drop although the unlink failed"
    );
    assert!(
        reader.get_entry(TARGET).unwrap().is_none(),
        "the next read misses instead of failing on the corrupt blob again"
    );
    assert!(old.path.exists(), "setup: the unlink failed");
    assert!(
        tracked(reader, &old.cas_key),
        "the corrupt blob keeps its tracking row, the only record that it exists"
    );
    (old, refused)
}

#[test]
fn quarantine_whose_unlink_fails_misses_next_time_and_a_later_write_reclaims_the_blob() {
    // Nothing else names the corrupt blob, so once the row is dropped it is
    // an ordinary orphan, and its reclaim is deferred. Each later write, a
    // recovery included, retries the unlink and keeps the row while it still
    // fails; the first after the refusal ends reclaims the blob.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), true);
    let (old, refused) = quarantine_with_a_failing_unlink(&reader, false);

    reader.recover().unwrap();
    assert!(old.path.exists());
    assert!(
        tracked(&reader, &old.cas_key),
        "recovery keeps the tracking row while the unlink still fails"
    );

    drop(refused);
    assert_eq!(
        reader.write_until_deferred_reclaims_land(),
        Vec::<String>::new(),
        "the deferred reclaim must land once the refusal ends"
    );
    assert!(!old.path.exists(), "the corrupt blob is gone");
    assert!(!tracked(&reader, &old.cas_key), "and untracked");
    assert_eq!(reader.deferred_reclaim_keys(), Vec::<String>::new());
}

#[test]
fn quarantine_whose_unlink_fails_leaves_the_blob_for_a_later_purge() {
    // A second target still names the corrupt blob, so recovery leaves it
    // alone as referenced. Reading that target finds the same corruption,
    // and its purge, unlike the first, can unlink.
    let temp = tempfile::tempdir().unwrap();
    let reader = open_reader(temp.path(), true);
    let (old, refused) = quarantine_with_a_failing_unlink(&reader, true);
    assert_eq!(row_key(&reader, SHARED), Some(old.cas_key.clone()));

    drop(refused);
    assert!(
        reader.get_entry(SHARED).unwrap().is_none(),
        "the other target's read quarantines the same blob"
    );
    assert!(
        !old.path.exists(),
        "the later purge unlinks the corrupt blob"
    );
    assert!(!tracked(&reader, &old.cas_key), "and untracks it");
    assert_eq!(row_key(&reader, SHARED), None);
}
