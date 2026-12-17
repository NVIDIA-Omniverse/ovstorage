// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A corrupt blob that the purge does not remove stays at its CAS path. The
//! purge leaves it when its unlink fails, and also whenever a lease or pin
//! holds the blob. `lookup` always holds one: it leases the blob before it
//! reads it, so its own lease stops its own purge, and when another target
//! still names the blob, releasing that lease reclaims nothing either. In
//! both cases the purge drops the target's row, so the next read misses and
//! the caller refetches the same content.
//!
//! The refetch publishes by hard-linking its staged copy to the CAS path. The
//! link fails with AlreadyExists, and a publish that takes that as proof that
//! the same bytes are already there adopts the corrupt file. The caller that
//! refetched is handed a path to corrupt bytes, its next read finds them
//! corrupt again, and the loop repeats for as long as the file survives.
//!
//! So the purge writes a tombstone whenever it leaves a corrupt file in
//! place, and a publish that meets an existing file replaces it instead of
//! adopting it when the key is tombstoned or the file's size differs from the
//! staged copy's: it links its staged copy to a temporary name and renames
//! that over the CAS path. The size check also catches a damaged file that no
//! purge ever saw, such as one an older release left behind
//! with no rows. Adoption checks no bytes, so it does not stamp
//! `verified_at` either.
//!
//! Blobs are damaged one of two ways. A truncated blob fails the size check
//! every read makes. A same-length blob fails only the hash check that
//! `verify_checksums_on_read` adds, and its size matches the staged copy, so
//! only the tombstone can stop a publish from adopting it.
//!
//! The failed unlink comes from `refuse_cas_unlink`, which fails every unlink
//! of the one CAS path. Its guard drops before the refetch, as a transient
//! cause such as a scanner holding the file would clear, so the test does not
//! constrain how the publish replaces the file.
//!
//! A replace that fails fails the publish, and records the failure on the
//! key's tombstone; for `REPLACE_COOLDOWN` after it every publish of the key
//! fails without trying the replace again, since on Windows a try that meets
//! another process's hold waits up to `HELD_FILE_WAIT` for it. That wait runs
//! off the write lock: `hold_cas_replace` stands for such a hold, and the
//! tests that use it check that a sibling writes during the wait and that a
//! hold that outlasts it fails the publish with an error naming the file.
//! `refuse_cas_replace` stands for a permanent denial. Both count the
//! replaces they refuse, which is how the tests see a publish that did not
//! try one, and `end_replace_cooldown` ages the stamp when a test needs the
//! next try.
//!
//! Windows also denies the rename over a file while a section of it is in
//! use, which no wait is sure to outlast. `deny_cas_rename_over` stands for
//! that: only the rename over fails, so the replace has to set the old file
//! aside and publish in the same try.
//!
//! The refetch usually comes from another process than the read that found
//! the blob corrupt (Kit reads, the CLI or the broker refetches), so the
//! tombstone has to reach it through the index alone. One test re-runs this
//! test binary as that publisher, over a blob this process tombstoned.
//!
//! One test is a control, green before the fix: a purge whose unlink succeeds
//! leaves nothing to adopt, so the refetch links a fresh copy, and the
//! assertions the other tests fail on hold there.

use std::process::{Command, Stdio};

use super::*;

const TARGET: &str = "file://corrupt-adopt/target";

/// A second target naming the same blob as [`TARGET`].
const SHARED: &str = "file://corrupt-adopt/shared";

/// What every fetch of the object returns.
const BODY: &[u8] = b"the bytes every fetch of the object returns";

/// A `verified_at` far older than any stamp a put could write.
const VERIFIED_LONG_AGO: i64 = 1;

/// How a blob is damaged so that reading it quarantines it.
#[derive(Clone, Copy, Debug)]
enum Damage {
    /// Half the bytes: the size check alone sees it.
    Truncated,
    /// Same length, different bytes: only `verify_checksums_on_read` sees it.
    SameLength,
}

impl Damage {
    fn bytes(self) -> Vec<u8> {
        let damaged = match self {
            Self::Truncated => BODY[..BODY.len() / 2].to_vec(),
            Self::SameLength => BODY.iter().rev().copied().collect(),
        };
        assert_ne!(damaged, BODY);
        damaged
    }
}

/// How the caller refetches [`BODY`] into [`TARGET`].
#[derive(Clone, Copy, Debug)]
enum Refetch {
    Put,
    PutPathAndLease,
    StreamingPut,
}

/// What a refetch handed its caller.
struct Refetched {
    entry: ByteCacheEntry,
    /// Held while the caller reads the path, when the route mints one.
    _lease: Option<Lease>,
}

fn config(root: &Path) -> CacheConfig {
    CacheConfig {
        cache_root: root.join("cache"),
    }
}

/// A cache whose reads see `damage`: same-length damage needs the hash check.
fn open_cache(root: &Path, damage: Damage) -> Arc<Cache> {
    let cache = Cache::open_with_options(
        config(root),
        CacheOptions {
            verify_checksums_on_read: matches!(damage, Damage::SameLength),
            ..CacheOptions::default()
        },
    )
    .unwrap();
    Arc::new(cache)
}

/// The CAS key `target`'s `entries` row names, if it has one.
fn row_key(cache: &Cache, target: &str) -> Option<String> {
    cache.entry(target).unwrap().map(|entry| entry.cas_key)
}

/// `cache_entries.verified_at` for `cas_key`.
fn verified_at(cache: &Cache, cas_key: &str) -> i64 {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT verified_at FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
}

/// Refetch [`BODY`] into [`TARGET`] the way `route` does.
fn refetch(cache: &Arc<Cache>, root: &Path, route: Refetch) -> Refetched {
    match route {
        Refetch::Put => Refetched {
            entry: cache.put(TARGET, BODY).expect("the refetching put"),
            _lease: None,
        },
        Refetch::PutPathAndLease => {
            let source = root.join("refetched-body.bin");
            fs::write(&source, BODY).unwrap();
            let put = cache
                .put_path_and_lease(TARGET, &source)
                .expect("the refetching put_path_and_lease");
            assert!(put.lease.is_some(), "setup: the refetch leases its blob");
            Refetched {
                entry: put.entry,
                _lease: put.lease,
            }
        }
        Refetch::StreamingPut => {
            let mut fill = cache
                .begin_streaming_put(TARGET, None)
                .expect("begin the refetching streaming put");
            fill.write_chunk(BODY).unwrap();
            Refetched {
                entry: fill.commit().expect("commit the refetching streaming put"),
                _lease: None,
            }
        }
    }
}

/// The refetching caller must get [`BODY`] at the path it was handed, and the
/// read after it must hit rather than find the blob corrupt again.
fn assert_refetch_serves_the_good_body(cache: &Cache, refetched: &Refetched, case: &str) {
    let entry = &refetched.entry;
    assert_eq!(
        entry.cas_key,
        sha256_hex(BODY),
        "setup: the refetch publishes the same content"
    );
    let on_disk = fs::read(&entry.path).expect("the refetched path names a file");
    assert_eq!(
        sha256_hex(&on_disk),
        entry.cas_key,
        "{case}: the refetch adopted the corrupt file left at its CAS path and handed \
         its caller a path to {} bytes that do not hash to the key; a publish that \
         meets a tombstoned or wrong-size file must replace it, never adopt it",
        on_disk.len()
    );
    assert_eq!(
        cache.get(TARGET).unwrap().as_deref(),
        Some(BODY),
        "{case}: the read after the refetch found the blob corrupt again, so the \
         quarantine and the refetch loop"
    );
}

/// Damage [`TARGET`]'s blob and read it with its unlink refused, so the purge
/// drops the row and leaves the file, for longer than the purge's deferred
/// reclaim is retried: the file is still there when the refetch comes.
/// Returns the damaged entry.
fn purge_that_cannot_unlink(cache: &Cache, damage: Damage) -> ByteCacheEntry {
    let old = cache.put(TARGET, BODY).unwrap();
    damage_cas_blob(&old.path, &damage.bytes());
    {
        let _refused = refuse_cas_unlink(&old.path);
        assert!(
            !matches!(cache.get_entry(TARGET), Ok(Some(_))),
            "setup: reading the damaged blob is not a hit"
        );
    }
    cache.abandon_deferred_reclaims();
    assert!(old.path.exists(), "setup: the refused unlink left the file");
    assert_eq!(
        row_key(cache, TARGET),
        None,
        "setup: the purge dropped the target's row, so the caller refetches"
    );
    old
}

fn refetch_after_a_purge_that_cannot_unlink(damage: Damage, route: Refetch) {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), damage);
    purge_that_cannot_unlink(&cache, damage);

    let refetched = refetch(&cache, temp.path(), route);
    assert_refetch_serves_the_good_body(
        &cache,
        &refetched,
        &format!("{damage:?} blob, purge unlink failed, refetch by {route:?}"),
    );
}

#[test]
fn put_after_a_purge_that_could_not_unlink_replaces_the_truncated_blob() {
    refetch_after_a_purge_that_cannot_unlink(Damage::Truncated, Refetch::Put);
}

#[test]
fn put_path_and_lease_after_a_purge_that_could_not_unlink_replaces_the_truncated_blob() {
    refetch_after_a_purge_that_cannot_unlink(Damage::Truncated, Refetch::PutPathAndLease);
}

#[test]
fn streaming_put_after_a_purge_that_could_not_unlink_replaces_the_truncated_blob() {
    refetch_after_a_purge_that_cannot_unlink(Damage::Truncated, Refetch::StreamingPut);
}

#[test]
fn put_after_a_purge_that_could_not_unlink_replaces_a_same_length_corrupt_blob() {
    // The corrupt file's size matches the staged copy's, so only the
    // tombstone the failed purge wrote can tell the publish not to adopt it.
    refetch_after_a_purge_that_cannot_unlink(Damage::SameLength, Refetch::Put);
}

#[test]
fn put_path_and_lease_after_a_purge_that_could_not_unlink_replaces_a_same_length_corrupt_blob() {
    refetch_after_a_purge_that_cannot_unlink(Damage::SameLength, Refetch::PutPathAndLease);
}

/// Damage the blob [`TARGET`] and [`SHARED`] share, and `lookup` [`TARGET`].
/// The lookup holds its own lease while it reads, so its purge finds the blob
/// pinned and leaves the file; releasing that lease reclaims nothing, since
/// [`SHARED`] still names the blob.
fn refetch_after_a_lookup_found_a_shared_blob_corrupt(damage: Damage, route: Refetch) {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), damage);
    let old = cache.put(TARGET, BODY).unwrap();
    assert_eq!(cache.put(SHARED, BODY).unwrap().cas_key, old.cas_key);
    damage_cas_blob(&old.path, &damage.bytes());

    assert!(
        cache.lookup(TARGET).unwrap().is_none(),
        "setup: the lookup that found its blob damaged is a miss"
    );
    assert!(
        old.path.exists(),
        "setup: the lookup's own lease kept its purge from unlinking the blob"
    );
    assert_eq!(
        row_key(&cache, TARGET),
        None,
        "setup: the purge dropped the target's row, so the caller refetches"
    );
    assert_eq!(
        row_key(&cache, SHARED),
        Some(old.cas_key),
        "setup: the other target still names the corrupt blob"
    );

    let refetched = refetch(&cache, temp.path(), route);
    let case = format!("{damage:?} blob pinned by the lookup's own lease, refetch by {route:?}");
    assert_refetch_serves_the_good_body(&cache, &refetched, &case);
    assert_eq!(
        cache.get(SHARED).unwrap().as_deref(),
        Some(BODY),
        "{case}: the replaced blob also serves the other target that names it"
    );
}

#[test]
fn put_after_a_lookup_left_its_truncated_shared_blob_replaces_it() {
    refetch_after_a_lookup_found_a_shared_blob_corrupt(Damage::Truncated, Refetch::Put);
}

#[test]
fn put_path_and_lease_after_a_lookup_left_its_same_length_corrupt_shared_blob_replaces_it() {
    // Same length: the tombstone the pinned purge wrote is the only signal.
    refetch_after_a_lookup_found_a_shared_blob_corrupt(
        Damage::SameLength,
        Refetch::PutPathAndLease,
    );
}

#[test]
fn put_replaces_a_truncated_file_at_the_cas_path_that_has_no_rows() {
    // No purge ever saw this file, so there is no tombstone: an older release
    // or a cache started cold over this root left it. Its size differs
    // from the staged copy's, and that alone must stop the publish adopting it.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let cas_key = sha256_hex(BODY);
    let path = cas_path(&config(temp.path()).store_dir(), &cas_key).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, Damage::Truncated.bytes()).unwrap();

    let entry = cache.put(TARGET, BODY).unwrap();
    assert_eq!(entry.cas_key, cas_key);
    assert_eq!(
        fs::metadata(&entry.path).unwrap().len(),
        BODY.len() as u64,
        "the put adopted a truncated file it found at its CAS path instead of \
         replacing it, although its size differs from the staged copy's"
    );
    assert_eq!(
        fs::read(&entry.path).unwrap(),
        BODY,
        "the replaced CAS file holds the staged bytes"
    );
    assert_eq!(cache.get(TARGET).unwrap().as_deref(), Some(BODY));
}

#[test]
fn adopting_an_existing_blob_does_not_mark_it_verified() {
    // The second put finds the first one's file and adopts it without reading
    // a byte of it, so it has verified nothing.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let first = cache.put(TARGET, BODY).unwrap();
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE cache_entries SET verified_at = ?2 WHERE cas_key = ?1",
            params![first.cas_key, VERIFIED_LONG_AGO],
        )
        .unwrap();

    let adopted = cache.put(SHARED, BODY).unwrap();
    assert_eq!(adopted.cas_key, first.cas_key, "setup: the put adopts");
    assert_eq!(
        verified_at(&cache, &first.cas_key),
        VERIFIED_LONG_AGO,
        "a put that adopted an existing blob stamped verified_at with the current \
         time on bytes it never checked"
    );
}

#[test]
fn put_after_a_purge_that_unlinked_links_a_fresh_copy() {
    // Control: with the unlink allowed the purge removes the corrupt file, so
    // the refetch's link creates the CAS file rather than meeting one, and the
    // assertions the other tests fail on hold.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let old = cache.put(TARGET, BODY).unwrap();
    damage_cas_blob(&old.path, &Damage::Truncated.bytes());
    assert_eq!(cache.get(TARGET).unwrap(), None);
    assert!(
        !old.path.exists(),
        "setup: the purge removed the corrupt file"
    );

    let refetched = refetch(&cache, temp.path(), Refetch::Put);
    assert_refetch_serves_the_good_body(&cache, &refetched, "control: the purge unlinked");
}

/// Whether `cas_key` has a row in `cas_tombstones`.
fn tombstoned(cache: &Cache, cas_key: &str) -> bool {
    cache
        .conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cas_tombstones WHERE cas_key = ?1)",
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
}

/// The cross-process test. With [`PUBLISHER_ROOT_ENV`] set it plays the
/// publisher process instead.
const PUBLISHER_TEST: &str = "a_publisher_in_another_process_replaces_a_blob_this_one_tombstoned";

/// The temp root the publisher process opens its cache under.
const PUBLISHER_ROOT_ENV: &str = "OVSTORAGE_CACHE_TEST_TOMBSTONE_PUBLISHER_ROOT";

/// The file under that root the publisher process reports its put in.
const PUBLISHER_REPORT: &str = "publisher-report";

/// Bound on the publisher process exiting. It starts this test binary afresh
/// and opens a cache before it publishes, which a loaded machine can make
/// slow.
const PUBLISHER_WAIT: Duration = Duration::from_secs(60);

/// The publisher process's side of [`PUBLISHER_TEST`]: open a cache over the
/// roots under `root`, refetch [`BODY`] into [`TARGET`], and report whether
/// the path the put handed back holds bytes that hash to its key.
fn publisher_process_role(root: &Path) {
    let cache = Cache::open(config(root)).expect("the publisher process opens the cache");
    let report = match cache.put(TARGET, BODY) {
        Ok(entry) => match fs::read(&entry.path) {
            Ok(bytes) if sha256_hex(&bytes) == entry.cas_key => "published".to_owned(),
            Ok(bytes) => format!(
                "handed a path to {} bytes that do not hash to the key",
                bytes.len()
            ),
            Err(error) => format!("handed a path it cannot read: {error}"),
        },
        Err(error) => format!("failed: {error}"),
    };
    fs::write(root.join(PUBLISHER_REPORT), report).expect("the publisher process reports");
}

/// Run this test binary as the publisher process over `root`, wait for it to
/// exit, and return its report.
fn run_publisher_process(root: &Path) -> String {
    let module = module_path!().split_once("::").unwrap().1;
    let mut child = Command::new(std::env::current_exe().expect("current test binary"))
        .args([
            &format!("{module}::{PUBLISHER_TEST}"),
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PUBLISHER_ROOT_ENV, root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn the publisher process");
    // Polled rather than waited on, so a publisher that never exits is
    // killed instead of outliving the test.
    let deadline = Instant::now() + PUBLISHER_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the publisher process") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the publisher process did not exit within {PUBLISHER_WAIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "the publisher process failed: {status}");
    // No report: the child ran no test, so check that PUBLISHER_TEST still
    // names this test.
    fs::read_to_string(root.join(PUBLISHER_REPORT))
        .expect("the publisher process must report what its put returned")
}

#[test]
fn a_publisher_in_another_process_replaces_a_blob_this_one_tombstoned() {
    // A lookup here finds the blob two targets share corrupt with its length
    // intact, and its own lease keeps its purge from unlinking it, so the
    // file stays, tombstoned. Only the tombstone tells it apart from a good
    // copy, and the publisher is another process, with nothing of this one's
    // but the index and the files. It must replace the file, not adopt it,
    // and the tombstone must go with the file it marked.
    //
    // The other target keeps the blob named: a blob only `cache_entries`
    // still tracks is reclaimed by the recovery the publisher's open runs,
    // and its publish would then link a fresh copy, never meeting the file.
    if let Some(root) = std::env::var_os(PUBLISHER_ROOT_ENV) {
        publisher_process_role(Path::new(&root));
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let old = cache.put(TARGET, BODY).unwrap();
    cache.put(SHARED, BODY).unwrap();
    damage_cas_blob(&old.path, &Damage::SameLength.bytes());
    assert!(cache.lookup(TARGET).unwrap().is_none());
    assert!(
        old.path.exists() && tombstoned(&cache, &old.cas_key),
        "setup: the pinned purge left the file and tombstoned it"
    );
    assert_eq!(
        row_key(&cache, SHARED),
        Some(old.cas_key.clone()),
        "setup: the other target still names the corrupt blob"
    );

    let report = run_publisher_process(temp.path());
    assert_eq!(
        report, "published",
        "a publisher in another process must replace the corrupt file this one \
         tombstoned, never adopt it"
    );
    assert_eq!(
        fs::read(&old.path).unwrap(),
        BODY,
        "the other process's replace must leave the good bytes at the CAS path"
    );
    assert!(
        !tombstoned(&cache, &old.cas_key),
        "the other process's replace must lift the tombstone"
    );
    for target in [TARGET, SHARED] {
        assert_eq!(
            cache.get(target).unwrap().as_deref(),
            Some(BODY),
            "this process must read the replacement through {target}"
        );
    }
}

#[test]
fn a_refused_replace_fails_the_put_and_leaves_the_corrupt_file_and_its_tombstone() {
    // The publish has judged the file at its CAS path bad, so when it cannot
    // replace it the only safe outcome is to fail: the caller serves the
    // object uncached. Adopting instead would hand it the corrupt bytes.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let old = purge_that_cannot_unlink(&cache, Damage::SameLength);
    assert!(
        tombstoned(&cache, &old.cas_key),
        "setup: the purge that left the file tombstoned it"
    );

    {
        let _refused = refuse_cas_replace(&old.path);
        assert!(
            cache.put(TARGET, BODY).is_err(),
            "a put that could not replace a tombstoned file must fail, not adopt it"
        );
    }
    assert_eq!(
        row_key(&cache, TARGET),
        None,
        "the failed put must write no row naming the corrupt blob"
    );
    assert_eq!(
        fs::read(&old.path).unwrap(),
        Damage::SameLength.bytes(),
        "the failed replace must leave the corrupt file as it was"
    );
    assert!(
        tombstoned(&cache, &old.cas_key),
        "the failed put must keep the tombstone, so the next publish replaces"
    );

    // Once the replace is allowed and the failure's cooldown is over, the
    // next refetch does replace the file.
    end_replace_cooldown(&cache, &old.cas_key);
    let refetched = refetch(&cache, temp.path(), Refetch::Put);
    assert_refetch_serves_the_good_body(&cache, &refetched, "after a refused replace");
    assert!(
        !tombstoned(&cache, &old.cas_key),
        "the replace lifts the tombstone"
    );
}

#[test]
fn a_lookup_of_another_target_naming_a_tombstoned_blob_misses() {
    // The purge left the shared blob in place because the first lookup's own
    // lease held it. A lookup through the other target must not lease and
    // serve that file: it misses, so its caller refetches too.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let old = cache.put(TARGET, BODY).unwrap();
    cache.put(SHARED, BODY).unwrap();
    damage_cas_blob(&old.path, &Damage::SameLength.bytes());
    assert!(cache.lookup(TARGET).unwrap().is_none());
    assert!(
        old.path.exists() && tombstoned(&cache, &old.cas_key),
        "setup: the pinned purge left the file and tombstoned it"
    );

    assert!(
        cache.lookup(SHARED).unwrap().is_none(),
        "a lookup leased and served a blob a purge had already found corrupt"
    );
    assert!(
        cache.lease(&old.cas_key).unwrap().is_none(),
        "a tombstoned blob must not be leased"
    );
    assert_eq!(
        row_key(&cache, SHARED),
        Some(old.cas_key),
        "the miss leaves the other target's row for its refetch to repoint"
    );
}

/// End the cooldown a failed replace started on `cas_key`, as if
/// [`REPLACE_COOLDOWN`] had passed since it failed.
fn end_replace_cooldown(cache: &Cache, cas_key: &str) {
    let long_ago = unix_ms() - REPLACE_COOLDOWN.as_millis() as i64 - 1;
    let ended = cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE cas_tombstones SET replace_failed_unix_ms = ?2 \
             WHERE cas_key = ?1 AND replace_failed_unix_ms IS NOT NULL",
            params![cas_key, long_ago],
        )
        .unwrap();
    assert_eq!(
        ended, 1,
        "setup: a failed replace of {cas_key} is cooling down"
    );
}

#[test]
fn a_publish_within_a_failed_replaces_cooldown_fails_without_trying_the_replace() {
    // On Windows a publish whose replace meets another handle's hold on the
    // corrupt file waits up to HELD_FILE_WAIT for it; a host that keeps the
    // file open for its whole session holds it past every wait. The key stays
    // tombstoned, so every read of a target naming it misses and refetches,
    // and each refetch's publish would wait again before serving its caller.
    // So a failed replace starts a cooldown on the key, and until it ends
    // publishes of the key fail at once.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let old = purge_that_cannot_unlink(&cache, Damage::SameLength);
    assert!(
        tombstoned(&cache, &old.cas_key),
        "setup: the purge that left the file tombstoned it"
    );

    let refused = refuse_cas_replace(&old.path);
    // Setup: the first put tried the replace.
    let put = cache.put(TARGET, BODY);
    assert_seam_fired_times(
        refused.attempts(),
        1,
        "CAS replace refusal",
        "put(TARGET)",
        &put,
    );
    put.expect_err("setup: a put that cannot replace the tombstoned file fails");

    // Another target with the same content publishes the same key.
    for target in [TARGET, SHARED] {
        cache
            .put(target, BODY)
            .expect_err("a publish of the key within the cooldown must fail, not adopt");
    }
    assert_eq!(
        refused.attempts(),
        1,
        "a publish of the key within the cooldown of a failed replace tried the \
         replace again; on Windows each try can wait the whole held-file wait, \
         once per refetch of the content"
    );
    assert_eq!(
        fs::read(&old.path).unwrap(),
        Damage::SameLength.bytes(),
        "the publishes that failed fast must leave the file as it was"
    );
    assert!(tombstoned(&cache, &old.cas_key), "the key stays tombstoned");

    // Once the cooldown is over, one publish tries the replace again, and its
    // failure starts the next cooldown.
    end_replace_cooldown(&cache, &old.cas_key);
    cache
        .put(TARGET, BODY)
        .expect_err("the replace is still refused");
    assert_eq!(
        refused.attempts(),
        2,
        "the first publish after the cooldown must try the replace again"
    );
    cache
        .put(TARGET, BODY)
        .expect_err("that failure starts a new cooldown");
    assert_eq!(refused.attempts(), 2);

    drop(refused);
    end_replace_cooldown(&cache, &old.cas_key);
    let refetched = refetch(&cache, temp.path(), Refetch::Put);
    assert_refetch_serves_the_good_body(&cache, &refetched, "after the cooldown");
    assert!(
        !tombstoned(&cache, &old.cas_key),
        "the replace lifts the tombstone, and its cooldown with it"
    );
}

#[test]
fn a_failed_replace_of_a_wrong_size_file_no_purge_saw_cools_down_too() {
    // The file has no tombstone, only the wrong size, so the failed replace is
    // what has to record the key: otherwise nothing would tell the next
    // publish to back off.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let cas_key = sha256_hex(BODY);
    let path = cas_path(&config(temp.path()).store_dir(), &cas_key).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, Damage::Truncated.bytes()).unwrap();
    assert!(
        !tombstoned(&cache, &cas_key),
        "setup: no purge saw the file"
    );

    let refused = refuse_cas_replace(&path);
    // Setup: the first put tried the replace.
    let put = cache.put(TARGET, BODY);
    assert_seam_fired_times(
        refused.attempts(),
        1,
        "CAS replace refusal",
        "put(TARGET)",
        &put,
    );
    put.expect_err("setup: a put that cannot replace the wrong-size file fails");
    cache
        .put(TARGET, BODY)
        .expect_err("a publish of the key within the cooldown must fail, not adopt");
    assert_eq!(
        refused.attempts(),
        1,
        "a publish within the cooldown of a failed replace of a wrong-size file \
         tried the replace again"
    );
    assert!(
        tombstoned(&cache, &cas_key),
        "the failed replace tombstones the file it judged bad and left in place"
    );
    assert_eq!(row_key(&cache, TARGET), None, "no row names the file");

    drop(refused);
    end_replace_cooldown(&cache, &cas_key);
    let entry = cache
        .put(TARGET, BODY)
        .expect("the replace succeeds once allowed");
    assert_eq!(fs::read(&entry.path).unwrap(), BODY);
    assert!(
        !tombstoned(&cache, &cas_key),
        "the replace lifts the tombstone"
    );
}

#[test]
fn the_replace_cooldown_lasts_its_length_and_ends_when_the_clock_is_set_back() {
    let failed = 1_000_000;
    let cooldown = REPLACE_COOLDOWN.as_millis() as i64;
    assert!(within_replace_cooldown(failed, failed));
    assert!(within_replace_cooldown(failed, failed + cooldown - 1));
    assert!(!within_replace_cooldown(failed, failed + cooldown));
    assert!(
        !within_replace_cooldown(failed, failed - 1),
        "a failure stamped after now, by a clock since set back, must not hold \
         the key back until the clock catches up"
    );
}

/// Another target, whose put needs the write lock while [`TARGET`]'s
/// publication waits out a hold.
const SIBLING: &str = "file://corrupt-adopt/sibling";

#[test]
fn a_put_whose_replace_meets_a_hold_waits_it_out_off_the_write_lock() {
    // On Windows a scanner holds a freshly written file without delete
    // sharing, sometimes for longer than any wait the write lock can afford.
    // The publication waits for it with the lock released, so a sibling
    // writes meanwhile, and its put succeeds once the hold ends.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let old = purge_that_cannot_unlink(&cache, Damage::Truncated);

    let held = hold_cas_replace(&old.path);
    let sibling = {
        let cache = Arc::clone(&cache);
        std::thread::spawn(move || {
            // Let the publication meet the hold before the sibling writes.
            wait_for_event("the publication meeting the hold", || held.attempts() > 0);
            // The hold ends only once the sibling's put returns. A
            // publication that kept the write lock while it waited would keep
            // the sibling out until the sibling's busy timeout failed its put,
            // which no stall can cause on its own.
            let put = cache.put(SIBLING, b"the sibling's bytes");
            let attempts = held.attempts();
            drop(held);
            (put, attempts)
        })
    };
    let refetched = refetch(&cache, temp.path(), Refetch::Put);
    let (sibling_put, attempts_during_hold) =
        join_reporting(sibling, "sibling", "refetch(Put)", &refetched.entry);

    // Setup: the publication met the hold.
    seam_fired(
        (attempts_during_hold >= 1).then_some(attempts_during_hold),
        "CAS replace hold",
        "refetch(Put)",
        &refetched.entry,
    );
    sibling_put.expect(
        "a sibling's put during the wait must succeed: the publication must not \
         hold the write lock while it waits for a hold to end",
    );
    assert_refetch_serves_the_good_body(&cache, &refetched, "replace after a hold ended");
    assert!(
        !tombstoned(&cache, &old.cas_key),
        "the replace lifts the tombstone"
    );
}

#[test]
fn a_put_whose_replace_stays_held_fails_naming_the_file_and_cools_the_key_down() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let old = purge_that_cannot_unlink(&cache, Damage::Truncated);
    let wait = Duration::from_millis(200);
    cache.set_held_file_wait(wait);

    let held = hold_cas_replace(&old.path);
    let started = Instant::now();
    let put = cache.put(TARGET, BODY);
    let elapsed = started.elapsed();
    seam_fired(
        (held.attempts() >= 1).then_some(()),
        "CAS replace hold",
        "put(TARGET)",
        &put,
    );
    let error = put.expect_err("a hold that outlasts the wait must fail the put");

    assert_eq!(
        error.code(),
        ErrorCode::Transient,
        "a hold is transient: {error:?}"
    );
    let path = old.path.display().to_string();
    assert!(
        error.message().contains(&path) && error.message().contains("replace"),
        "the error must name the operation and the held file {path}: {error:?}"
    );
    assert!(
        elapsed >= wait,
        "the publication must wait out its whole held-file wait: {elapsed:?}"
    );
    assert!(
        held.attempts() > 1,
        "the publication must try the replace again during the wait, tried {}",
        held.attempts()
    );
    assert_eq!(
        fs::read(&old.path).unwrap(),
        Damage::Truncated.bytes(),
        "a failed replace leaves the file as it was"
    );

    let attempts = held.attempts();
    cache
        .put(TARGET, BODY)
        .expect_err("a publish within the cooldown fails at once");
    assert_eq!(
        held.attempts(),
        attempts,
        "a hold that outlasted the wait starts the key's cooldown, as a refused \
         replace does"
    );
}

/// The staged copies, publication markers, replacement names and files set
/// aside that a publication left in `cache`'s staging dir.
fn staged_leftovers(cache: &Cache) -> Vec<String> {
    fs::read_dir(&cache.staging_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.ends_with(".tmp")
                || name.ends_with(PUBLICATION_MARKER_SUFFIX)
                || name.ends_with(&format!(".{CAS_REPLACEMENT_EXTENSION}"))
                || name.ends_with(&format!(".{}", replace_aside::CAS_SET_ASIDE_EXTENSION))
        })
        .collect()
}

#[test]
fn a_put_denied_the_rename_over_the_corrupt_file_sets_it_aside_and_publishes_in_one_try() {
    // The denial lasts as long as the section does, so a publication that
    // waited it out would fail; the old file can be moved the whole time.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::SameLength);
    let old = purge_that_cannot_unlink(&cache, Damage::SameLength);

    let denied = deny_cas_rename_over(&old.path);
    let put = cache.put(TARGET, BODY);
    let denials = seam_fired(
        Some(denied.denials()).filter(|denials| *denials >= 1),
        "CAS rename-over denial",
        "put(TARGET)",
        &put,
    );
    // On Windows a scanner's hold can refuse the move aside, and the
    // publication then waits it out and meets the denial again.
    #[cfg(not(windows))]
    assert_eq!(denials, 1, "the set-aside needs one try: {put:?}");
    #[cfg(windows)]
    let _ = denials;
    let refetched = Refetched {
        entry: put.expect("a put denied only the rename over must set the old file aside"),
        _lease: None,
    };

    assert_refetch_serves_the_good_body(&cache, &refetched, "rename over denied");
    assert!(
        !tombstoned(&cache, &old.cas_key),
        "the replace lifts the tombstone"
    );
    // Elsewhere a scanner can hold the file just set aside for a moment.
    #[cfg(unix)]
    assert_eq!(
        staged_leftovers(&cache),
        Vec::<String>::new(),
        "nothing uses the old file, so the publication must leave nothing staged"
    );
}

/// Where the sibling's busy handler reports that it waits for the write
/// lock, while the one test that listens runs.
static SIBLING_WAITS: Mutex<Option<std::sync::mpsc::Sender<()>>> = Mutex::new(None);

/// Busy handler that reports each wait for the write lock to
/// [`SIBLING_WAITS`], then backs off and retries for about as long as the
/// `busy_timeout` it replaces. The pause is that backoff: the report is the
/// signal.
fn report_sibling_waiting(attempts: i32) -> bool {
    if let Ok(listener) = SIBLING_WAITS.lock()
        && let Some(waiting) = listener.as_ref()
    {
        let _ = waiting.send(());
    }
    std::thread::sleep(Duration::from_millis(1));
    attempts < 5_000
}

/// [`TARGET`] published by `cache` and its blob then truncated, with no read
/// since: the row still names the key, and only the file's size condemns it,
/// so the next put of [`BODY`] replaces the file under that row.
fn truncated_blob_under_its_row(cache: &Cache) -> ByteCacheEntry {
    let old = cache.put(TARGET, BODY).unwrap();
    damage_cas_blob(&old.path, &Damage::Truncated.bytes());
    old
}

#[test]
fn a_sibling_recovery_inside_a_set_aside_keeps_the_republished_row_and_file() {
    // Between the move aside and the link the CAS path is empty under a row
    // that names the key. A sibling's recovery that looks then must not drop
    // that row once the publisher commits: with no row left, its orphan pass
    // would unlink the file the put has just handed its caller.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let sibling = open_cache(temp.path(), Damage::Truncated);
    let old = truncated_blob_under_its_row(&cache);

    let (waiting_tx, waiting) = std::sync::mpsc::channel();
    *SIBLING_WAITS.lock().unwrap() = Some(waiting_tx);
    sibling
        .conn()
        .unwrap()
        .busy_handler(Some(report_sibling_waiting))
        .unwrap();
    let waiting = Mutex::new(waiting);
    let recovery = Arc::new(Mutex::new(None));
    let looked = Arc::new(AtomicUsize::new(0));
    let denied = {
        let (recovery, looked) = (Arc::clone(&recovery), Arc::clone(&looked));
        deny_cas_rename_over_pausing(&old.path, move || {
            // The publisher holds the write lock here. Recovery finds the
            // file missing without it and then waits for it, which is the
            // report; only then does the publisher link and commit.
            let mut recovery = recovery.lock().unwrap();
            // Once: a publication a hold sent round again visits twice.
            if recovery.is_some() {
                return;
            }
            let sibling = Arc::clone(&sibling);
            *recovery = Some(std::thread::spawn(move || sibling.recover()));
            if waiting
                .lock()
                .unwrap()
                .recv_timeout(TEST_EVENT_BOUND)
                .is_ok()
            {
                looked.fetch_add(1, Ordering::SeqCst);
            }
        })
    };

    let put = cache.put(TARGET, BODY);
    *SIBLING_WAITS.lock().unwrap() = None;
    let recovery = seam_fired(
        recovery.lock().unwrap().take(),
        "set-aside window",
        "put(TARGET)",
        &put,
    );
    let outcome = join_reporting(recovery, "sibling recovery", "put(TARGET)", &put);
    drop(denied);

    assert_eq!(
        looked.load(Ordering::SeqCst),
        1,
        "setup: the sibling's recovery must reach its wait for the write lock while \
         the CAS path is empty; put(TARGET) returned {put:?}, recovery {outcome:?}"
    );
    let entry = put.expect("the put must set the old file aside and publish");
    let outcome = outcome.expect("the sibling's recovery");
    assert_eq!(
        outcome.missing_cas_removed, 0,
        "recovery dropped a row for a file that was only being replaced"
    );
    assert_eq!(
        row_key(&cache, TARGET),
        Some(entry.cas_key.clone()),
        "the row the put republished must survive the sibling's recovery"
    );
    assert_eq!(
        fs::read(&entry.path).expect("the file the put handed its caller"),
        BODY,
        "the sibling's recovery must not unlink the file the put has just published"
    );
    assert_eq!(cache.get(TARGET).unwrap().as_deref(), Some(BODY));
}

#[test]
fn a_sibling_read_inside_a_set_aside_misses_and_keeps_the_republished_row() {
    // The reader finds the file missing in the window. That is a miss, and
    // it must not then drop the row the publisher is about to commit.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let sibling = open_cache(temp.path(), Damage::Truncated);
    let old = truncated_blob_under_its_row(&cache);

    let (missing_tx, missing) = std::sync::mpsc::channel();
    let missing_tx = Mutex::new(missing_tx);
    sibling.set_orphan_drop_seam(Arc::new(move |_target: &str| {
        let _ = missing_tx.lock().unwrap().send(());
    }));
    let missing = Mutex::new(missing);
    let read = Arc::new(Mutex::new(None));
    let looked = Arc::new(AtomicUsize::new(0));
    let denied = {
        let (read, looked) = (Arc::clone(&read), Arc::clone(&looked));
        deny_cas_rename_over_pausing(&old.path, move || {
            // The reader reports once it has found the file missing and is
            // about to drop its row; only then does the publisher go on.
            let mut read = read.lock().unwrap();
            // Once: a publication a hold sent round again visits twice.
            if read.is_some() {
                return;
            }
            let sibling = Arc::clone(&sibling);
            *read = Some(std::thread::spawn(move || sibling.get(TARGET)));
            if missing
                .lock()
                .unwrap()
                .recv_timeout(TEST_EVENT_BOUND)
                .is_ok()
            {
                looked.fetch_add(1, Ordering::SeqCst);
            }
        })
    };

    let put = cache.put(TARGET, BODY);
    let read = seam_fired(
        read.lock().unwrap().take(),
        "set-aside window",
        "put(TARGET)",
        &put,
    );
    let read = join_reporting(read, "sibling read", "put(TARGET)", &put);
    drop(denied);

    assert_eq!(
        looked.load(Ordering::SeqCst),
        1,
        "setup: the sibling's read must find the file missing while the CAS path is \
         empty; put(TARGET) returned {put:?}, the read {read:?}"
    );
    let entry = put.expect("the put must set the old file aside and publish");
    assert_eq!(
        read.expect("the sibling's read"),
        None,
        "a read that finds no file at the CAS path is a miss"
    );
    assert_eq!(
        row_key(&cache, TARGET),
        Some(entry.cas_key),
        "the row the put republished must survive the read that met the empty path"
    );
    assert_eq!(cache.get(TARGET).unwrap().as_deref(), Some(BODY));
}

#[test]
fn a_row_is_dropped_only_for_a_file_the_locked_lookup_finds_missing() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let entry = cache.put(TARGET, BODY).unwrap();

    // A name no file system looks up: the lookup fails without saying
    // whether a file is there.
    let inconclusive = Path::new("no\0lookup");
    assert!(
        inconclusive.try_exists().is_err(),
        "setup: the lookup must fail, not report a missing file"
    );
    let dropped =
        drop_row_of_missing_blob(&cache.conn().unwrap(), TARGET, &entry.cas_key, inconclusive)
            .unwrap();
    assert_eq!(dropped, 0, "an inconclusive lookup must keep the row");
    assert_eq!(row_key(&cache, TARGET), Some(entry.cas_key.clone()));

    let missing = temp.path().join("missing");
    let dropped =
        drop_row_of_missing_blob(&cache.conn().unwrap(), TARGET, &entry.cas_key, &missing).unwrap();
    assert_eq!(dropped, 1, "a file that is really gone drops its row");
    assert_eq!(row_key(&cache, TARGET), None);
}

#[test]
fn a_put_whose_staged_copy_is_held_waits_it_out_off_the_write_lock() {
    // A scanner holds the staged copy the put has just written, so its
    // rename to the publication marker fails until the hold ends.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let attempts = cache.hold_staged_renames(TARGET);
    let sibling = {
        let cache = Arc::clone(&cache);
        let attempts = Arc::clone(&attempts);
        std::thread::spawn(move || {
            wait_for_event("the publication meeting the held rename", || {
                attempts.load(Ordering::SeqCst) > 0
            });
            // As above: the hold ends only once the sibling's put returns.
            let put = cache.put(SIBLING, b"the sibling's bytes");
            cache.release_staged_renames();
            put
        })
    };
    let put = cache.put(TARGET, BODY);
    let sibling_put = join_reporting(sibling, "sibling", "put(TARGET)", &put);

    // Setup: the publication met the hold.
    seam_fired(
        (attempts.load(Ordering::SeqCst) >= 1).then_some(()),
        "staged rename hold",
        "put(TARGET)",
        &put,
    );
    let entry = put.expect("the put must succeed once the hold on its staged copy ends");
    sibling_put.expect(
        "a sibling's put during the wait must succeed: the publication must not \
         hold the write lock while it waits for a hold to end",
    );
    assert_eq!(fs::read(&entry.path).unwrap(), BODY);
    assert_eq!(cache.get(TARGET).unwrap().as_deref(), Some(BODY));
    assert_eq!(
        staged_leftovers(&cache),
        Vec::<String>::new(),
        "the publication must leave nothing staged"
    );
}

#[test]
fn a_put_whose_staged_copy_stays_held_fails_naming_the_marker_and_leaves_nothing_staged() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let wait = Duration::from_millis(200);
    cache.set_held_file_wait(wait);
    let attempts = cache.hold_staged_renames(TARGET);

    let started = Instant::now();
    let put = cache.put(TARGET, BODY);
    let elapsed = started.elapsed();
    seam_fired(
        (attempts.load(Ordering::SeqCst) >= 1).then_some(()),
        "staged rename hold",
        "put(TARGET)",
        &put,
    );
    let error = put.expect_err("a hold that outlasts the wait must fail the put");

    assert_eq!(
        error.code(),
        ErrorCode::Transient,
        "a sharing violation is only ever a hold: {error:?}"
    );
    let staging = cache.staging_root.display().to_string();
    assert!(
        error.message().contains("move its staged copy to")
            && error.message().contains(&staging)
            && error.message().contains(PUBLICATION_MARKER_SUFFIX),
        "the error must name the operation and the marker under {staging}: {error:?}"
    );
    assert!(
        elapsed >= wait,
        "the publication must wait out its whole held-file wait: {elapsed:?}"
    );
    assert!(
        attempts.load(Ordering::SeqCst) > 1,
        "the publication must try the rename again during the wait"
    );
    assert_eq!(
        staged_leftovers(&cache),
        Vec::<String>::new(),
        "a failed publication must leave neither its staged copy nor a marker"
    );
    assert_eq!(row_key(&cache, TARGET), None, "nothing was published");

    cache.release_staged_renames();
    // Under the cache's own wait, so a scanner holding this put's fresh files
    // cannot fail it against the test's short one.
    cache.set_held_file_wait(HELD_FILE_WAIT);
    cache
        .put(TARGET, BODY)
        .expect("a put after the hold ends succeeds: the marker rename has no cooldown");
}

#[test]
fn a_replace_after_a_held_staged_copy_is_announced_once() {
    // The first try meets a hold on the staged copy and never reaches the
    // replace; a later try does, and the publication's one warning about the
    // replace must come from that try.
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), Damage::Truncated);
    let old = purge_that_cannot_unlink(&cache, Damage::Truncated);
    let attempts = cache.hold_staged_renames(TARGET);
    let held_replace = hold_cas_replace(&old.path);
    let releaser = {
        let cache = Arc::clone(&cache);
        let attempts = Arc::clone(&attempts);
        std::thread::spawn(move || {
            wait_for_event("the publication meeting the held rename", || {
                attempts.load(Ordering::SeqCst) > 0
            });
            cache.release_staged_renames();
            // Let a few tries meet the replace's hold too, then end it.
            wait_for_event("the publication retrying the held replace", || {
                held_replace.attempts() >= 3
            });
            drop(held_replace);
        })
    };

    let (put, events) = ovstorage_test_log::capture(|| cache.put(TARGET, BODY));
    join_reporting(releaser, "releaser", "put(TARGET)", &put);

    put.expect("the put must succeed once both holds end");
    let announced = events
        .iter()
        .filter(|event| {
            event
                .message()
                .is_some_and(|message| message.contains("replaces a CAS file it must not adopt"))
        })
        .count();
    assert_eq!(
        announced, 1,
        "a publication whose first hold was on its staged copy must announce its \
         replace exactly once"
    );
}
