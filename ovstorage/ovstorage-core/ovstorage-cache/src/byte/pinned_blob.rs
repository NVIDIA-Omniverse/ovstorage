// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A leased blob is a pinned delegate's file. `ovstorage.h` promises that
//! while a pinned delegate is held, ovstorage never unlinks, renames over,
//! truncates or writes the file at its path, so a reader may map it.
//!
//! Eviction, reclaim and the purge already leave a leased blob alone. The
//! publish did not: when a refetch meets a file at the CAS path it must not
//! adopt (a tombstoned key, or a file whose size differs from the staged
//! copy's), it renamed its own copy over that path, leased or not. A mapping
//! of the old file kept its bytes on POSIX, but the path no longer named the
//! file the delegate was handed, and on Windows the rename fails outright
//! while the file is mapped.
//!
//! So a publish that would replace a leased file fails instead and leaves the
//! file as it is: the caller serves that read from the inner layer. Once the
//! last lease is released, the next publish replaces the file. While the
//! lease is held, each test checks the file at the path by identity (a
//! handle held from the start, as a mapping would be) and by its bytes. The
//! reader closes that handle when it releases the lease, as a consumer unmaps
//! before destroying a delegate, and the bytes then show the replacement.
//!
//! Damage here comes from outside the cache, which the pinned guarantee does
//! not cover: it is how a key gets tombstoned or a file the wrong size. The
//! tests check only that the cache itself leaves such a file alone while it
//! is leased.
//!
//! Published blobs are also read-only, so a consumer cannot write through a
//! pinned delegate's path by mistake, and the cache's own unlink still works.

use std::fs::OpenOptions;

use same_file::Handle;

use super::*;

const TARGET: &str = "file://pinned-blob/target";

/// A second target naming the same blob as [`TARGET`].
const SHARED: &str = "file://pinned-blob/shared";

/// What every fetch of the object returns.
const BODY: &[u8] = b"the bytes every fetch of the object returns";

fn open_cache(root: &Path, options: CacheOptions) -> Cache {
    Cache::open_with_options(
        CacheConfig {
            cache_root: root.join("cache"),
        },
        options,
    )
    .unwrap()
}

/// Whether `cas_key` is tombstoned.
fn tombstoned(cache: &Cache, cas_key: &str) -> bool {
    is_tombstoned(&cache.conn().unwrap(), cas_key).unwrap()
}

/// The file at `path` is still the one `identity` was taken from, holding
/// `bytes`.
fn assert_left_in_place(path: &Path, identity: &Handle, bytes: &[u8], case: &str) {
    assert!(
        Handle::from_path(path).unwrap() == *identity,
        "{case}: a publish renamed a new file over a CAS path a lease still holds"
    );
    assert_eq!(
        fs::read(path).unwrap(),
        bytes,
        "{case}: the bytes at a leased CAS path changed"
    );
}

/// The damaged file at `path` has been replaced by a fresh copy of [`BODY`].
/// The reader closed its handle when it released the lease, as a consumer
/// unmaps before destroying a delegate, so the bytes are what tell.
fn assert_replaced(path: &Path, case: &str) {
    assert_eq!(
        fs::read(path).unwrap(),
        BODY,
        "{case}: once the lease was released, the publish must replace the file"
    );
}

#[test]
fn leased_blob_is_not_replaced_by_publish_after_tombstone() {
    let temp = tempfile::tempdir().unwrap();
    // Same-length damage: only the hash check sees it, and only the
    // tombstone the purge writes stops a publish from adopting the file.
    let cache = open_cache(
        temp.path(),
        CacheOptions {
            verify_checksums_on_read: true,
            ..CacheOptions::default()
        },
    );
    let entry = cache.put(TARGET, BODY).unwrap();
    assert_eq!(cache.put(SHARED, BODY).unwrap().cas_key, entry.cas_key);
    // A reader holds a pinned delegate on the shared blob.
    let held = cache.lookup(SHARED).unwrap().expect("setup: a hit");
    assert!(held.lease.is_some(), "setup: the hit is leased");
    let identity = Handle::from_path(&entry.path).unwrap();
    let damaged: Vec<u8> = BODY.iter().rev().copied().collect();
    damage_cas_blob(&entry.path, &damaged);
    assert!(
        cache.lookup(TARGET).unwrap().is_none(),
        "setup: a read of the damaged blob misses"
    );
    assert!(
        tombstoned(&cache, &entry.cas_key),
        "setup: the purge, finding the blob leased, tombstoned it and left it"
    );

    // The refetch of TARGET meets the tombstoned file, which it must not
    // adopt, and a lease that forbids replacing it.
    let case = "publish after a tombstone, lease held";
    assert!(
        cache.put(TARGET, BODY).is_err(),
        "{case}: the publish must fail, so the read is served uncached"
    );
    assert_left_in_place(&entry.path, &identity, &damaged, case);
    assert!(
        tombstoned(&cache, &entry.cas_key),
        "{case}: the key stays tombstoned"
    );
    assert!(
        cache.entry(TARGET).unwrap().is_none(),
        "{case}: the target stays a miss, so its reads go to the inner layer"
    );

    drop(held);
    drop(identity);
    let case = "publish after a tombstone, lease released";
    let republished = cache.put(TARGET, BODY).expect("the publish after release");
    assert_eq!(republished.path, entry.path);
    assert_replaced(&entry.path, case);
    assert!(!tombstoned(&cache, &entry.cas_key), "{case}");
    assert_eq!(cache.get(TARGET).unwrap().as_deref(), Some(BODY), "{case}");
}

#[test]
fn leased_blob_with_wrong_size_is_not_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), CacheOptions::default());
    let entry = cache.put(TARGET, BODY).unwrap();
    let held = cache.lookup(TARGET).unwrap().expect("setup: a hit");
    assert!(held.lease.is_some(), "setup: the hit is leased");
    let identity = Handle::from_path(&entry.path).unwrap();
    // Truncated where it lies, with no purge to see it: no tombstone, only
    // the size check tells a publish not to adopt it.
    let truncated = &BODY[..BODY.len() / 2];
    damage_cas_blob(&entry.path, truncated);
    assert!(!tombstoned(&cache, &entry.cas_key), "setup: no tombstone");

    let case = "publish over a wrong-size file, lease held";
    assert!(
        cache.put(SHARED, BODY).is_err(),
        "{case}: the publish must fail, so the read is served uncached"
    );
    assert_left_in_place(&entry.path, &identity, truncated, case);
    assert!(
        !tombstoned(&cache, &entry.cas_key),
        "{case}: a refusal for a lease records no failed replace, so no cooldown \
         holds back the publish after the release"
    );
    assert!(cache.entry(SHARED).unwrap().is_none(), "{case}");

    drop(held);
    drop(identity);
    let case = "publish over a wrong-size file, lease released";
    let republished = cache.put(SHARED, BODY).expect("the publish after release");
    assert_eq!(republished.path, entry.path);
    assert_replaced(&entry.path, case);
    assert_eq!(cache.get(SHARED).unwrap().as_deref(), Some(BODY), "{case}");
}

/// Whether this process may write files regardless of their permissions:
/// root on POSIX. Mode `0444` does not turn root away.
fn bypasses_file_permissions() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[test]
fn published_cas_blob_is_read_only() {
    let temp = tempfile::tempdir().unwrap();
    // Room for one object: the second put evicts the first.
    let cache = open_cache(
        temp.path(),
        CacheOptions {
            max_bytes: Some(BODY.len() as u64),
            ..CacheOptions::default()
        },
    );
    let entry = cache.put(TARGET, BODY).unwrap();

    let permissions = fs::metadata(&entry.path).unwrap().permissions();
    assert!(permissions.readonly(), "a published blob must be read-only");
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o222,
        0,
        "no write bit may stay set"
    );
    if !bypasses_file_permissions() {
        let opened = OpenOptions::new().write(true).open(&entry.path);
        assert!(
            opened.is_err(),
            "an open-for-write of a published blob must fail"
        );
    }
    assert_eq!(fs::read(&entry.path).unwrap(), BODY);

    let other: Vec<u8> = BODY.iter().rev().copied().collect();
    let evictor = cache.put(SHARED, &other).unwrap();
    assert_ne!(evictor.cas_key, entry.cas_key);
    assert!(
        !entry.path.exists(),
        "eviction must still remove a read-only blob"
    );
    assert!(cache.entry(TARGET).unwrap().is_none());
    assert!(
        fs::metadata(&evictor.path)
            .unwrap()
            .permissions()
            .readonly()
    );
}

/// Read-only takes away write access and nothing else: a blob created
/// owner-only, as under `umask 077`, does not become readable to others.
#[cfg(unix)]
#[test]
fn read_only_keeps_an_owner_only_blob_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir().unwrap();
    let blob = temp.path().join("blob");
    fs::write(&blob, BODY).unwrap();
    for (created, published) in [(0o600, 0o400), (0o644, 0o444), (0o640, 0o440)] {
        fs::set_permissions(&blob, fs::Permissions::from_mode(created)).unwrap();
        set_cas_read_only(&blob).unwrap();
        assert_eq!(
            fs::metadata(&blob).unwrap().permissions().mode() & 0o777,
            published,
            "a blob created {created:o}"
        );
    }
}

/// A publication whose marker could not be removed leaves its blob writable,
/// since the marker names the same file. The cache's drop, which removes the
/// marker, then makes the blob read-only like any other published blob.
#[test]
fn a_marker_removed_at_drop_leaves_its_blob_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_cache(temp.path(), CacheOptions::default());
    let entry = cache.put(TARGET, BODY).unwrap();
    // The state a failed marker removal leaves: a second name for the blob,
    // which publication left writable (the same bytes, rewritten writable).
    damage_cas_blob(&entry.path, BODY);
    let marker = new_publication_marker(&cache.staging_root, &entry.cas_key);
    fs::hard_link(&entry.path, &marker).unwrap();

    drop(cache);
    assert!(!marker.exists(), "the drop removes a tracked blob's marker");
    assert!(
        fs::metadata(&entry.path).unwrap().permissions().readonly(),
        "with its marker gone, the blob is read-only"
    );
}
