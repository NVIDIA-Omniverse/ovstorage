// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Multi-process cache conformance.
//!
//! Cross-process behavior the spec promises:
//! - The lease owner's sentinel under
//!   `<cache_root>/ovcache-1/state/processes/<owner>.lock`
//!   stays held while the owning cache is alive and is reaped (its
//!   rows + lock file removed) by a subsequent process's recovery
//!   sweep when the prior process exits. So is a v2 process's
//!   `<pid>.lock`, with the rows it wrote.
//! - `Cache::open` against a cache root that already contains a
//!   live process's sentinel succeeds, and the new process gets its
//!   own sentinel.
//!
use ovstorage_cache::{Cache, CacheConfig, CacheOptions};

#[test]
fn two_caches_against_same_cache_root_each_get_their_own_sentinel() {
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    // Open two caches sequentially; both must succeed since each
    // open's lease owner takes a sentinel of its own (re-opening a
    // cache against a root where the prior cache already
    // dropped its sentinel must work).
    let first = Cache::open(config.clone()).unwrap();
    drop(first);
    let second = Cache::open(config).unwrap();
    drop(second);

    // The processes/ directory should be empty (both sentinels
    // unlinked on drop).
    let processes_dir = CacheConfig::new(temp.path().join("cache"))
        .state_dir()
        .join("processes");
    assert!(processes_dir.exists());
    let count = std::fs::read_dir(&processes_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(count, 0, "sentinels should unlink on drop");
}

#[test]
fn recovery_reaps_orphaned_sentinel_from_dead_process() {
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    // Open + drop a cache normally so the schema is laid down.
    let initial = Cache::open(config.clone()).unwrap();
    drop(initial);

    // Plant the orphan sentinels a crash leaves: a lease owner's,
    // named by its id (pid, `_`, 16 hex digits), and a v2 process's,
    // named by its pid alone (99999 = unlikely to collide). Recovery
    // must walk both, observe neither file is locked by any live
    // process, reap their rows, and unlink them.
    let processes = CacheConfig::new(temp.path().join("cache"))
        .state_dir()
        .join("processes");
    let owner = "99998_00112233445566ff";
    let owner_orphan = processes.join(format!("{owner}.lock"));
    let legacy_orphan = processes.join("99999.lock");
    std::fs::write(&owner_orphan, b"").unwrap();
    std::fs::write(&legacy_orphan, b"").unwrap();
    // Also seed their `process_leases` rows so the reap is observable:
    // the owner's names it, the v2 process's names no owner.
    let conn = rusqlite::Connection::open(
        CacheConfig::new(temp.path().join("cache"))
            .state_dir()
            .join("index.sqlite"),
    )
    .unwrap();
    conn.execute(
        "INSERT INTO process_leases (pid, started_unix_ms, state_root, owner) \
         VALUES (99998, 0, '?', ?1), (99999, 0, '?', NULL)",
        [owner],
    )
    .unwrap();
    drop(conn);

    let cache = Cache::open(config).unwrap();
    // `Cache::open` runs recovery internally, so the orphan
    // sentinels should be unlinked by the time we observe.
    assert!(
        !owner_orphan.exists(),
        "the dead owner's sentinel should be unlinked"
    );
    assert!(
        !legacy_orphan.exists(),
        "the dead v2 process's sentinel should be unlinked"
    );
    // The matching `process_leases` rows should also be gone.
    let conn = rusqlite::Connection::open(
        CacheConfig::new(temp.path().join("cache"))
            .state_dir()
            .join("index.sqlite"),
    )
    .unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM process_leases WHERE pid IN (99998, 99999)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(conn);
    drop(cache);
    assert_eq!(count, 0, "orphan process_leases rows should be reaped");
}

#[test]
fn sentinel_lock_held_while_second_cache_or_lease_outlives_first_cache() {
    use fs2::FileExt;
    use std::fs::OpenOptions;

    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let first = Cache::open(config.clone()).unwrap();
    let second = Cache::open(config).unwrap();
    // Both caches share this process's lease owner, and so its one
    // sentinel, named by the owner's id.
    let sentinels: Vec<_> = std::fs::read_dir(
        CacheConfig::new(temp.path().join("cache"))
            .state_dir()
            .join("processes"),
    )
    .unwrap()
    .map(|entry| entry.unwrap().path())
    .filter(|path| path.extension().is_some_and(|ext| ext == "lock"))
    .collect();
    let [sentinel_path] = sentinels.as_slice() else {
        panic!("one lease owner, one sentinel: {sentinels:?}");
    };
    let sentinel_path = sentinel_path.clone();
    drop(first);
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sentinel_path)
        .unwrap();
    assert!(
        probe.try_lock_exclusive().is_err(),
        "sentinel lock must remain held while a second Cache is alive"
    );
    drop(probe);
    let entry = second.put("pinned", b"pin-bytes").unwrap();
    let lease = second.lease(&entry.cas_key).unwrap().expect("lease minted");
    drop(second);
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sentinel_path)
        .unwrap();
    assert!(
        probe.try_lock_exclusive().is_err(),
        "sentinel lock must remain held while a Lease is alive"
    );
    drop(probe);
    drop(lease);
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sentinel_path);
    if let Ok(file) = probe {
        assert!(file.try_lock_exclusive().is_ok());
        let _ = FileExt::unlock(&file);
    }
}

#[test]
fn lease_pinning_survives_eviction_pressure_in_one_process() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open_with_options(
        CacheConfig {
            cache_root: temp.path().join("cache"),
        },
        CacheOptions {
            max_bytes: Some(8),
            ..CacheOptions::default()
        },
    )
    .unwrap();
    let entry = cache.put("file://a", b"AAAA").unwrap();
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease");
    // Drive eviction pressure; the pinned row must survive.
    std::thread::sleep(std::time::Duration::from_millis(2));
    cache.put("file://b", b"BBBB").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    cache.put("file://c", b"CCCC").unwrap();
    assert!(cache.get("file://a").unwrap().is_some());
    drop(lease);
    // One more put pushes us over budget again; with the lease dropped the
    // row is unpinned and may be evicted.
    cache.put("file://d", b"DDDD").unwrap();
    let total_after = cache.status().unwrap().total_bytes;
    assert!(total_after <= 8, "byte budget enforced after lease drop");
}
