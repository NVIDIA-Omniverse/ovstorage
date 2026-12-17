// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The indexed byte budget across cache operations and writers sharing the index.

use super::*;

fn config(root: &Path) -> CacheConfig {
    CacheConfig::new(root.join("cache"))
}

fn open_capped(root: &Path, max_bytes: u64) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            max_bytes: Some(max_bytes),
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

fn raw_connection(root: &Path) -> Connection {
    Connection::open(config(root).state_dir().join("index.sqlite")).unwrap()
}

fn summed_sizes(cache: &Cache) -> u64 {
    cache
        .conn()
        .unwrap()
        .query_row("SELECT COALESCE(SUM(size), 0) FROM entries", [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn assert_total(cache: &Cache, expected: u64) {
    let bytes = indexed_bytes(&cache.conn().unwrap()).unwrap();
    assert_eq!(bytes, summed_sizes(cache));
    assert_eq!(bytes, expected);
}

// A second target can name the same on-disk blob. Its size counts again.
fn insert_second_target(conn: &Connection) {
    let inserted = conn
        .execute(
            "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
             SELECT 'file://second', cas_key, size, updated_unix_ms, last_access_unix_ms
             FROM entries WHERE resolved_target = 'file://first'",
            [],
        )
        .unwrap();
    assert_eq!(inserted, 1);
}

#[test]
fn the_budget_check_searches_the_total_row_without_a_scan() {
    let temp = tempfile::tempdir().unwrap();
    let _cache = Cache::open(config(temp.path())).unwrap();
    let conn = raw_connection(temp.path());
    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {INDEXED_BYTES_SQL}"))
        .unwrap();
    let plan: Vec<String> = statement
        .query_map([], |row| row.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.starts_with("SEARCH entries_total ")),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.starts_with("SCAN")),
        "{plan:?}"
    );
}

#[test]
fn the_total_tracks_fills_overwrites_removals_and_eviction() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache.put("file://first", b"aaa").unwrap();
    assert_total(&cache, 3);
    cache.put("file://dir/second", b"bb").unwrap();
    assert_total(&cache, 5);
    cache.put("file://first", b"cccc").unwrap();
    assert_total(&cache, 6);
    cache.remove_index("file://first").unwrap();
    assert_total(&cache, 2);
    cache.remove_prefix("file://dir/").unwrap();
    assert_total(&cache, 0);

    let capped = open_capped(temp.path(), 4);
    capped.put("file://victim", b"dddd").unwrap();
    assert_total(&capped, 4);
    capped.put("file://new", b"eeee").unwrap();
    assert_total(&capped, 4);
}

#[test]
fn reopening_seeds_the_total_with_entries_written_by_an_older_release() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache.put("file://first", b"abc").unwrap();
    drop(cache);

    let conn = raw_connection(temp.path());
    conn.execute_batch(
        "DROP TRIGGER entries_total_on_insert;
         DROP TRIGGER entries_total_on_delete;
         DROP TRIGGER entries_total_on_size_update;
         DROP TABLE entries_total;",
    )
    .unwrap();
    insert_second_target(&conn);
    drop(conn);

    let reopened = Cache::open(config(temp.path())).unwrap();
    let stored: u64 = reopened
        .conn()
        .unwrap()
        .query_row(INDEXED_BYTES_SQL, [], |row| row.get(0))
        .unwrap();
    assert_eq!(stored, 6);
    assert_total(&reopened, 6);
}

#[test]
fn the_open_cache_counts_inserts_and_deletes_from_a_raw_writer() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache.put("file://first", b"abc").unwrap();
    let writer = raw_connection(temp.path());
    insert_second_target(&writer);
    assert_total(&cache, 6);
    writer
        .execute(
            "DELETE FROM entries WHERE resolved_target = 'file://second'",
            [],
        )
        .unwrap();
    assert_total(&cache, 3);
}

#[test]
fn the_budget_reads_the_stored_total_and_falls_back_if_it_is_negative_or_missing() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache.put("file://first", b"abc").unwrap();
    let conn = raw_connection(temp.path());
    // Give the two queries distinct answers to verify which one the budget reads.
    conn.execute("UPDATE entries_total SET bytes = 0", [])
        .unwrap();
    assert_eq!(indexed_bytes(&cache.conn().unwrap()).unwrap(), 0);
    conn.execute("UPDATE entries_total SET bytes = -1", [])
        .unwrap();
    assert_total(&cache, 3);
    conn.execute("DELETE FROM entries_total", []).unwrap();
    assert_total(&cache, 3);
}
