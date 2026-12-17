// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The LRU index and the paged walk size-pressure eviction makes over it.

use super::*;

fn config(root: &Path) -> CacheConfig {
    CacheConfig::new(root.join("cache"))
}

fn open_capped(root: &Path, max_bytes: u64, observer: Option<Arc<dyn Observer>>) -> Cache {
    Cache::open_with_options(
        config(root),
        CacheOptions {
            max_bytes: Some(max_bytes),
            observer,
            ..CacheOptions::default()
        },
    )
    .unwrap()
}

fn raw_connection(root: &Path) -> Connection {
    Connection::open(config(root).state_dir().join("index.sqlite")).unwrap()
}

fn victim_selection_plan(conn: &Connection) -> Vec<String> {
    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {LRU_PAGE_SQL}"))
        .unwrap();
    statement
        .query_map(
            params![0_i64, 0_i64, 0_i64, 1_i64, 1_i64, 1_i64, EVICTION_PAGE_ROWS],
            |row| row.get(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn assert_lru_search(plan: &[String]) {
    assert!(
        plan.iter()
            .any(|step| step.starts_with("SEARCH entries USING INDEX entries_lru ")),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.starts_with("SCAN")),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "{plan:?}"
    );
}

#[test]
fn victim_selection_searches_the_lru_index_without_a_scan_or_a_sort() {
    let temp = tempfile::tempdir().unwrap();
    let _cache = open_capped(temp.path(), 4, None);
    assert_lru_search(&victim_selection_plan(&raw_connection(temp.path())));
}

#[test]
fn later_pages_of_tied_leased_rows_take_bounded_work() {
    const PAGES: i64 = 32;
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let seed = cache.put("file://seed", b"data").unwrap();
    let _lease = cache.lease(&seed.cas_key).unwrap().unwrap();
    let conn = cache.conn().unwrap();
    // One lease keeps every alias in the index as the walk advances through the tie.
    let row_count = PAGES * EVICTION_PAGE_ROWS;
    let inserted = conn
        .execute(
            "WITH RECURSIVE aliases(i) AS (
                 VALUES(2) UNION ALL SELECT i + 1 FROM aliases WHERE i < ?1
             )
             INSERT INTO entries (resolved_target, cas_key, size, last_access_unix_ms, updated_unix_ms)
             SELECT printf('file://alias-%d', i), cas_key, size, last_access_unix_ms, updated_unix_ms
             FROM aliases, entries WHERE resolved_target = 'file://seed'",
            [row_count],
        )
        .unwrap();
    assert_eq!(inserted as i64, row_count - 1);

    let (access, updated, end) = lru_end(&conn).unwrap().unwrap();
    let mut statement = conn.prepare(LRU_PAGE_SQL).unwrap();
    let mut first_page_steps = None;
    for page in 0..PAGES {
        let after = page * EVICTION_PAGE_ROWS;
        let rowids: Vec<i64> = statement
            .query_map(
                params![
                    access,
                    updated,
                    after,
                    access,
                    updated,
                    end,
                    EVICTION_PAGE_ROWS
                ],
                |row| row.get(5),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            rowids,
            (after + 1..=after + EVICTION_PAGE_ROWS).collect::<Vec<_>>()
        );
        let steps = statement.reset_status(rusqlite::StatementStatus::VmStep);
        let first = *first_page_steps.get_or_insert(steps);
        assert!(
            steps <= 2 * first,
            "page {page} took {steps} VM steps to read {EVICTION_PAGE_ROWS} rows; the first page took {first}"
        );
    }
}

#[test]
fn the_walk_endpoint_uses_the_covering_lru_index_without_a_sort() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open_capped(temp.path(), 4, None);
    let conn = cache.conn().unwrap();
    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {LRU_END_SQL}"))
        .unwrap();
    let plan: Vec<String> = statement
        .query_map([], |row| row.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step == "SCAN entries USING COVERING INDEX entries_lru"),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "{plan:?}"
    );
}

#[test]
fn opening_a_cache_installs_the_lru_index_on_an_existing_database() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    drop(open_capped(root, 4, None));
    {
        let conn = raw_connection(root);
        conn.execute_batch("DROP INDEX entries_lru;").unwrap();
        let plan = victim_selection_plan(&conn);
        assert!(
            !plan.iter().any(|step| step.contains("entries_lru")),
            "{plan:?}"
        );
        assert!(
            plan.iter().any(|step| step.contains("TEMP B-TREE")),
            "{plan:?}"
        );
    }

    drop(open_capped(root, 4, None));
    drop(open_capped(root, 4, None));
    assert_lru_search(&victim_selection_plan(&raw_connection(root)));
}

#[derive(Default)]
struct EvictionRecorder {
    size_pressure: Mutex<Vec<u64>>,
}

impl Observer for EvictionRecorder {
    fn on_eviction(&self, reason: EvictionReason, bytes: u64) {
        if reason == EvictionReason::SizePressure {
            self.size_pressure.lock().unwrap().push(bytes);
        }
    }
}

fn fill(cache: &Cache, n: i64) -> Vec<ByteCacheEntry> {
    (0..n)
        .map(|i| {
            let body = format!("{i:04}");
            let entry = cache
                .put(&format!("file://{body}"), body.as_bytes())
                .unwrap();
            let updated = cache
                .conn()
                .unwrap()
                .execute(
                    "UPDATE entries SET last_access_unix_ms = ?1, updated_unix_ms = ?2
                     WHERE resolved_target = ?3",
                    params![i, n + i, entry.resolved_target],
                )
                .unwrap();
            assert_eq!(updated, 1);
            entry
        })
        .collect()
}

fn count_pages(cache: &Cache) -> Arc<AtomicUsize> {
    let pages = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&pages);
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            count.fetch_add(1, Ordering::SeqCst);
        }));
    pages
}

fn targets(cache: &Cache) -> Vec<String> {
    cache
        .conn()
        .unwrap()
        .prepare("SELECT resolved_target FROM entries ORDER BY resolved_target")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn lease_entries(cache: &Cache, entries: &[ByteCacheEntry]) -> Vec<Lease> {
    entries
        .iter()
        .map(|entry| cache.lease(&entry.cas_key).unwrap().unwrap())
        .collect()
}

#[test]
fn a_fill_at_the_cap_reads_one_page_and_evicts_only_the_least_recently_used_row() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, 3 * EVICTION_PAGE_ROWS);
    let cap = entries.iter().map(|entry| entry.size).sum();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), cap, Some(recorder.clone()));
    let pages = count_pages(&cache);

    let result = cache.put("file://new", b"more");
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        1,
        "eviction selection",
        "put(file://new)",
        &result,
    );
    result.unwrap();

    let mut expected: Vec<_> = entries
        .into_iter()
        .skip(1)
        .map(|e| e.resolved_target)
        .collect();
    expected.push("file://new".to_owned());
    assert_eq!(targets(&cache), expected);
    assert_eq!(indexed_bytes(&cache.conn().unwrap()).unwrap(), cap);
    assert_eq!(*recorder.size_pressure.lock().unwrap(), [4]);
}

#[test]
fn a_page_of_leased_rows_is_passed_over_and_the_next_page_gives_the_victim() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, EVICTION_PAGE_ROWS + 2);
    let cap = entries.iter().map(|entry| entry.size).sum();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), cap, Some(recorder.clone()));
    let (leased, unleased) = entries.split_at(EVICTION_PAGE_ROWS as usize);
    let leases = lease_entries(&sibling, leased);
    let pages = count_pages(&cache);

    let result = cache.put("file://new", b"more");
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        2,
        "eviction selection",
        "put(file://new)",
        &result,
    );
    result.unwrap();

    let victim = &unleased[0];
    let mut expected: Vec<_> = leased
        .iter()
        .chain(&unleased[1..])
        .map(|e| e.resolved_target.as_str())
        .collect();
    expected.push("file://new");
    assert_eq!(targets(&cache), expected);
    for entry in leased {
        assert!(
            entry.path.is_file(),
            "missing leased blob for {}",
            entry.resolved_target
        );
    }
    assert!(!victim.path.exists());
    assert_eq!(*recorder.size_pressure.lock().unwrap(), [victim.size]);
    drop(leases);
}

#[test]
fn a_sibling_removing_an_unread_victim_can_end_the_walk_at_the_page_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, EVICTION_PAGE_ROWS + 1);
    let (victim, leased) = entries.split_last().unwrap();
    let leases = lease_entries(&sibling, leased);
    let cap = entries.iter().map(|entry| entry.size).sum();
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), cap, Some(recorder.clone()));

    let pages = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&pages);
    let victim_target = victim.resolved_target.clone();
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                sibling.remove_index(&victim_target).unwrap();
            }
        }));

    let result = cache.put("file://new", b"more");
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        1,
        "eviction selection",
        "put(file://new)",
        &result,
    );
    let new = result.unwrap();
    assert_eq!(cache.entry("file://new").unwrap(), Some(new.clone()));
    assert!(new.path.is_file());
    assert!(!victim.path.exists());
    assert_eq!(indexed_bytes(&cache.conn().unwrap()).unwrap(), cap);
    assert!(recorder.size_pressure.lock().unwrap().is_empty());
    drop(leases);
}

#[test]
fn a_cache_whose_rows_are_all_leased_ends_the_walk_over_budget() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, 2 * EVICTION_PAGE_ROWS + 1);
    let leases = lease_entries(&sibling, &entries);
    let cache = open_capped(temp.path(), entries[0].size, None);
    let pages = count_pages(&cache);

    let result = cache.gc();
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        3,
        "eviction selection",
        "gc()",
        &result,
    );
    result.unwrap();

    let expected: Vec<_> = entries.into_iter().map(|e| e.resolved_target).collect();
    assert_eq!(targets(&cache), expected);
    drop(leases);
}

#[test]
fn a_walk_does_not_revisit_leased_rows_touched_past_its_original_end() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, EVICTION_PAGE_ROWS + 1);
    let leases = lease_entries(&sibling, &entries);
    let cache = open_capped(temp.path(), entries[0].size, None);
    let pages = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&pages);
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            let page = count.fetch_add(1, Ordering::SeqCst);
            if let Some(selected) = entries.chunks(EVICTION_PAGE_ROWS as usize).nth(page) {
                for entry in selected {
                    sibling.touch(&entry.resolved_target).unwrap();
                }
            }
        }));

    let result = cache.gc();
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        2,
        "eviction selection",
        "gc()",
        &result,
    );
    result.unwrap();
    assert_eq!(targets(&cache).len(), leases.len());
    drop(leases);
}

#[test]
fn an_unread_victim_touched_past_the_endpoint_is_evicted_on_the_next_pass() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Arc::new(Cache::open(config(temp.path())).unwrap());
    let cap = EVICTION_PAGE_ROWS as u64 * 4;
    let cache = open_capped(temp.path(), cap, None);
    let entries = fill(&sibling, EVICTION_PAGE_ROWS + 1);
    let (victim, leased) = entries.split_last().unwrap();
    let leases = lease_entries(&sibling, leased);

    let pages = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&pages);
    let reader = Arc::clone(&sibling);
    let victim_target = victim.resolved_target.clone();
    cache
        .eviction_selection_seam
        .lock()
        .unwrap()
        .replace(Arc::new(move |()| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                reader.touch(&victim_target).unwrap();
            }
        }));

    let result = cache.gc();
    cache.eviction_selection_seam.lock().unwrap().take();
    assert_seam_fired_times(
        pages.load(Ordering::SeqCst),
        2,
        "eviction selection",
        "gc()",
        &result,
    );
    result.unwrap();
    assert_eq!(
        indexed_bytes(&cache.conn().unwrap()).unwrap(),
        cap + victim.size
    );
    assert!(victim.path.is_file());

    cache.gc().unwrap();
    assert!(cache.entry(&victim.resolved_target).unwrap().is_none());
    assert!(!victim.path.exists());
    assert_eq!(indexed_bytes(&cache.conn().unwrap()).unwrap(), cap);
    drop(leases);
}

#[test]
fn rows_tied_on_both_timestamps_are_each_walked_once_across_pages() {
    let temp = tempfile::tempdir().unwrap();
    let sibling = Cache::open(config(temp.path())).unwrap();
    let entries = fill(&sibling, 2 * EVICTION_PAGE_ROWS + 1);
    let updated = sibling
        .conn()
        .unwrap()
        .execute(
            "UPDATE entries SET last_access_unix_ms = 0, updated_unix_ms = 0",
            [],
        )
        .unwrap();
    assert_eq!(updated, entries.len());

    let cap = entries[0].size;
    let recorder = Arc::new(EvictionRecorder::default());
    let cache = open_capped(temp.path(), cap, Some(recorder.clone()));
    // A second walk could otherwise hide a first walk that stopped after one page.
    let last_target = entries.last().unwrap().resolved_target.as_str();
    assert_eq!(targets(&cache), [last_target]);
    cache.gc().unwrap();

    assert_eq!(targets(&cache), [last_target]);
    assert!(indexed_bytes(&cache.conn().unwrap()).unwrap() <= cap);
    assert_eq!(
        *recorder.size_pressure.lock().unwrap(),
        vec![cap; entries.len() - 1]
    );
}
