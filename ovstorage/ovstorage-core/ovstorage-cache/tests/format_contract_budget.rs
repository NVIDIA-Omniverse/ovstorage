// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_cache::{BudgetState, Cache, CacheConfig, CacheOptions};
use std::{
    fs::{self, File},
    io::Write,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

struct Store(tempfile::TempDir);

impl Store {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("ovcache-1")).unwrap();
        Self(root)
    }
    fn config(&self) -> CacheConfig {
        CacheConfig::new(self.0.path())
    }
    fn budget(&self) -> PathBuf {
        self.0.path().join("ovcache-1/budget")
    }
    fn limit(&self) -> PathBuf {
        self.0.path().join("ovcache-1/limit")
    }
    fn later(&self) -> PathBuf {
        self.0.path().join("ovcache-later-1")
    }
    fn open(&self, max_bytes: Option<u64>) -> Cache {
        Cache::open_with_options(
            self.config(),
            CacheOptions {
                max_bytes,
                ..Default::default()
            },
        )
        .unwrap()
    }
    fn publish(&self, bytes: u64) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fs::create_dir_all(self.later()).unwrap();
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self
            .budget()
            .with_file_name(format!("budget.{id:016x}.tmp"));
        let mut file = File::create_new(&tmp).unwrap();
        writeln!(file, "bytes: {bytes}\nformat: ovcache-later-1").unwrap();
        file.sync_all().unwrap();
        drop(file);
        let start = Instant::now();
        while let Err(e) = fs::rename(&tmp, self.budget()) {
            assert!(start.elapsed() < Duration::from_secs(30), "{e}");
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn evict(&self, cache: &Cache) {
        assert!(present(cache, "first"));
        self.publish(0);
        cache.gc().unwrap();
        assert!(!present(cache, "first"));
    }
    fn no_tmp(&self) {
        for item in self.config().store_dir().read_dir().unwrap() {
            assert!(
                !item
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            );
        }
    }
    fn try_record(&self, bytes: u64, defaulted: bool) -> bool {
        let (_, events) = ovstorage_test_log::capture(|| {
            Cache::open_with_options(
                self.config(),
                CacheOptions {
                    max_bytes: Some(bytes),
                    max_bytes_defaulted: defaulted,
                    ..Default::default()
                },
            )
            .unwrap()
        });
        !events
            .iter()
            .any(|e| e.message() == Some("cache limit record could not be written"))
    }
    fn record(&self, bytes: u64, defaulted: bool, expected: &str) {
        for _ in 0..if cfg!(windows) { 10 } else { 1 } {
            if self.try_record(bytes, defaulted) {
                assert_eq!(fs::read_to_string(self.limit()).unwrap(), expected);
                self.no_tmp();
                return;
            }
        }
        panic!("limit publication failed on every attempt");
    }
}

fn present(cache: &Cache, key: &str) -> bool {
    cache.entry(key).unwrap().is_some()
}
fn first(cache: &Cache) {
    cache.put("first", b"11111111").unwrap();
    assert!(present(cache, "first"));
}
fn second(cache: &Cache) {
    assert!(present(cache, "first"));
    cache.put("second", b"22222222").unwrap();
    assert_eq!(cache.status().unwrap().total_bytes, 8);
    assert_ne!(present(cache, "first"), present(cache, "second"));
}

#[test]
fn a_budget_written_by_a_later_release_is_obeyed_at_the_next_put() {
    let store = Store::new();
    let cache = store.open(Some(64));
    first(&cache);
    store.publish(8);
    second(&cache);
    assert_eq!(cache.status().unwrap().max_bytes, Some(64));
}

#[test]
fn the_smaller_of_max_bytes_and_the_budget_wins() {
    let store = Store::new();
    store.publish(64);
    let cache = store.open(Some(8));
    first(&cache);
    second(&cache);
}

#[test]
fn a_handle_without_max_bytes_evicts_to_the_budget_alone() {
    let store = Store::new();
    let cache = store.open(None);
    first(&cache);
    cache.put("second", b"22222222").unwrap();
    cache.gc().unwrap();
    assert!(present(&cache, "first") && present(&cache, "second"));
    drop(cache);
    store.publish(0);
    let cache = store.open(None);
    assert_eq!(cache.status().unwrap().total_bytes, 0);
    store.publish(8);
    first(&cache);
    second(&cache);
    fs::remove_file(store.budget()).unwrap();
    first(&cache);
    cache.put("second", b"22222222").unwrap();
    assert!(present(&cache, "first") && present(&cache, "second"));
    cache.gc().unwrap();
    assert!(present(&cache, "first") && present(&cache, "second"));
    store.evict(&cache);
}

#[test]
fn limit_is_never_obeyed() {
    let store = Store::new();
    fs::write(store.limit(), "bytes: 1\n").unwrap();
    let cache = store.open(None);
    first(&cache);
    cache.gc().unwrap();
    drop(cache);
    store.evict(&store.open(None));
}

#[test]
fn a_budget_naming_a_missing_directory_is_void() {
    let store = Store::new();
    store.publish(0);
    fs::remove_dir(store.later()).unwrap();
    let cache = store.open(None);
    first(&cache);
    let void = BudgetState::Void {
        bytes: 0,
        format: "ovcache-later-1".into(),
    };
    assert_eq!(cache.status().unwrap().budget, void);
    fs::create_dir(store.later()).unwrap();
    assert!(matches!(
        cache.status().unwrap().budget,
        BudgetState::InForce { .. }
    ));
    fs::remove_dir(store.later()).unwrap();
    assert_eq!(cache.status().unwrap().budget, void);
    store.evict(&cache);
}

#[test]
fn a_budget_naming_the_stores_own_directory_is_void() {
    let store = Store::new();
    fs::write(store.budget(), "bytes: 0\nformat: ovcache-1\n").unwrap();
    let cache = store.open(None);
    assert!(matches!(
        cache.status().unwrap().budget,
        BudgetState::Void { .. }
    ));
    first(&cache);
    store.evict(&cache);
}

#[cfg(unix)]
#[test]
fn the_directory_test_follows_links() {
    let store = Store::new();
    store.publish(0);
    fs::remove_dir(store.later()).unwrap();
    let target = store.0.path().join("target");
    std::os::unix::fs::symlink(&target, store.later()).unwrap();
    let cache = store.open(None);
    first(&cache);
    assert!(matches!(
        cache.status().unwrap().budget,
        BudgetState::Void { .. }
    ));
    File::create_new(&target).unwrap();
    assert!(matches!(
        cache.status().unwrap().budget,
        BudgetState::Void { .. }
    ));
    fs::remove_file(&target).unwrap();
    fs::create_dir(target).unwrap();
    assert!(matches!(
        cache.status().unwrap().budget,
        BudgetState::InForce { .. }
    ));
    assert!(present(&cache, "first"));
    cache.gc().unwrap();
    assert!(!present(&cache, "first"));
}

#[test]
fn a_budget_of_zero_evicts_every_unleased_entry() {
    let store = Store::new();
    let cache = store.open(None);
    let lease = cache
        .put_and_lease("held", b"12345678")
        .unwrap()
        .lease
        .unwrap();
    first(&cache);
    store.publish(0);
    cache.put("second", b"22222222").unwrap();
    assert!(present(&cache, "held"));
    assert!(!present(&cache, "first") && !present(&cache, "second"));
    drop(lease);
    cache.gc().unwrap();
    assert!(!present(&cache, "held"));
}

#[test]
fn an_invalid_budget_is_no_budget_and_warns_once_per_change() {
    let cases = [
        "bytes: 0\nbytes: 0\nformat: ovcache-later-1\n".to_owned(),
        "bytes: 0\r\nformat: ovcache-later-1\r\n".to_owned(),
        "x".repeat(5000),
    ];
    for (i, case) in cases.iter().enumerate() {
        let store = Store::new();
        let cache = store.open(None);
        first(&cache);
        fs::write(store.budget(), case).unwrap();
        for _ in 0..2 {
            let (_, events) = ovstorage_test_log::capture(|| {
                for _ in 0..3 {
                    cache.gc().unwrap();
                    assert!(present(&cache, "first"));
                }
            });
            assert_eq!(
                events
                    .iter()
                    .filter(
                        |e| e.message() == Some("cache budget file is invalid; no budget applies")
                    )
                    .count(),
                1
            );
            fs::write(store.budget(), &cases[(i + 1) % cases.len()]).unwrap();
        }
        store.evict(&cache);
    }
}

#[test]
fn a_budget_read_error_keeps_the_last_value() {
    let store = Store::new();
    store.publish(8);
    let cache = store.open(None);
    fs::remove_file(store.budget()).unwrap();
    fs::create_dir(store.budget()).unwrap();
    let (_, events) = ovstorage_test_log::capture(|| {
        first(&cache);
        second(&cache);
    });
    assert_eq!(
        events
            .iter()
            .filter(|e| e.message()
                == Some("cache budget file could not be read; keeping the last budget"))
            .count(),
        1
    );
    assert_eq!(
        store.open(None).status().unwrap().budget,
        BudgetState::Absent
    );
}

#[test]
fn this_release_never_writes_the_budget_file() {
    let store = Store::new();
    for has_budget in [false, true] {
        if has_budget {
            store.publish(8);
        }
        let snapshot = || {
            fs::read(store.budget())
                .ok()
                .map(|data| (data, store.budget().metadata().unwrap().modified().unwrap()))
        };
        let before = snapshot();
        let cache = store.open(Some(64));
        first(&cache);
        cache.gc().unwrap();
        cache.status().unwrap();
        drop(cache);
        assert_eq!(snapshot(), before);
        store.no_tmp();
    }
    store.evict(&store.open(None));
}

#[cfg(unix)]
#[test]
fn a_budget_replaced_by_rename_is_read_whole() {
    let store = Store::new();
    store.publish(8);
    let cache = store.open(None);
    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for i in 0..200 {
                store.publish(if i % 2 == 0 { 64 } else { 8 });
            }
        });
        loop {
            assert!(matches!(
                cache.status().unwrap().budget,
                BudgetState::InForce { bytes: 8 | 64, .. }
            ));
            if writer.is_finished() {
                break;
            }
        }
    });
}

#[test]
fn an_open_reports_a_budget_below_its_own_figure() {
    for (max, void, inspect, count) in [
        (Some(64), false, false, 1),
        (None, false, false, 1),
        (Some(4), false, false, 0),
        (None, true, false, 0),
        (None, false, true, 0),
    ] {
        let store = Store::new();
        store.publish(8);
        if void {
            fs::remove_dir(store.later()).unwrap();
        }
        let (_, events) = ovstorage_test_log::capture(|| {
            if inspect {
                Cache::open_for_inspection(store.config(), Default::default()).unwrap()
            } else {
                store.open(max)
            }
        });
        let hits: Vec<_> = events
            .iter()
            .filter(|e| e.message() == Some("cache budget in force"))
            .collect();
        assert_eq!(hits.len(), count);
        for event in hits {
            assert_eq!(event.field("cache.budget_bytes"), Some("8"));
            assert_eq!(event.field("cache.budget_format"), Some("ovcache-later-1"));
        }
    }
}

const FIVE: &str = "bytes: 5\nother: value\n";
#[test]
fn limit_is_left_alone_when_it_holds_the_figure() {
    let store = Store::new();
    fs::write(store.limit(), FIVE).unwrap();
    store.record(5, false, FIVE);
}
#[test]
fn limit_is_replaced_when_it_is_absent_different_or_invalid() {
    for prior in [None, Some("bytes: 6\n"), Some("bytes: x\n")] {
        let store = Store::new();
        if let Some(value) = prior {
            fs::write(store.limit(), value).unwrap();
        }
        store.record(5, false, "bytes: 5\n");
    }
}
#[test]
fn limit_is_not_written_without_a_figure() {
    let store = Store::new();
    drop(store.open(None));
    assert!(!store.limit().exists());
    Cache::open_for_inspection(
        store.config(),
        CacheOptions {
            max_bytes: Some(5),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!store.limit().exists());
}
#[test]
fn a_defaulted_figure_is_recorded_only_when_no_valid_record_exists() {
    for prior in [None, Some("invalid"), Some(FIVE)] {
        let store = Store::new();
        if let Some(value) = prior {
            fs::write(store.limit(), value).unwrap();
        }
        store.record(
            7,
            true,
            if prior == Some(FIVE) {
                FIVE
            } else {
                "bytes: 7\n"
            },
        );
    }
}
#[test]
fn a_failed_limit_write_does_not_fail_the_open() {
    let store = Store::new();
    fs::create_dir(store.limit()).unwrap();
    File::create_new(store.limit().join("child")).unwrap();
    let (_, events) = ovstorage_test_log::capture(|| store.open(Some(5)));
    assert_eq!(
        events
            .iter()
            .filter(|e| e.message() == Some("cache limit record could not be written"))
            .count(),
        1
    );
    store.no_tmp();
}

#[test]
fn zero_evicts_empty_entries_too() {
    let store = Store::new();
    let cache = store.open(None);
    cache.put("empty", b"").unwrap();
    assert!(present(&cache, "empty"));
    store.publish(0);
    cache.gc().unwrap();
    assert!(!present(&cache, "empty"));
}

#[test]
fn concurrent_default_and_explicit_opens_preserve_the_explicit_limit() {
    // A Windows scanner can deny a single publication. Retry the entire race on a fresh store.
    for _ in 0..if cfg!(windows) { 10 } else { 1 } {
        let store = Store::new();
        drop(store.open(None));
        let start = std::sync::Barrier::new(2);
        let recorded = thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                store.try_record(7, true);
            });
            start.wait();
            store.try_record(5, false)
        });
        if recorded {
            assert_eq!(fs::read_to_string(store.limit()).unwrap(), "bytes: 5\n");
            return;
        }
    }
    panic!("the explicit figure did not survive concurrent initialization");
}
