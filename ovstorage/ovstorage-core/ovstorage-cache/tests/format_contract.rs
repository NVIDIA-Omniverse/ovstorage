// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod crash_child;
mod format_support;
use format_support::*;
use ovstorage_cache::{Cache, CacheConfig, CacheOptions};
use ovstorage_layer::ErrorCode;
use std::{fs, process::Command, time::Duration};

#[test]
fn a_store_without_its_index_reopens_empty() {
    const CHILD: &str = "OVSTORAGE_TEST_CRASH_INDEX";
    if let Some(root) = std::env::var_os(CHILD) {
        crash_child::init();
        let cache = Cache::open(CacheConfig::new(root)).unwrap();
        cache.put("key", b"value").unwrap();
        crash_child::crash_at("committed");
    }
    for missing in [0, 1, 3] {
        let tmp = tempfile::tempdir().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "a_store_without_its_index_reopens_empty"])
            .env(CHILD, tmp.path());
        crash_child::run(child, Duration::from_secs(30), "committed")
            .assert_crashed_at("committed", || crash_child::listing(tmp.path()));
        let state = tmp.path().join("ovcache-1/state");
        assert!(state.join("index.sqlite-wal").metadata().unwrap().len() > 0);
        for name in &["index.sqlite", "index.sqlite-wal", "index.sqlite-shm"][..missing] {
            fs::remove_file(state.join(name)).unwrap();
        }
        let cache = Cache::open(CacheConfig::new(tmp.path())).unwrap();
        if missing == 0 {
            assert_eq!(cache.get("key").unwrap().unwrap(), b"value");
            continue;
        }
        assert_eq!(cache.status().unwrap().entries, 0);
        assert!(cache.get("key").unwrap().is_none());
        cache.put("key", b"new").unwrap();
        assert_eq!(cache.get("key").unwrap().unwrap(), b"new");
    }
}

#[test]
fn a_store_without_its_directories_reopens() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = CacheConfig::new(tmp.path());
    let cache = Cache::open(cfg.clone()).unwrap();
    cache.put("key", b"old").unwrap();
    assert_eq!(cache.get("key").unwrap().unwrap(), b"old");
    drop(cache);
    for path in ["sha256", "staging", "state/locks", "state/processes"] {
        fs::remove_dir_all(tmp.path().join("ovcache-1").join(path)).unwrap();
    }
    let cache = Cache::open(cfg).unwrap();
    assert!(cache.get("key").unwrap().is_none());
    cache.put("key", b"new").unwrap();
    assert_eq!(cache.get("key").unwrap().unwrap(), b"new");
}

#[test]
fn a_format_directory_holding_only_reserved_files_is_an_empty_store() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("ovcache-1");
    plant_reserved_files(&store);
    let cache = Cache::open(CacheConfig::new(tmp.path())).unwrap();
    assert_eq!(cache.status().unwrap().entries, 0);
    assert_eq!(fs::read(store.join("use.lock")).unwrap(), b"");
    for name in ["budget", "limit"] {
        assert_eq!(fs::read(store.join(name)).unwrap(), b"invalid");
    }
}

#[test]
fn a_blob_without_its_read_only_form_is_served() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = CacheConfig::new(tmp.path());
    let key = Cache::open(cfg.clone())
        .unwrap()
        .put("key", b"value")
        .unwrap()
        .cas_key;
    let blob = tmp
        .path()
        .join("ovcache-1/sha256")
        .join(&key[..2])
        .join(&key[2..]);
    let mut perms = blob.metadata().unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o600);
    }
    #[cfg(windows)]
    perms.set_readonly(false);
    fs::set_permissions(blob, perms).unwrap();
    assert_eq!(
        Cache::open(cfg).unwrap().get("key").unwrap().unwrap(),
        b"value"
    );
}

#[test]
fn unknown_root_content_is_left_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    plant_unknown_root_content(root);
    let before = snapshot(root, &[]);
    let cfg = CacheConfig::new(root);
    let cache = Cache::open_with_options(
        cfg.clone(),
        CacheOptions {
            max_bytes: Some(8),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cache.status().unwrap().entries, 0);
    cache.put("a", b"12345678").unwrap();
    cache.put("b", b"abcdefgh").unwrap();
    assert_eq!(cache.status().unwrap().entries, 1);
    cache.lookup("b").unwrap();
    cache.gc().unwrap();
    cache.recover().unwrap();
    cache.recover_dry_run().unwrap();
    cache.doctor().unwrap();
    cache.sweep_rowless_blobs().unwrap();
    drop(cache);
    drop(Cache::open_for_inspection(cfg, Default::default()).unwrap());
    assert!(root.join("ovcache-1").is_dir());
    assert_eq!(before, snapshot(root, &["ovcache-1"]));
}

#[test]
fn a_cache_root_named_like_a_format_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    for name in ["ovcache-1", "ovcache-foo-7", "ovcache-1/"] {
        let cfg = CacheConfig::new(tmp.path().join(name));
        for result in [
            Cache::open(cfg.clone()),
            Cache::open_with_options(cfg.clone(), Default::default()),
            Cache::open_for_inspection(cfg, Default::default()),
        ] {
            let err = result.err().unwrap();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(err.message().contains(name.trim_end_matches('/')));
        }
        assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
    }
    drop(Cache::open(CacheConfig::new(tmp.path().join("ovcache-1x"))).unwrap());
    assert!(tmp.path().join("ovcache-1x/ovcache-1").is_dir());
}
