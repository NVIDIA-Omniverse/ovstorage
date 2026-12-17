// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::sync::mpsc;

fn setup() -> (tempfile::TempDir, Arc<Cache>) {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::open(CacheConfig::new(dir.path())).unwrap());
    (dir, cache)
}

fn intact(cache: &Cache) {
    let mut count = 0;
    for shard in fs::read_dir(cache.store_dir.join("sha256")).unwrap() {
        let shard = shard.unwrap();
        for blob in fs::read_dir(shard.path()).unwrap() {
            let blob = blob.unwrap();
            let hash = sha256_hex(&fs::read(blob.path()).unwrap());
            assert_eq!(blob.path(), cas_path(&cache.store_dir, &hash).unwrap());
            count += 1;
        }
    }
    assert_ne!(count, 0);
}

fn same_time(paths: bool) {
    let (dir, cache) = setup();
    let attempts = cache.hold_staged_renames("key");
    let now = unix_ms();
    let (send, recv) = mpsc::channel();
    let mut workers = vec![];
    for body in [b"abc", b"xyz"] {
        let cache = cache.clone();
        let path = dir.path().join(sha256_hex(body));
        fs::write(&path, body).unwrap();
        let send = send.clone();
        workers.push(std::thread::spawn(move || {
            let entry = if paths {
                cache.put_path_at("key", &path, Some(3), None, now)
            } else {
                cache.put_at("key", body, None, now)
            };
            send.send((entry, body)).unwrap();
        }));
    }
    wait_for_event("two separate staging files", || {
        attempts.load(Ordering::Relaxed) > 0
            && cache
                .staging_root
                .read_dir()
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .contains(&sha256_hex(b"key"))
                })
                .count()
                == 2
    });
    cache.release_staged_renames();
    for _ in 0..2 {
        let (entry, body) = recv.recv_timeout(TEST_EVENT_BOUND).unwrap();
        assert_eq!(entry.unwrap().cas_key, sha256_hex(body));
    }
    for thread in workers {
        thread.join().unwrap();
    }
    intact(&cache);
}
#[test]
fn two_puts_at_one_timestamp_stage_separate_files() {
    same_time(false)
}
#[test]
fn two_path_puts_at_one_timestamp_stage_separate_files() {
    same_time(true)
}

#[test]
fn content_writes_create_no_file_in_the_locks_directory() {
    let (dir, cache) = setup();
    let path = cache.key_lock_path("swap");
    let listing = || {
        path.parent()
            .unwrap()
            .read_dir()
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect::<Vec<_>>()
    };
    assert!(cache.compare_and_put("swap", None, Some(b"x")).unwrap());
    assert_eq!(listing(), std::slice::from_ref(&path));
    let src = dir.path().join("src");
    fs::write(&src, b"x").unwrap();
    cache.put("a", b"x").unwrap();
    cache.put_and_lease("b", b"x").unwrap();
    cache.put_path_and_lease("c", &src).unwrap();
    cache.put_path_and_lease_sized("d", &src, Some(1)).unwrap();
    for key in ["e", "f"] {
        let mut stream = cache.begin_streaming_put(key, None).unwrap();
        stream.write_chunk(b"x").unwrap();
        if key == "e" {
            stream.commit().unwrap();
        } else {
            stream.commit_to("g").unwrap();
        }
    }
    assert_eq!(listing(), std::slice::from_ref(&path));
}

fn assert_locked(path: &Path) {
    let file = File::options().read(true).write(true).open(path).unwrap();
    assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
}
#[test]
fn a_held_key_lock_does_not_delay_a_put() {
    let (_dir, cache) = setup();
    let path = cache.key_lock_path("k");
    let file = File::create_new(&path).unwrap();
    fs2::FileExt::try_lock_exclusive(&file).unwrap();
    assert_locked(&path);
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || tx.send(cache.put("k", b"x")).unwrap());
    rx.recv_timeout(TEST_EVENT_BOUND).unwrap().unwrap();
    worker.join().unwrap();
}

#[test]
fn concurrent_same_key_writers_leave_one_row_and_intact_blobs() {
    let (dir, first) = setup();
    let second = Arc::new(Cache::open(CacheConfig::new(dir.path())).unwrap());
    let mut workers = vec![];
    let (tx, rx) = mpsc::channel();
    for i in 0..8 {
        let cache = if i % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let src = dir.path().join(i.to_string());
        let tx = tx.clone();
        workers.push(std::thread::spawn(move || {
            let bytes = [i; 8];
            match i % 3 {
                0 => {
                    cache.put("key", &bytes).unwrap();
                }
                1 => {
                    fs::write(&src, bytes).unwrap();
                    let result = cache.put_path_and_lease("key", &src).unwrap();
                    if let Some(_lease) = result.lease {
                        assert_eq!(fs::read(result.entry.path).unwrap(), bytes);
                    }
                }
                _ => {
                    let mut stream = cache.begin_streaming_put("key", None).unwrap();
                    stream.write_chunk(&bytes).unwrap();
                    stream.commit().unwrap();
                }
            }
            tx.send(()).unwrap();
        }));
    }
    drop(tx);
    for _ in 0..8 {
        rx.recv_timeout(TEST_EVENT_BOUND).unwrap();
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(first.status().unwrap().entries, 1);
    assert!(first.entry("key").unwrap().is_some());
    intact(&first);
}

#[test]
fn a_leased_blob_survives_a_later_same_key_put() {
    let (dir, cache) = setup();
    let src = dir.path().join("source");
    fs::write(&src, b"first").unwrap();
    let result = cache.put_path_and_lease("key", &src).unwrap();
    let _lease = result.lease.unwrap();
    cache.put("key", b"second").unwrap();
    assert_eq!(fs::read(result.entry.path).unwrap(), b"first");
}

#[test]
fn put_path_and_lease_returns_no_lease_when_another_body_displaces_its_blob() {
    struct Displace(Mutex<Option<Arc<Cache>>>);
    impl Observer for Displace {
        fn on_fill(&self, _: FillOutcome, _: u64, _: Duration) {
            if let Some(other) = self.0.lock().unwrap().take() {
                other.put("k", b"second").unwrap();
            }
        }
    }
    let (dir, other) = setup();
    let cache = Cache::open_with_options(
        CacheConfig::new(dir.path()),
        CacheOptions {
            observer: Some(Arc::new(Displace(Mutex::new(Some(other))))),
            ..Default::default()
        },
    )
    .unwrap();
    let src = dir.path().join("source");
    fs::write(&src, b"first").unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let displaced = cache.put_path_and_lease("k", &src).unwrap().lease.is_none();
        tx.send((cache, displaced)).unwrap();
    });
    let (cache, displaced) = rx.recv_timeout(TEST_EVENT_BOUND).unwrap();
    worker.join().unwrap();
    assert!(displaced);
    assert_eq!(cache.get("k").unwrap().unwrap(), b"second");
}

fn replace(cache: &Cache, always: bool, recreate: bool) -> Arc<AtomicUsize> {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    cache.set_key_lock_open_seam(Arc::new(move |path| {
        let n = count.fetch_add(1, Ordering::Relaxed);
        if n == 0 || always {
            let away = path
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join(format!("moved-{n}"));
            fs::rename(path, away).unwrap();
            if recreate {
                File::create_new(path).unwrap();
            }
        }
    }));
    attempts
}

#[test]
fn a_replaced_key_lock_file_is_not_the_one_held() {
    let (_dir, cache) = setup();
    let attempts = replace(&cache, false, true);
    let path = cache.key_lock_path("k");
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    cache.set_compare_and_put_seam(Arc::new(move |_, phase| {
        if matches!(phase, CompareAndPutPhase::Observed) {
            assert_locked(&path);
            count.fetch_add(1, Ordering::Relaxed);
        }
    }));
    assert!(cache.compare_and_put("k", None, Some(b"x")).unwrap());
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
}

#[test]
fn a_removed_registration_sends_the_swap_down_the_unregistered_path() {
    let (_dir, cache) = setup();
    let path = cache.key_lock_path("k");
    File::create_new(path.with_extension("tracked-lock")).unwrap();
    replace(&cache, false, false);
    assert!(cache.compare_and_put("k", None, Some(b"x")).unwrap());
    assert!(path.is_file());
    assert!(!path.with_extension("tracked-lock").exists());
    assert!(!path.with_extension("live").exists());
}

#[test]
fn an_unregistered_swap_recreates_a_removed_locks_directory() {
    let (_dir, cache) = setup();
    let path = cache.key_lock_path("k");
    fs::remove_dir(path.parent().unwrap()).unwrap();
    assert!(cache.compare_and_put("k", None, Some(b"x")).unwrap());
    assert!(path.is_file());
}

#[test]
fn clear_marker_if_current_removes_the_marker_only_for_the_expected_row() {
    let (_dir, cache) = setup();
    let path = cache.key_lock_path("k");
    let marker = path.with_extension("live");
    let reg = path.with_extension("tracked-lock");
    File::create_new(&reg).unwrap();
    assert!(cache.compare_and_put("k", None, Some(b"x")).unwrap());
    cache.clear_marker_if_current("k", Some(b"y")).unwrap();
    assert!(marker.exists());
    cache.clear_marker_if_current("k", Some(b"x")).unwrap();
    assert!(!marker.exists());
    cache.remove_index("k").unwrap();
    File::create_new(&marker).unwrap();
    cache.clear_marker_if_current("k", None).unwrap();
    assert!(!marker.exists());
    File::create_new(&marker).unwrap();
    fs::remove_file(&reg).unwrap();
    cache.clear_marker_if_current("k", None).unwrap();
    assert!(marker.exists());
    File::create_new(&reg).unwrap();
    replace(&cache, false, false);
    cache.clear_marker_if_current("k", None).unwrap();
    assert!(marker.exists());
}

#[test]
fn a_key_lock_replaced_on_every_attempt_gives_up_with_lock_contention() {
    let (_dir, cache) = setup();
    let attempts = replace(&cache, true, true);
    let err = cache.compare_and_put("k", None, Some(b"x")).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CacheLockContention);
    assert!(
        err.message()
            .contains(&cache.key_lock_path("k").display().to_string())
    );
    assert_eq!(attempts.load(Ordering::Relaxed), KEY_LOCK_ATTEMPTS as usize);
    assert!(cache.entry("k").unwrap().is_none());
}
