// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "test-seams")]

use ovstorage_cache::{Cache, CacheConfig, shorten_use_lock_wait};
use ovstorage_layer::ErrorCode;
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

const BOUND: Duration = Duration::from_secs(30);
const OLD: SystemTime = SystemTime::UNIX_EPOCH;
fn wait(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < BOUND);
        thread::sleep(Duration::from_millis(10));
    }
}

struct Store(tempfile::TempDir);
impl Store {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn root(&self) -> &Path {
        self.0.path()
    }
    fn dir(&self) -> PathBuf {
        self.root().join("ovcache-1")
    }
    fn path(&self) -> PathBuf {
        self.dir().join("use.lock")
    }
    fn open(&self) -> Cache {
        Cache::open(CacheConfig::new(self.root())).unwrap()
    }
    fn inspect(&self) -> Cache {
        Cache::open_for_inspection(CacheConfig::new(self.root()), Default::default()).unwrap()
    }
    fn file(&self) -> File {
        self.file_during_creation(|| {})
    }
    fn file_during_creation(&self, before_epoch: impl FnOnce()) -> File {
        self.open_with_hooks(before_epoch, || {})
    }
    fn open_with_hooks(&self, before_epoch: impl FnOnce(), on_retry: impl FnOnce()) -> File {
        fs::create_dir_all(self.dir()).unwrap();
        let mut before_epoch = Some(before_epoch);
        let mut on_retry = Some(on_retry);
        let start = Instant::now();
        loop {
            match self.try_file(&mut before_epoch) {
                Ok(file) => return file,
                Err(error) => {
                    let contention = error.raw_os_error()
                        == fs2::lock_contended_error().raw_os_error()
                        || (cfg!(windows) && error.raw_os_error() == Some(32))
                        || error.kind() == std::io::ErrorKind::AlreadyExists;
                    assert!(contention && start.elapsed() < BOUND, "{error}");
                    if let Some(observe) = on_retry.take() {
                        observe();
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
    fn try_file(&self, before_epoch: &mut Option<impl FnOnce()>) -> std::io::Result<File> {
        let path = self.path();
        let mut reader = File::options();
        reader.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            reader.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        match reader.open(&path) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    let directory = File::open(self.dir())?;
                    fs2::FileExt::try_lock_shared(&directory)?;
                    fs2::FileExt::unlock(&directory)?;
                }
                return Ok(file);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        #[cfg(unix)]
        let _guard = {
            let directory = File::open(self.dir())?;
            fs2::FileExt::try_lock_exclusive(&directory)?;
            Held(directory)
        };
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
            options.share_mode(FILE_SHARE_WRITE);
        }
        let file = options.open(&path)?;
        if let Some(observe) = before_epoch.take() {
            observe();
        }
        file.set_modified(OLD)?;
        drop(file);
        reader.open(path)
    }
    fn sentinel_held(&self) -> bool {
        let dir = self.dir().join("state/processes");
        if !dir.exists() {
            return false;
        }
        dir.read_dir().unwrap().any(|item| {
            let file = rw(&item.unwrap().path());
            if fs2::FileExt::try_lock_exclusive(&file).is_err() {
                return true;
            }
            fs2::FileExt::unlock(&file).unwrap();
            false
        })
    }
    fn exclusive(&self) -> Option<Held> {
        let held = attempt(self.file(), false)?;
        assert_eq!(
            same_file::Handle::from_file(held.0.try_clone().unwrap()).unwrap(),
            same_file::Handle::from_path(self.path()).unwrap()
        );
        (!self.sentinel_held()).then_some(held)
    }
    fn used(&self) -> SystemTime {
        self.path().metadata().unwrap().modified().unwrap()
    }
    fn conflicts(&self, shared: bool, exclusive: bool) {
        assert_eq!(attempt(self.file(), true).is_some(), shared);
        assert_eq!(attempt(self.file(), false).is_some(), exclusive);
    }
    fn child(&self, mode: &str) -> Running {
        let ready = tempfile::tempdir().unwrap();
        let flag = ready.path().join("ready");
        let mut proc = Running(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lock_child", "--nocapture"])
                .env("OV_CACHE_CHILD_MODE", mode)
                .env("OV_CACHE_CHILD_ROOT", self.root())
                .env("OV_CACHE_CHILD_FLAG", &flag)
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait(|| {
            assert!(proc.0.try_wait().unwrap().is_none());
            flag.exists()
        });
        proc
    }
}

fn rw(path: &Path) -> File {
    File::options().read(true).write(true).open(path).unwrap()
}
struct Held(File);
impl Drop for Held {
    fn drop(&mut self) {
        fs2::FileExt::unlock(&self.0).unwrap();
    }
}
fn attempt(file: File, shared: bool) -> Option<Held> {
    if shared {
        fs2::FileExt::try_lock_shared(&file)
    } else {
        fs2::FileExt::try_lock_exclusive(&file)
    }
    .ok()?;
    Some(Held(file))
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn lock_child() {
    let Ok(mode) = std::env::var("OV_CACHE_CHILD_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os("OV_CACHE_CHILD_ROOT").unwrap());
    let flag = PathBuf::from(std::env::var_os("OV_CACHE_CHILD_FLAG").unwrap());
    let _holder: Box<dyn std::any::Any> = if mode == "cache" {
        let cache = Cache::open(CacheConfig::new(&root)).unwrap();
        cache.put("child", b"child").unwrap();
        Box::new(cache)
    } else {
        Box::new(attempt(rw(&root.join("ovcache-1/use.lock")), mode == "shared").unwrap())
    };
    fs::write(flag, b"ready").unwrap();
    thread::sleep(BOUND * 2);
}

#[test]
fn frozen_use_lock_conflict_table() {
    let store = Store::new();
    store.conflicts(true, true);
    for shared in [false, true] {
        let local = attempt(store.file(), shared).unwrap();
        store.conflicts(shared, false);
        drop(local);
        let child = store.child(if shared { "shared" } else { "exclusive" });
        store.conflicts(shared, false);
        drop(child);
    }
    let _cache = store.open();
    store.conflicts(true, false);
}
#[test]
fn a_later_release_is_refused_while_a_handle_or_lease_lives() {
    let store = Store::new();
    let first = store.open();
    let second = store.open();
    let lease = first.put_and_lease("k", b"body").unwrap().lease.unwrap();
    let check = || {
        store.conflicts(true, false);
        assert!(store.exclusive().is_none());
        assert!(store.sentinel_held());
    };
    check();
    drop(first);
    check();
    drop(second);
    check();
    drop(lease);
    store.conflicts(true, true);
    assert!(!store.sentinel_held());
    assert!(store.exclusive().is_some());
}
#[test]
fn handles_and_processes_hold_shared_while_exclusive_is_refused() {
    let store = Store::new();
    let a = store.open();
    let b = store.open();
    let c = store.child("cache");
    let d = store.child("cache");
    store.conflicts(true, false);
    drop(a);
    store.conflicts(true, false);
    drop(c);
    store.conflicts(true, false);
    drop(b);
    store.conflicts(true, false);
    drop(d);
    wait(|| store.exclusive().is_some());
}

#[test]
fn a_later_release_deletes_the_store_in_contract_order() {
    let order = [
        "sha256",
        "state/index.sqlite",
        "state/index.sqlite-wal",
        "state/index.sqlite-shm",
        "state/locks",
        "state/processes",
        "staging",
    ];
    for n in 0..=order.len() {
        let store = Store::new();
        drop(store.child("cache"));
        assert!(
            store
                .dir()
                .join("state/index.sqlite-wal")
                .metadata()
                .unwrap()
                .len()
                > 0
        );
        let before = same_file::Handle::from_path(store.path()).unwrap();
        let hold = store.exclusive().unwrap();
        for relative in &order[..n] {
            let path = store.dir().join(relative);
            if path.is_dir() {
                fs::remove_dir_all(path).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }
        drop(hold);
        let cache = store.open();
        cache.put("new", b"new").unwrap();
        assert!(cache.lookup("new").unwrap().is_some());
        assert_eq!(before, same_file::Handle::from_path(store.path()).unwrap());
    }
}

#[test]
fn an_ordinary_open_waits_for_a_later_release_to_initialize_use_lock() {
    let store = Store::new();
    let mut waited = false;
    drop(store.file_during_creation(|| {
        let _guard = shorten_use_lock_wait(store.root(), Duration::from_millis(200));
        let error = Cache::open(CacheConfig::new(store.root())).err().unwrap();
        assert_eq!(error.code(), ErrorCode::CacheLockContention);
        waited = true;
    }));
    assert!(waited);
    assert_eq!(store.used(), OLD);
    drop(store.open());
    assert!(store.used() > OLD);
}

#[test]
fn a_later_release_retries_when_it_arrives_during_epoch_setup() {
    let store = Store::new();
    thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        drop(store.file_during_creation(|| {
            scope.spawn(|| {
                let file = store.open_with_hooks(
                    || panic!("the peer must open the existing file"),
                    move || tx.send(()).unwrap(),
                );
                assert_eq!(file.metadata().unwrap().modified().unwrap(), OLD);
            });
            rx.recv_timeout(BOUND).unwrap();
        }));
    });
    assert!(store.exclusive().is_some());
}

#[cfg(unix)]
#[test]
fn a_searchable_store_requires_read_access_for_initialization_locking() {
    use std::os::unix::fs::PermissionsExt;
    let store = Store::new();
    drop(store.file());
    let permissions = store.dir().metadata().unwrap().permissions();
    fs::set_permissions(store.dir(), fs::Permissions::from_mode(0o300)).unwrap();
    let readable = File::open(store.dir()).is_ok();
    let result = Cache::open_for_inspection(CacheConfig::new(store.root()), Default::default());
    fs::set_permissions(store.dir(), permissions).unwrap();
    if readable {
        assert!(result.is_ok());
    } else {
        assert_eq!(result.err().unwrap().code(), ErrorCode::PermissionDenied);
    }
}

#[test]
fn ordinary_opens_stamp_use_lock_at_take_and_at_release() {
    for inspection_last in [true, false] {
        let store = Store::new();
        store.file().set_modified(OLD).unwrap();
        let start = SystemTime::now();
        let first = store.open();
        assert!(store.used() >= start);
        let second = store.inspect();
        let (a, b) = if inspection_last {
            (first, second)
        } else {
            (second, first)
        };
        drop(a);
        store.file().set_modified(OLD).unwrap();
        let start = SystemTime::now();
        drop(b);
        assert!(store.used() >= start);
    }
}
#[test]
fn an_inspection_open_holds_use_lock_and_never_stamps() {
    let store = Store::new();
    for time in [OLD, OLD + Duration::from_secs(1000)] {
        if time != OLD {
            store.file().set_modified(time).unwrap();
        }
        let cache = store.inspect();
        store.conflicts(true, false);
        assert!(store.exclusive().is_none());
        assert_eq!(store.used(), time);
        drop(cache);
        assert_eq!(store.used(), time);
    }
}
#[test]
fn a_failed_open_leaves_use_lock_free() {
    let store = Store::new();
    fs::create_dir_all(store.dir().join("state/index.sqlite")).unwrap();
    assert!(Cache::open(CacheConfig::new(store.root())).is_err());
    assert!(store.exclusive().is_some());
}
#[test]
fn an_open_fails_with_cache_lock_contention_under_a_standing_exclusive_hold() {
    let store = Store::new();
    let _guard = shorten_use_lock_wait(store.root(), Duration::from_millis(200));
    let _lock = store.exclusive().unwrap();
    assert_eq!(
        Cache::open(CacheConfig::new(store.root()))
            .err()
            .unwrap()
            .code(),
        ErrorCode::CacheLockContention
    );
    assert_eq!(store.used(), OLD);
    assert_eq!(store.dir().read_dir().unwrap().count(), 1);
}
#[test]
fn opens_succeed_while_a_later_release_cycles_the_lock() {
    let store = Store::new();
    for _ in 0..3 {
        let lock = store.exclusive().unwrap();
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_secs(1));
            drop(lock);
        });
        let start = Instant::now();
        drop(store.open());
        assert!(start.elapsed() < Duration::from_secs(10));
        worker.join().unwrap();
        thread::sleep(Duration::from_secs(1));
    }
}
#[cfg(unix)]
#[test]
fn a_process_reattaches_after_use_lock_is_deleted_under_it() {
    let store = Store::new();
    let _first = store.open();
    fs::remove_file(store.path()).unwrap();
    assert!(store.sentinel_held());
    let second = store.open();
    drop(second);
    store.conflicts(true, false);
}
#[cfg(windows)]
#[test]
fn deleting_or_renaming_use_lock_is_refused_while_a_handle_is_open() {
    let store = Store::new();
    let _cache = store.open();
    assert!(fs::remove_file(store.path()).is_err());
    assert!(fs::rename(store.path(), store.dir().join("away")).is_err());
}

#[cfg(unix)]
#[test]
fn a_forked_child_leaves_its_parents_use_lock_alone_and_takes_its_own() {
    const ROOT: &str = "OV_TEST_USE_LOCK_FORK";
    if let Some(root) = std::env::var_os(ROOT) {
        let root = PathBuf::from(root);
        let path = root.join("ovcache-1/use.lock");
        let cfg = CacheConfig::new(&root);
        let cache = Cache::open(cfg.clone()).unwrap();
        rw(&path).set_modified(OLD).unwrap();
        // SAFETY: Only this isolated re-run forks. The grandchild exits without running harness destructors.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(cache);
            fs::write(root.join("dropped"), []).unwrap();
            wait(|| root.join("resume").exists());
            let own = Cache::open(cfg).unwrap();
            fs::write(root.join("opened"), []).unwrap();
            wait(|| root.join("finish").exists());
            drop(own);
            // SAFETY: The grandchild owns no test harness shutdown.
            unsafe { libc::_exit(0) }
        }
        wait(|| root.join("opened").exists());
        drop(cache);
        return;
    }
    let store = Store::new();
    let mut proc = Running(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_forked_child_leaves_its_parents_use_lock_alone_and_takes_its_own",
            ])
            .env(ROOT, store.root())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait(|| store.root().join("dropped").exists());
    store.conflicts(true, false);
    assert_eq!(store.used(), OLD);
    fs::write(store.root().join("resume"), []).unwrap();
    wait(|| proc.0.try_wait().unwrap().is_some());
    assert!(proc.0.wait().unwrap().success());
    store.conflicts(true, false);
    fs::write(store.root().join("finish"), []).unwrap();
    wait(|| store.exclusive().is_some());
}
