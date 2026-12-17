// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::{
    byte::map_io,
    fs_retry::{HeldWait, is_sharing_violation},
    record_file::{check_record, path_names_file},
};
use ovstorage_layer::{Error, ErrorCode, Result};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::{Duration, SystemTime},
};

pub(crate) const USE_LOCK_WAIT: Duration = Duration::from_secs(30);

#[cfg(any(test, feature = "test-seams"))]
type Waits = std::collections::HashMap<PathBuf, Duration>;
#[cfg(any(test, feature = "test-seams"))]
static WAITS: LazyLock<Mutex<Waits>> = LazyLock::new(Default::default);
#[cfg(any(test, feature = "test-seams"))]
pub struct UseLockWaitGuard(PathBuf);
#[cfg(any(test, feature = "test-seams"))]
impl Drop for UseLockWaitGuard {
    fn drop(&mut self) {
        WAITS.lock().unwrap().remove(&self.0);
    }
}
#[cfg(any(test, feature = "test-seams"))]
pub fn shorten_use_lock_wait(cache_root: &Path, wait: Duration) -> UseLockWaitGuard {
    WAITS
        .lock()
        .unwrap()
        .insert(cache_root.to_owned(), wait.min(USE_LOCK_WAIT));
    UseLockWaitGuard(cache_root.to_owned())
}
pub(crate) fn wait_for(_root: &Path) -> Duration {
    #[cfg(any(test, feature = "test-seams"))]
    if let Some(wait) = WAITS
        .lock()
        .unwrap()
        .iter()
        .filter(|(path, _)| _root.starts_with(path))
        .map(|(_, d)| *d)
        .min()
    {
        return wait;
    }
    USE_LOCK_WAIT
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Initializing,
    Opened,
    Held,
    Release,
    Stamp,
}
#[cfg(test)]
type Hooks =
    std::collections::HashMap<PathBuf, std::sync::Arc<dyn Fn(Phase, &Path) -> bool + Send + Sync>>;
#[cfg(test)]
static HOOKS: LazyLock<Mutex<Hooks>> = LazyLock::new(Default::default);
#[cfg(test)]
fn fire(phase: Phase, path: &Path) -> bool {
    let hook = HOOKS
        .lock()
        .unwrap()
        .iter()
        .find(|(root, _)| path.starts_with(root))
        .map(|(_, h)| h.clone());
    hook.is_some_and(|h| h(phase, path))
}

#[derive(Debug)]
pub(crate) struct UseLock {
    file: File,
    path: PathBuf,
    pid: u32,
}

#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

fn open_existing(path: &Path) -> io::Result<File> {
    let file = open_without_following(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
    }
    // A hard link prevents stamping but still coordinates every opener of the file.
    if !metadata.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

fn open_without_following(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        const GENERIC_READ: u32 = 0x80000000;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        match options
            .access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES)
            .open(path)
        {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                options.access_mode(GENERIC_READ).open(path)
            }
            result => result,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
        {
            // Resolving a link to check its target could block on a remote mount.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                Err(io::ErrorKind::AlreadyExists.into())
            }
            result => result,
        }
    }
    #[cfg(not(any(unix, windows)))]
    File::open(path)
}

fn create(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // A peer must wait for the epoch stamp before opening for reading.
        options.share_mode(FILE_SHARE_WRITE);
    }
    options.write(true).create_new(true).open(path)
}

pub(crate) fn stamp_file(file: &File, path: &Path, time: SystemTime) -> io::Result<()> {
    #[cfg(test)]
    if time != SystemTime::UNIX_EPOCH && fire(Phase::Stamp, path) {
        return Err(io::Error::other("stamp refused"));
    }
    check_record(file)?;
    // Windows denies a second read handle during epoch initialization.
    if (cfg!(unix) || time != SystemTime::UNIX_EPOCH) && !path_names_file(path, file) {
        return Err(io::Error::other(
            "cache record path changed before timestamp update",
        ));
    }
    file.set_modified(time)
}

fn open_initialized(path: &Path) -> io::Result<File> {
    match open_existing(path) {
        Ok(file) => {
            #[cfg(unix)]
            let _guard = crate::format_dir::initialization_guard(path.parent().unwrap(), false)?;
            Ok(file)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let _guard = crate::format_dir::initialization_guard(path.parent().unwrap(), true)?;
            let file = create(path)?;
            #[cfg(test)]
            fire(Phase::Initializing, path);
            log_stamp_failure(path, stamp_file(&file, path, SystemTime::UNIX_EPOCH));
            drop(file);
            open_existing(path)
        }
        Err(e) => Err(e),
    }
}

fn log_stamp_failure(path: &Path, result: io::Result<()>) {
    static WARNED: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);
    if let Err(error) = result {
        if WARNED.lock().unwrap().insert(path.to_owned()) {
            tracing::warn!(path=%path.display(),%error,"cache use time could not be set");
        } else {
            tracing::debug!(path=%path.display(),%error,"cache use time could not be set");
        }
    }
}

impl UseLock {
    pub(crate) fn acquire(store_dir: &Path, wait: Duration) -> Result<Self> {
        let path = store_dir.join("use.lock");
        let mut timer = HeldWait::new(wait);
        loop {
            fs::create_dir_all(store_dir).map_err(map_io)?;
            let cause = match open_initialized(&path) {
                Ok(file) => {
                    #[cfg(test)]
                    fire(Phase::Opened, &path);
                    match fs2::FileExt::try_lock_shared(&file) {
                        Ok(()) if path_names_file(&path, &file) => {
                            return Ok(Self {
                                file,
                                path,
                                pid: std::process::id(),
                            });
                        }
                        Ok(()) => {
                            fs2::FileExt::unlock(&file).map_err(map_io)?;
                            "path changed".to_string()
                        }
                        Err(e)
                            if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
                        {
                            e.to_string()
                        }
                        Err(e) => return Err(map_io(e)),
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                    ) || e.raw_os_error() == fs2::lock_contended_error().raw_os_error()
                        || is_sharing_violation(&e) =>
                {
                    e.to_string()
                }
                Err(e) => return Err(map_io(e)),
            };
            if timer.expired() {
                return Err(Error::new(
                    ErrorCode::CacheLockContention,
                    format!("could not lock {} within {wait:?}: {cause}", path.display()),
                ));
            }
            timer.pause();
        }
    }

    pub(crate) fn is_current(&self) -> bool {
        path_names_file(&self.path, &self.file)
    }

    pub(crate) fn stamp(&self) {
        log_stamp_failure(
            &self.path,
            stamp_file(&self.file, &self.path, SystemTime::now()),
        );
    }

    #[cfg(test)]
    pub(crate) fn held(&self) {
        fire(Phase::Held, &self.path);
    }
    #[cfg(test)]
    pub(crate) fn releasing(&self) {
        fire(Phase::Release, &self.path);
    }
}

impl Drop for UseLock {
    fn drop(&mut self) {
        if self.pid == std::process::id() {
            let _ = fs2::FileExt::unlock(&self.file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cache, CacheConfig};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::Instant,
    };
    const WAIT: Duration = Duration::from_millis(200);

    struct Fixture(tempfile::TempDir);
    impl Fixture {
        fn new() -> Self {
            Self(tempfile::tempdir().unwrap())
        }
        fn store(&self) -> PathBuf {
            self.0.path().join("ovcache-1")
        }
        fn path(&self) -> PathBuf {
            self.store().join("use.lock")
        }
        fn config(&self) -> CacheConfig {
            CacheConfig::new(self.0.path())
        }
        fn acquire(&self) -> Result<UseLock> {
            UseLock::acquire(&self.store(), WAIT)
        }
        fn open(&self) -> Cache {
            Cache::open(self.config()).unwrap()
        }
        fn exclusive(&self) -> File {
            drop(self.acquire().unwrap());
            let file = File::options()
                .read(true)
                .write(true)
                .open(self.path())
                .unwrap();
            fs2::FileExt::try_lock_exclusive(&file).unwrap();
            file
        }
        fn hook(&self, hook: impl Fn(Phase, &Path) -> bool + Send + Sync + 'static) {
            HOOKS
                .lock()
                .unwrap()
                .insert(self.0.path().to_owned(), Arc::new(hook));
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            HOOKS.lock().unwrap().remove(self.0.path());
        }
    }
    fn held(path: &Path) {
        let file = File::options().read(true).write(true).open(path).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        fs2::FileExt::try_lock_shared(&file).unwrap();
        fs2::FileExt::unlock(&file).unwrap();
    }

    #[test]
    fn a_peer_cannot_stamp_before_epoch_initialization_finishes() {
        let f = Fixture::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        f.hook(move |phase, path| {
            if phase == Phase::Initializing {
                seen.fetch_add(1, Ordering::Relaxed);
                let error = UseLock::acquire(path.parent().unwrap(), WAIT).unwrap_err();
                assert_eq!(error.code(), ErrorCode::CacheLockContention);
            }
            false
        });
        let inspect = Cache::open_for_inspection(f.config(), Default::default()).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            f.path().metadata().unwrap().modified().unwrap(),
            SystemTime::UNIX_EPOCH
        );
        drop(f.open());
        drop(inspect);
        assert!(f.path().metadata().unwrap().modified().unwrap() > SystemTime::UNIX_EPOCH);
    }

    #[cfg(unix)]
    #[test]
    fn a_delayed_open_cannot_displace_the_lock_on_a_replacement() {
        let f = Fixture::new();
        let delayed = f.acquire().unwrap();
        fs::remove_file(f.path()).unwrap();
        let owner = crate::CacheProcess::new(std::process::id(), 0);
        owner.hold_use_lock(f.acquire().unwrap(), true);
        owner.hold_use_lock(delayed, false);
        held(&f.path());
        drop(owner);
        let _exclusive = f.exclusive();
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_neither_blocks_an_open_nor_the_locked_path_check() {
        use std::os::unix::ffi::OsStrExt;
        let f = Fixture::new();
        let old = f.acquire().unwrap();
        fs::remove_file(f.path()).unwrap();
        let name = std::ffi::CString::new(f.path().as_os_str().as_bytes()).unwrap();
        // SAFETY: name holds a terminated pathname for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let cfg = f.config();
        let _wait = shorten_use_lock_wait(f.0.path(), WAIT);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            assert!(!old.is_current());
            assert!(Cache::open(cfg.clone()).is_err());
            assert!(Cache::open_for_inspection(cfg, Default::default()).is_err());
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn a_hard_link_allows_ordinary_and_inspection_opens_without_stamping() {
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        let other = f.0.path().join("other");
        File::create_new(&other)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        fs::hard_link(&other, f.path()).unwrap();
        let _wait = shorten_use_lock_wait(f.0.path(), WAIT);
        let cache = f.open();
        held(&f.path());
        drop(cache);
        let inspect = Cache::open_for_inspection(f.config(), Default::default()).unwrap();
        held(&f.path());
        drop(inspect);
        drop(f.exclusive());
        #[cfg(unix)]
        {
            fs::remove_file(f.path()).unwrap();
            std::os::unix::fs::symlink(&other, f.path()).unwrap();
            assert_eq!(
                f.acquire().unwrap_err().code(),
                ErrorCode::CacheLockContention
            );
        }
        assert_eq!(
            other.metadata().unwrap().modified().unwrap(),
            SystemTime::UNIX_EPOCH
        );
    }

    #[cfg(unix)]
    #[test]
    fn removing_the_extra_link_allows_a_release_stamp_on_the_cache_name() {
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        let other = f.0.path().join("other");
        File::create_new(f.path())
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        fs::hard_link(f.path(), &other).unwrap();
        let cache = f.open();
        assert_eq!(
            other.metadata().unwrap().modified().unwrap(),
            SystemTime::UNIX_EPOCH
        );
        fs::remove_file(other).unwrap();
        let start = SystemTime::now();
        drop(cache);
        assert!(f.path().metadata().unwrap().modified().unwrap() >= start);
    }

    #[cfg(unix)]
    #[test]
    fn removing_the_cache_name_cannot_stamp_the_surviving_link() {
        for linked_at_open in [true, false] {
            let f = Fixture::new();
            fs::create_dir(f.store()).unwrap();
            let other = f.0.path().join("other");
            let file = File::create_new(f.path()).unwrap();
            if linked_at_open {
                fs::hard_link(f.path(), &other).unwrap();
            }
            let cache = f.open();
            if !linked_at_open {
                fs::hard_link(f.path(), &other).unwrap();
            }
            fs::remove_file(f.path()).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
            drop(cache);
            assert_eq!(
                other.metadata().unwrap().modified().unwrap(),
                SystemTime::UNIX_EPOCH
            );
        }
    }

    #[test]
    fn release_does_not_stamp_a_use_lock_linked_during_the_open() {
        let f = Fixture::new();
        let cache = f.open();
        let other = f.0.path().join("other");
        let linked = fs::hard_link(f.path(), &other);
        #[cfg(windows)]
        if linked.as_ref().is_err_and(is_sharing_violation) {
            assert!(!other.exists());
            return;
        }
        linked.unwrap();
        File::options()
            .write(true)
            .open(&other)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        drop(cache);
        assert_eq!(
            File::open(other)
                .unwrap()
                .metadata()
                .unwrap()
                .modified()
                .unwrap(),
            SystemTime::UNIX_EPOCH
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_dangling_directory_link_at_use_lock_times_out_without_following_it() {
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        let target = f.0.path().join("absent");
        if let Err(error) = std::os::windows::fs::symlink_dir(&target, f.path()) {
            // A junction exercises directory reparse handling without symlink privilege.
            assert_eq!(error.raw_os_error(), Some(1314));
            fs::create_dir(&target).unwrap();
            assert!(
                std::process::Command::new("cmd.exe")
                    .current_dir(f.0.path())
                    .args(["/D", "/C", "mklink", "/J", r"ovcache-1\use.lock", "absent"])
                    .status()
                    .unwrap()
                    .success()
            );
            fs::remove_dir(&target).unwrap();
        }
        assert_eq!(
            f.acquire().unwrap_err().code(),
            ErrorCode::CacheLockContention
        );
        assert!(!target.exists());
    }

    #[test]
    fn acquire_creates_only_use_lock_and_holds_it_shared() {
        let f = Fixture::new();
        let _lock = f.acquire().unwrap();
        assert_eq!(USE_LOCK_WAIT, Duration::from_secs(30));
        assert_eq!(fs::read_dir(f.store()).unwrap().count(), 1);
        let meta = f.path().metadata().unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.modified().unwrap(), SystemTime::UNIX_EPOCH);
        held(&f.path());
    }
    #[test]
    fn acquire_ends_in_contention_while_the_lock_stays_exclusive() {
        let f = Fixture::new();
        let _lock = f.exclusive();
        let err = f.acquire().unwrap_err();
        assert_eq!(err.code(), ErrorCode::CacheLockContention);
        assert!(err.message().contains(&f.path().display().to_string()));
    }
    #[test]
    fn acquire_waits_out_an_exclusive_hold() {
        let f = Fixture::new();
        let lock = f.exclusive();
        let worker = thread::spawn(move || {
            thread::sleep(WAIT);
            drop(lock)
        });
        let _held = UseLock::acquire(&f.store(), USE_LOCK_WAIT).unwrap();
        worker.join().unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn acquire_restarts_on_the_file_the_path_names() {
        let f = Fixture::new();
        let n = AtomicUsize::new(0);
        f.hook(move |phase, path| {
            if phase == Phase::Opened && n.fetch_add(1, Ordering::Relaxed) == 0 {
                fs::remove_file(path).unwrap();
                File::create_new(path).unwrap();
            }
            false
        });
        let _lock = UseLock::acquire(&f.store(), USE_LOCK_WAIT).unwrap();
        held(&f.path());
    }
    #[cfg(unix)]
    #[test]
    fn acquire_ends_in_contention_when_the_path_never_names_its_file() {
        let f = Fixture::new();
        f.hook(|phase, path| {
            if phase == Phase::Opened {
                fs::remove_file(path).unwrap();
                File::create_new(path).unwrap();
            }
            false
        });
        assert_eq!(
            f.acquire().unwrap_err().code(),
            ErrorCode::CacheLockContention
        );
    }
    #[cfg(unix)]
    #[test]
    fn acquire_ends_in_contention_when_use_lock_is_a_dangling_link() {
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        let target = f.store().join("absent");
        std::os::unix::fs::symlink(&target, f.path()).unwrap();
        assert_eq!(
            f.acquire().unwrap_err().code(),
            ErrorCode::CacheLockContention
        );
        assert!(!target.exists());
    }
    #[cfg(windows)]
    #[test]
    fn acquire_retries_a_sharing_violation_inside_the_bound() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        let file = File::options()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(f.path())
            .unwrap();
        assert_eq!(
            f.acquire().unwrap_err().code(),
            ErrorCode::CacheLockContention
        );
        let worker = thread::spawn(move || {
            thread::sleep(WAIT);
            drop(file);
        });
        let _held = UseLock::acquire(&f.store(), USE_LOCK_WAIT).unwrap();
        worker.join().unwrap();
    }
    fn permanent(path: &Path) {
        let start = Instant::now();
        let err = UseLock::acquire(path, USE_LOCK_WAIT).unwrap_err();
        assert_ne!(err.code(), ErrorCode::CacheLockContention);
        assert!(start.elapsed() < Duration::from_secs(15));
    }
    #[test]
    fn acquire_fails_at_once_when_the_root_is_a_regular_file() {
        let f = Fixture::new();
        let root = f.0.path().join("file");
        File::create_new(&root).unwrap();
        permanent(&root.join("ovcache-1"));
    }
    #[cfg(unix)]
    #[test]
    fn acquire_fails_at_once_when_the_store_directory_is_a_dangling_link() {
        let f = Fixture::new();
        std::os::unix::fs::symlink("absent", f.store()).unwrap();
        permanent(&f.store());
    }
    #[test]
    fn acquire_locks_a_file_that_holds_bytes_and_leaves_them() {
        let f = Fixture::new();
        fs::create_dir(f.store()).unwrap();
        fs::write(f.path(), b"keep").unwrap();
        let lock = f.acquire().unwrap();
        held(&f.path());
        drop(lock);
        assert_eq!(fs::read(f.path()).unwrap(), b"keep");
    }
    #[test]
    fn dropping_the_lock_unlocks_although_a_duplicate_descriptor_stays_open() {
        let f = Fixture::new();
        let lock = f.acquire().unwrap();
        let _dup = lock.file.try_clone().unwrap();
        drop(lock);
        let _exclusive = f.exclusive();
    }
    #[test]
    fn an_open_holds_use_lock_before_it_creates_anything_else() {
        let f = Fixture::new();
        f.hook(|phase, path| {
            if phase == Phase::Held {
                assert_eq!(path.parent().unwrap().read_dir().unwrap().count(), 1);
                held(path);
            }
            false
        });
        drop(f.open());
    }
    #[test]
    fn an_open_keeps_its_lock_while_another_thread_drops_the_last_handle() {
        let f = Fixture::new();
        let first = Mutex::new(Some(f.open()));
        f.hook(move |phase, path| {
            if phase == Phase::Held {
                let handle = first.lock().unwrap().take().unwrap();
                let (tx, rx) = std::sync::mpsc::channel();
                thread::spawn(move || {
                    drop(handle);
                    tx.send(()).unwrap();
                });
                rx.recv_timeout(USE_LOCK_WAIT).unwrap();
                held(path);
            }
            false
        });
        let _handle = f.open();
        held(&f.path());
    }
    #[test]
    fn an_open_inside_the_last_owners_release_keeps_its_own_lock() {
        let f = Fixture::new();
        let first = f.open();
        let next = Arc::new(Mutex::new(None));
        let slot = next.clone();
        let cfg = f.config();
        let n = AtomicUsize::new(0);
        f.hook(move |phase, path| {
            if phase == Phase::Release && n.fetch_add(1, Ordering::Relaxed) == 0 {
                assert_eq!(
                    cfg.state_dir()
                        .join("processes")
                        .read_dir()
                        .unwrap()
                        .count(),
                    0
                );
                held(path);
                *slot.lock().unwrap() = Some(Cache::open(cfg.clone()).unwrap());
            }
            false
        });
        drop(first);
        held(&f.path());
        drop(next.lock().unwrap().take());
    }
    #[test]
    fn concurrent_opens_and_drops_never_admit_an_exclusive_attempt_while_a_handle_lives() {
        let f = Fixture::new();
        drop(f.open());
        let count = Mutex::new(0_usize);
        let file = File::options()
            .read(true)
            .write(true)
            .open(f.path())
            .unwrap();
        thread::scope(|scope| {
            let workers: Vec<_> = (0..3)
                .map(|_| {
                    scope.spawn(|| {
                        for _ in 0..12 {
                            let cache = f.open();
                            *count.lock().unwrap() += 1;
                            let lease = cache.put_and_lease("k", b"body").unwrap().lease.unwrap();
                            drop(cache);
                            // The probe must not observe the interval between release and decrement.
                            let mut active = count.lock().unwrap();
                            drop(lease);
                            *active -= 1;
                        }
                    })
                })
                .collect();
            let start = Instant::now();
            while workers.iter().any(|w| !w.is_finished()) {
                assert!(start.elapsed() < USE_LOCK_WAIT);
                if let Ok(active) = count.try_lock()
                    && fs2::FileExt::try_lock_exclusive(&file).is_ok()
                {
                    assert_eq!(*active, 0);
                    fs2::FileExt::unlock(&file).unwrap();
                }
                thread::sleep(Duration::from_millis(2));
            }
        });
    }
    #[test]
    fn a_failed_stamp_warns_once_and_never_fails_an_open() {
        let f = Fixture::new();
        f.hook(|phase, _| phase == Phase::Stamp);
        let (_, logs) = ovstorage_test_log::capture(|| drop((f.open(), f.open())));
        let warnings = logs
            .iter()
            .filter(|e| {
                e.level() == tracing::Level::WARN
                    && e.rendered().contains(&f.path().display().to_string())
            })
            .count();
        assert_eq!(warnings, 1);
        assert_eq!(
            f.path().metadata().unwrap().modified().unwrap(),
            SystemTime::UNIX_EPOCH
        );
    }
}
