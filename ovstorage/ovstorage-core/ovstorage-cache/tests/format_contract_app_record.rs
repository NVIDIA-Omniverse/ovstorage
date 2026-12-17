// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "test-seams")]

use ovstorage_cache::{ApplicationIdentity, Cache, CacheConfig, CacheOptions};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    time::SystemTime,
};

const OLD: SystemTime = SystemTime::UNIX_EPOCH;
const KIT: &str = concat!(
    "name: Kit\nversion: 107.1\nlibrary: ",
    env!("CARGO_PKG_VERSION"),
    "\n"
);

fn rw(path: &Path) -> File {
    File::options().read(true).write(true).open(path).unwrap()
}
fn exclusive(path: &Path) -> Option<File> {
    let file = rw(path);
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Some(file),
        Err(error) => {
            assert_eq!(
                error.raw_os_error(),
                fs2::lock_contended_error().raw_os_error()
            );
            None
        }
    }
}
fn modified(path: &Path) -> SystemTime {
    path.metadata().unwrap().modified().unwrap()
}
struct Host(tempfile::TempDir);
impl Host {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn apps(&self) -> PathBuf {
        self.0.path().join("ovcache-1/apps")
    }
    fn path(&self, content: &str) -> PathBuf {
        let hash = format!("{:x}", Sha256::digest(content.as_bytes()));
        self.apps().join(format!("{}.app", &hash[..32]))
    }
    fn config(&self) -> CacheConfig {
        CacheConfig::new(self.0.path())
    }
    fn open(&self, name: &str) -> Cache {
        Cache::open_with_options(
            self.config(),
            CacheOptions {
                application: ApplicationIdentity {
                    name: Some(name.into()),
                    version: Some("107.1".into()),
                },
                ..Default::default()
            },
        )
        .unwrap()
    }
    fn plant(&self, content: &str) -> PathBuf {
        fs::create_dir_all(self.apps()).unwrap();
        let path = self.path(KIT);
        fs::write(&path, content).unwrap();
        rw(&path).set_modified(OLD).unwrap();
        path
    }
}

#[test]
fn an_ordinary_open_writes_and_holds_its_record() {
    let host = Host::new();
    let handle = host.open("Kit");
    let path = host.path(KIT);
    assert_eq!(host.apps().read_dir().unwrap().count(), 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), KIT);
    assert!(exclusive(&path).is_none());
    drop(handle);
    assert!(exclusive(&path).is_some());
}
#[test]
fn the_record_is_stamped_at_open_and_at_release() {
    let host = Host::new();
    let path = host.plant(KIT);
    let start = SystemTime::now();
    let cache = host.open("Kit");
    assert!(modified(&path) >= start);
    rw(&path).set_modified(OLD).unwrap();
    assert_eq!(modified(&path), OLD);
    let start = SystemTime::now();
    drop(cache);
    assert!(modified(&path) >= start);
}
#[test]
fn an_unnamed_application_uses_the_library_record_even_with_a_version() {
    let host = Host::new();
    let _cache = host.open("   ");
    let content = concat!("library: ", env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!(fs::read_to_string(host.path(content)).unwrap(), content);
}

#[test]
fn an_undeclared_host_is_recorded_by_library_alone() {
    let host = Host::new();
    let _cache = Cache::open(host.config()).unwrap();
    let content = concat!("library: ", env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!(fs::read_to_string(host.path(content)).unwrap(), content);
}
#[test]
fn two_identities_give_two_records() {
    let host = Host::new();
    let first = host.open("Kit");
    let second = host.open("Other");
    let a = host.path(KIT);
    let b = host.path(&KIT.replace("Kit", "Other"));
    assert_eq!(host.apps().read_dir().unwrap().count(), 2);
    assert!(exclusive(&a).is_none() && exclusive(&b).is_none());
    drop(first);
    assert!(exclusive(&b).is_none());
    drop(second);
    assert!(exclusive(&a).is_some() && exclusive(&b).is_some());
}
#[test]
fn a_second_open_reuses_the_held_record() {
    let host = Host::new();
    let _first = host.open("Kit");
    let path = host.path(KIT);
    rw(&path).set_modified(OLD).unwrap();
    let _second = host.open("Kit");
    assert_eq!(modified(&path), OLD);
    assert!(exclusive(&path).is_none());
}
#[test]
fn an_inspection_open_takes_no_record() {
    let host = Host::new();
    let inspect = || {
        Cache::open_for_inspection(
            host.config(),
            CacheOptions {
                application: ApplicationIdentity {
                    name: Some("Kit".into()),
                    version: Some("107.1".into()),
                },
                ..Default::default()
            },
        )
        .unwrap()
    };
    drop(inspect());
    assert!(!host.apps().exists());
    let path = host.plant(KIT);
    let handle = inspect();
    assert!(exclusive(&path).is_some());
    drop(handle);
    assert_eq!(modified(&path), OLD);
}
#[test]
fn a_damaged_record_is_rewritten_in_place() {
    let host = Host::new();
    for damaged in ["x".to_owned(), KIT.repeat(2)] {
        let path = host.plant(&damaged);
        let before = same_file::Handle::from_path(&path).unwrap();
        let _cache = host.open("Kit");
        assert_eq!(before, same_file::Handle::from_path(&path).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), KIT);
    }
}
#[test]
fn a_record_that_cannot_be_taken_never_fails_the_open() {
    for locked in [false, true] {
        let host = Host::new();
        let _lock = if locked {
            Some(exclusive(&host.plant(KIT)).unwrap())
        } else {
            fs::create_dir_all(host.apps().parent().unwrap()).unwrap();
            File::create_new(host.apps()).unwrap();
            None
        };
        let (_cache, events) = ovstorage_test_log::capture(|| host.open("Kit"));
        assert_eq!(
            events
                .iter()
                .filter(|event| event.level() == tracing::Level::WARN
                    && event.message() == Some("cache application record could not be written")
                    && event.field("path").is_some()
                    && event.field("error").is_some())
                .count(),
            1
        );
    }
}
#[cfg(unix)]
#[test]
fn a_record_replaced_under_the_lock_is_taken_again() {
    let host = Host::new();
    let path = host.plant(KIT);
    let old = same_file::Handle::from_path(&path).unwrap();
    ovstorage_cache::replace_app_record_once(&path);
    let _cache = host.open("Kit");
    assert_ne!(old, same_file::Handle::from_path(&path).unwrap());
    assert!(exclusive(&path).is_none());
    assert_eq!(fs::read_to_string(path).unwrap(), KIT);
}

fn assert_link_refused(host: &Host, target: &Path) {
    let (_cache, events) = ovstorage_test_log::capture(|| host.open("Kit"));
    assert_eq!(fs::read_to_string(target).unwrap(), "untouched");
    assert_eq!(
        events
            .iter()
            .filter(|event| event.level() == tracing::Level::WARN
                && event.message() == Some("cache application record could not be written"))
            .count(),
        1
    );
}

#[test]
fn a_linked_record_never_overwrites_its_target() {
    let host = Host::new();
    let target = host.0.path().join("unrelated");
    fs::write(&target, "untouched").unwrap();
    fs::create_dir_all(host.apps()).unwrap();
    fs::hard_link(&target, host.path(KIT)).unwrap();
    assert_link_refused(&host, &target);
}

#[cfg(unix)]
#[test]
fn a_symlink_record_never_overwrites_its_target() {
    let host = Host::new();
    let target = host.0.path().join("unrelated");
    fs::write(&target, "untouched").unwrap();
    fs::create_dir_all(host.apps()).unwrap();
    std::os::unix::fs::symlink(&target, host.path(KIT)).unwrap();
    assert_link_refused(&host, &target);
}

#[cfg(windows)]
#[test]
fn a_junction_cannot_redirect_application_record_repair() {
    let host = Host::new();
    let external = host.0.path().join("external");
    fs::create_dir_all(host.apps().parent().unwrap()).unwrap();
    fs::create_dir(&external).unwrap();
    let target = external.join(host.path(KIT).file_name().unwrap());
    fs::write(&target, "untouched").unwrap();
    assert!(
        std::process::Command::new("cmd.exe")
            .current_dir(host.0.path())
            .args(["/D", "/C", "mklink", "/J", r"ovcache-1\apps", "external"])
            .status()
            .unwrap()
            .success()
    );
    assert_link_refused(&host, &target);
}
