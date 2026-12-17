// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File};
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ovstorage_cache::Cache;
use ovstorage_layer::{Error, ErrorCode, Result};
use sha2::{Digest, Sha256};

use super::{AVAIL_HEADER_LEN, AVAIL_VERSION, blocking};

pub(super) struct AvailabilityCache {
    cache: Arc<Cache>,
    locks_dir: PathBuf,
}

impl Deref for AvailabilityCache {
    type Target = Arc<Cache>;

    fn deref(&self) -> &Self::Target {
        &self.cache
    }
}

impl AvailabilityCache {
    pub(super) fn new(cache: Arc<Cache>, state_dir: PathBuf) -> Self {
        Self {
            cache,
            locks_dir: state_dir.join("locks"),
        }
    }

    #[cfg(test)]
    pub(super) fn from_cache(cache: Arc<Cache>) -> Arc<Self> {
        let state_dir = cache.status().unwrap().state_dir;
        Arc::new(Self::new(cache, state_dir))
    }

    fn lock_path(&self, key: &str) -> PathBuf {
        self.locks_dir
            .join(sha256_hex(key.as_bytes()))
            .with_extension("lock")
    }

    pub(super) fn lookup_may_be_needed(&self, key: &str) -> bool {
        let path = self.lock_path(key);
        // Unregistered swaps leave the lock, registered swaps mark live rows.
        may_exist(&path) || may_exist(&path.with_extension("live"))
    }

    pub(super) fn put_availability(
        &self,
        pool: &blocking::Pool,
        key: &str,
        expected: Option<&[u8]>,
        new: &[u8],
    ) -> Result<bool> {
        self.register(key)?;
        let swapped = pool.put_availability(&self.cache, key, expected, new)?;
        if swapped && is_placeholder(new) {
            // A competing publisher can replace the placeholder as soon as
            // the swap returns. Recheck under its lock before clearing.
            // A failed hint repair leaves the committed swap successful.
            let _ = pool.clear_marker_if_current(&self.cache, key, Some(new));
        }
        Ok(swapped)
    }

    pub(super) fn remove_availability(&self, key: &str, expected: &[u8]) -> Result<bool> {
        self.remove_availability_if_current(key, Some(expected))
    }

    // Deletion-only: also used by synchronous abandonment guards. It cannot
    // stage a file or wait for a held-file publication to retry.
    pub(super) fn remove_availability_if_current(
        &self,
        key: &str,
        expected: Option<&[u8]>,
    ) -> Result<bool> {
        self.register(key)?;
        self.cache.compare_and_delete(key, expected)
    }

    #[cfg(test)]
    pub(super) async fn compare_availability(
        self: &Arc<Self>,
        key: &str,
        expected: Option<&[u8]>,
        new: &[u8],
    ) -> Result<bool> {
        let cache = Arc::clone(self);
        let (key, expected, new) = (key.to_owned(), expected.map(<[u8]>::to_vec), new.to_vec());
        blocking::run(move |pool| cache.put_availability(pool, &key, expected.as_deref(), &new))
            .await
            .map_err(blocking::join_error)?
    }

    pub(super) async fn confirm_lookup_unneeded(
        self: &Arc<Self>,
        key: String,
        expected: Option<Vec<u8>>,
    ) -> Result<()> {
        let path = self.lock_path(&key);
        if expected
            .as_deref()
            .is_some_and(|bytes| !is_placeholder(bytes))
            || !may_exist(&path.with_extension("live"))
        {
            return Ok(());
        }
        let cache = Arc::clone(self);
        blocking::run(move |pool| {
            cache.register(&key)?;
            pool.clear_marker_if_current(&cache.cache, &key, expected.as_deref())
        })
        .await
        .map_err(blocking::join_error)?
    }

    fn register(&self, key: &str) -> Result<()> {
        let path = self.lock_path(key).with_extension("tracked-lock");
        let create = || match File::create_new(&path) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        };
        match create() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.locks_dir).map_err(lock_error)?;
                create().map_err(lock_error)
            }
            result => result.map_err(lock_error),
        }
    }
}

fn is_placeholder(bytes: &[u8]) -> bool {
    bytes.len() == AVAIL_HEADER_LEN && bytes[0] == AVAIL_VERSION
}

fn may_exist(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn lock_error(error: io::Error) -> Error {
    let code = match error.kind() {
        io::ErrorKind::NotFound => ErrorCode::NotFound,
        io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        io::ErrorKind::StorageFull => ErrorCode::ResourceExhausted,
        _ => ErrorCode::Transient,
    };
    Error::new(code, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_recognized_placeholder_can_hide_a_present_row() {
        let dir = tempfile::tempdir().unwrap();
        let config = ovstorage_cache::CacheConfig::new(dir.path());
        let cache = AvailabilityCache::from_cache(Arc::new(Cache::open(config).unwrap()));
        let placeholder = super::super::encode_avail("");
        let mut future = placeholder.clone();
        future[0] += 1;

        for (key, row) in [("future", &future[..]), ("short", &placeholder[..1])] {
            assert!(cache.compare_availability(key, None, row).await.unwrap());
            cache
                .confirm_lookup_unneeded(key.into(), Some(row.to_vec()))
                .await
                .unwrap();
            assert!(cache.lookup_may_be_needed(key));
        }
        assert!(
            cache
                .compare_availability("empty", None, &placeholder)
                .await
                .unwrap()
        );
        assert!(!cache.lookup_may_be_needed("empty"));
    }

    #[tokio::test]
    async fn register_recreates_a_removed_locks_directory() {
        let dir = tempfile::tempdir().unwrap();
        let cache = AvailabilityCache::from_cache(Arc::new(
            Cache::open(ovstorage_cache::CacheConfig::new(dir.path())).unwrap(),
        ));
        fs::remove_dir(&cache.locks_dir).unwrap();
        assert!(
            cache
                .compare_availability("k", None, &super::super::encode_avail(""))
                .await
                .unwrap()
        );
        assert!(
            cache
                .lock_path("k")
                .with_extension("tracked-lock")
                .is_file()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dangling_registration_link_takes_the_unregistered_path() {
        let dir = tempfile::tempdir().unwrap();
        let cache = AvailabilityCache::from_cache(Arc::new(
            Cache::open(ovstorage_cache::CacheConfig::new(dir.path())).unwrap(),
        ));
        let path = cache.lock_path("k");
        std::os::unix::fs::symlink(
            dir.path().join("absent"),
            path.with_extension("tracked-lock"),
        )
        .unwrap();
        assert!(
            cache
                .compare_availability("k", None, &super::super::encode_avail("v1"))
                .await
                .unwrap()
        );
        assert!(path.is_file());
        assert!(!path.with_extension("live").exists());
        assert!(cache.lookup_may_be_needed("k"));
    }
}
