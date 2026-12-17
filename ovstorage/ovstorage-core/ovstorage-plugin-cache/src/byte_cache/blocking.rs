// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Whole-object cache work. Only `run` can supply the capability to do this work.

use std::path::Path;
use std::sync::Arc;

use ovstorage_cache::{ByteCacheEntry, ByteCachePut, Cache, EntryValidator, StreamingPut};
use ovstorage_layer::{Error, ErrorCode, Result};
use tokio::task::{JoinError, JoinHandle};
use tokio_util::task::AbortOnDropHandle;

pub(super) struct Pool(());

pub(super) fn run<T: Send + 'static>(
    work: impl FnOnce(&Pool) -> T + Send + 'static,
) -> JoinHandle<T> {
    tokio::task::spawn_blocking(move || work(&Pool(())))
}

/// Dropping the waiter discards work that has not entered the pool yet. Once
/// admitted, the job owns its arguments and guards until it finishes.
pub(super) fn run_abortable<T: Send + 'static>(
    work: impl FnOnce(&Pool) -> T + Send + 'static,
) -> AbortOnDropHandle<T> {
    AbortOnDropHandle::new(run(work))
}

/// Keep the source pinned while deferring its final cleanup to the current
/// runtime's blocking pool. Without a runtime, cleanup runs on the dropping thread.
pub(super) fn source_pin(guard: Arc<dyn Send + Sync>) -> Arc<dyn Send + Sync> {
    Arc::new(SourcePin(Some(guard)))
}

struct SourcePin(Option<Arc<dyn Send + Sync>>);

impl Drop for SourcePin {
    fn drop(&mut self) {
        let guard = self.0.take();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || drop(guard))),
            Err(_) => drop(guard),
        }
    }
}

pub(super) fn join_error(error: JoinError) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("cache blocking task failed: {error}"),
    )
}

/// Every content fill names the validator it proved, which the cache records
/// with the row; a hit serves only a row whose record derives its key.
#[expect(
    clippy::disallowed_methods,
    reason = "the pool token exists only in a blocking job"
)]
impl Pool {
    pub(super) fn put(
        &self,
        cache: &Cache,
        key: &str,
        bytes: &[u8],
        validator: &EntryValidator,
    ) -> Result<ByteCacheEntry> {
        cache.put_validated(key, bytes, Some(validator))
    }

    pub(super) fn put_path_and_lease(
        &self,
        cache: &Cache,
        key: &str,
        path: &Path,
        expected_size: Option<u64>,
        validator: &EntryValidator,
    ) -> Result<ByteCachePut> {
        cache.put_path_and_lease_validated(key, path, expected_size, Some(validator))
    }

    pub(super) fn put_availability(
        &self,
        cache: &Cache,
        key: &str,
        expected: Option<&[u8]>,
        new: &[u8],
    ) -> Result<bool> {
        cache.compare_and_put(key, expected, Some(new))
    }

    pub(super) fn clear_marker_if_current(
        &self,
        cache: &Cache,
        key: &str,
        expected: Option<&[u8]>,
    ) -> Result<()> {
        cache.clear_marker_if_current(key, expected)
    }

    pub(super) fn commit(
        &self,
        mut put: StreamingPut,
        validator: &EntryValidator,
    ) -> Result<ByteCacheEntry> {
        put.set_validator(validator.clone());
        put.commit()
    }

    pub(super) fn commit_to(
        &self,
        mut put: StreamingPut,
        key: &str,
        validator: &EntryValidator,
    ) -> Result<ByteCacheEntry> {
        put.set_validator(validator.clone());
        put.commit_to(key)
    }

    pub(super) fn write_body(&self, put: &mut StreamingPut, bytes: &[u8]) -> Result<()> {
        put.write_chunk(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "resolve each configured method without calling it"
    )]
    fn blocking_method_lint_paths_are_current() {
        macro_rules! methods {
            ($($method:path),+ $(,)?) => {{
                $(let _ = $method;)+
                [$(stringify!($method)),+]
            }};
        }
        // Rust resolves these paths even when Clippy only warns about a stale config entry.
        let methods = methods![
            ovstorage_cache::ByteCache::put,
            ovstorage_cache::ByteCache::put_validated,
            ovstorage_cache::ByteCache::put_and_lease,
            ovstorage_cache::ByteCache::put_path_and_lease,
            ovstorage_cache::ByteCache::put_path_and_lease_sized,
            ovstorage_cache::ByteCache::put_path_and_lease_validated,
            ovstorage_cache::ByteCache::compare_and_put,
            ovstorage_cache::ByteCache::clear_marker_if_current,
            ovstorage_cache::StreamingPut::commit,
            ovstorage_cache::StreamingPut::commit_to,
            ovstorage_cache::StreamingPut::write_chunk,
        ];
        fn disallowed_methods(source: &str) -> Vec<toml::Value> {
            let config: toml::Table = toml::from_str(source).expect("parse clippy.toml");
            config
                .get("disallowed-methods")
                .and_then(toml::Value::as_array)
                .expect("disallowed-methods must be a TOML array")
                .clone()
        }

        let plugin_entries = disallowed_methods(include_str!("../../clippy.toml"));
        let mut cache_paths = Vec::new();
        let mut inherited = Vec::new();
        for entry in plugin_entries {
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .expect("disallowed-methods entry must have a string path");
            if path.starts_with("ovstorage_cache::") {
                cache_paths.push(path.to_owned());
            } else {
                inherited.push(entry);
            }
        }
        assert_eq!(cache_paths, methods);
        assert_eq!(
            inherited,
            disallowed_methods(include_str!("../../../../clippy.toml")),
            "plugin clippy.toml must stay in sync with workspace disallowed-methods"
        );
    }

    #[test]
    fn dropping_a_queued_job_discards_its_work() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (entered, wait_for_entry) = mpsc::channel();
        let (release, wait_for_release) = mpsc::channel();
        let held = runtime.spawn_blocking(move || {
            entered.send(()).unwrap();
            wait_for_release
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        });
        wait_for_entry
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        let (ran, wait_for_run) = mpsc::channel();
        runtime.block_on(async {
            drop(run_abortable(move |_| ran.send(()).unwrap()));
            release.send(()).unwrap();
            held.await.unwrap();
            run(|_| ()).await.unwrap();
        });
        assert_eq!(
            wait_for_run.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        );
    }
}
