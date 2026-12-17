// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! RAII lease + lease owner. A `Lease` pins CAS bytes against eviction; drop
//! releases. Every `Lease` belongs to a `CacheProcess`, the lease owner: one
//! per canonical state dir per copy of this crate in a process, with an id
//! of its own (`<pid>_<16 hex digits>`) and a flock'd sentinel at
//! `<cache_root>/ovcache-1/state/processes/<owner>.lock`, which it locks before the file
//! has that name and holds for as long as it lives (the file is created and
//! locked as `<owner>.lock.pending`, then renamed into place). Recovery tells
//! a dead owner's leases from a live one's by that sentinel alone, whatever
//! pid either owner had. A sentinel named `<pid>.lock` belongs to a v2
//! process, which counted its leases only in `cache_entries.lease_count`. An
//! owner belongs to the process that minted it: a forked child's opens mint
//! an owner of their own, and what the child inherited stays the parent's.

use std::collections::hash_map::RandomState;
use std::fs::File;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::byte::LeaseRelease;

/// Test-only interposition fired in [`CacheProcess`]'s drop with the sentinel
/// path, immediately before the file is unlinked, so a test can reopen the
/// same roots in exactly that window. Process-global because the sentinel
/// outlives any one cache; a seam must filter on its own path.
#[cfg(test)]
pub(crate) type SentinelDropSeam = Arc<dyn Fn(&Path) + Send + Sync>;

#[cfg(test)]
pub(crate) static SENTINEL_DROP_SEAM: Mutex<Option<SentinelDropSeam>> = Mutex::new(None);

/// Hex digits after the pid in an owner id: 64 random bits.
const OWNER_ID_RANDOM_DIGITS: usize = 16;

/// A new lease owner id, `<pid>_<16 hex digits>`, for a [`CacheProcess`] over
/// `state_dir`.
///
/// The digits are random, hashed from the pid, the time, a counter, the state
/// dir and an OS-seeded hasher, so no two owners share an id. Not two runs
/// that reuse a pid (a container's pid 1, or Windows, which reuses pids
/// quickly), and not two copies of this crate in one process, each with a
/// sentinel registry of its own (the CLI links the crate and also loads the
/// plugin-cache cdylib, which carries another copy).
/// The pid is there for people reading `processes/`; liveness is never
/// decided from it. The `_` keeps an owner's sentinel apart from a v2
/// process's `<pid>.lock`, which is all digits.
pub(crate) fn new_owner_id(pid: u32, state_dir: &Path) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seed = format!(
        "{pid}:{:?}:{}:{}:{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        state_dir.display(),
        RandomState::new().hash_one(pid),
    );
    let random: String = Sha256::digest(seed.as_bytes())
        .iter()
        .take(OWNER_ID_RANDOM_DIGITS / 2)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{pid}_{random}")
}

/// Whether `id` has the shape [`new_owner_id`] gives an owner: a decimal pid,
/// `_`, and 16 lowercase hex digits.
///
/// Recovery derives a sentinel path from an owner id it reads out of the
/// index, which constrains it to TEXT and nothing more, so this is the gate
/// between the two: an id that fails it never becomes a path. The shape admits
/// no separator, no `..` and no drive prefix, so the path stays a plain file
/// name under `processes/`.
pub(crate) fn is_owner_id(id: &str) -> bool {
    let Some((pid, random)) = id.split_once('_') else {
        return false;
    };
    !pid.is_empty()
        && pid.len() <= 10
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && random.len() == OWNER_ID_RANDOM_DIGITS
        && random
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether a sentinel's file stem names a v2 process: its decimal pid alone.
pub(crate) fn is_legacy_owner(stem: &str) -> bool {
    !stem.is_empty() && stem.bytes().all(|byte| byte.is_ascii_digit())
}

/// One lease owner. Every cache this copy of the crate opens over one
/// canonical state dir in this process shares it through an `Arc`, and
/// every [`Lease`] they mint holds a clone, so the owner lives until its last
/// cache and its last lease are gone.
///
/// It holds its sentinel locked for its whole life. When the last `Arc` drops,
/// it first retries the lease releases still queued on it (releases the index
/// refused when their lease dropped), then unlinks the sentinel's file and
/// only then releases the flock. The owner reads as dead to recovery only once
/// it has given back every count it could.
///
/// An owner belongs to the process that minted it, and does not cross
/// `fork()`. A forked child gets a copy of it, of its queue and of its
/// sentinel's descriptor, whose open file description, and with it the flock,
/// the child shares with the parent. In the child such a copy is inert: the
/// child's opens mint an owner of their own, and dropping the copy, or a
/// lease that holds it, gives back no count and leaves the parent's sentinel
/// locked and in place.
#[derive(Debug)]
pub struct CacheProcess {
    pub pid: u32,
    pub started_unix_ms: i64,
    /// This owner's id; see [`new_owner_id`].
    owner: String,
    /// The process that minted this owner, `std::process::id()` when it was
    /// made, whatever `pid` the caller gave it.
    minted_in: u32,
    /// The index this owner's leases are counted in, where its drop retries
    /// the releases still queued. `None` for an owner with no sentinel.
    index: Option<PathBuf>,
    sentinel: Mutex<Option<SentinelFile>>,
    applications: Mutex<std::collections::HashMap<String, crate::app_record::AppRecord>>,
    use_lock: Mutex<(Option<crate::use_lock::UseLock>, bool)>,
    /// Releases the index refused when their lease dropped, waiting for the
    /// next write by any cache of this owner, or for this owner's drop.
    queued_releases: Mutex<Vec<LeaseRelease>>,
}

#[derive(Debug)]
struct SentinelFile {
    file: File,
    path: PathBuf,
}

impl CacheProcess {
    pub(crate) fn hold_application(&self, store: &Path, identity: &crate::ApplicationIdentity) {
        let mut records = self
            .applications
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        crate::app_record::AppRecord::hold(&mut records, store, identity);
    }
    pub(crate) fn hold_use_lock(&self, lock: crate::use_lock::UseLock, ordinary: bool) {
        let mut held = self.use_lock.lock().unwrap_or_else(PoisonError::into_inner);
        held.1 |= ordinary;
        // An opener delayed after its path check can arrive with a detached inode.
        if held.0.is_some() && !lock.is_current() {
            return;
        }
        drop(held.0.replace(lock));
    }

    /// An owner with no sentinel and no index.
    ///
    /// Recovery finds no sentinel for it, so it takes any lease counted under
    /// this owner for a dead owner's and reaps it: no cache runs on one. It
    /// suits a [`Lease`] whose cleanup does its own accounting.
    pub fn new(pid: u32, started_unix_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            pid,
            started_unix_ms,
            owner: new_owner_id(pid, Path::new("")),
            minted_in: std::process::id(),
            index: None,
            sentinel: Mutex::new(None),
            queued_releases: Mutex::default(),
            applications: Mutex::default(),
            use_lock: Mutex::default(),
        })
    }

    /// The owner `owner`, holding the lock on its sentinel `sentinel_file` at
    /// `sentinel_path`, whose leases are counted in the index at `index`.
    pub(crate) fn with_sentinel(
        owner: String,
        pid: u32,
        started_unix_ms: i64,
        sentinel_file: File,
        sentinel_path: PathBuf,
        index: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            pid,
            started_unix_ms,
            owner,
            minted_in: std::process::id(),
            index: Some(index),
            sentinel: Mutex::new(Some(SentinelFile {
                file: sentinel_file,
                path: sentinel_path,
            })),
            queued_releases: Mutex::default(),
            applications: Mutex::default(),
            use_lock: Mutex::default(),
        })
    }

    /// This owner's id: the stem of its sentinel's file name, and the `owner`
    /// column of every `cas_leases` and `process_leases` row it writes.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Whether this is a copy `fork()` left in a child of the process that
    /// minted the owner, rather than the owner itself.
    ///
    /// The owner, its counts, its queued releases and its sentinel all stay
    /// the parent's, which still holds the original. So the child never counts
    /// a lease under it (its opens mint an owner of their own), and a copy
    /// does nothing when it drops but close its descriptors. Closing one copy
    /// of a descriptor leaves a flock held while another is open, where
    /// unlocking it would release the parent's lock, and unlinking the file
    /// would remove the parent's sentinel; either makes the next recovery take
    /// back every lease the parent still holds.
    pub(crate) fn is_inherited(&self) -> bool {
        self.minted_in != std::process::id()
    }

    /// Keep `release`, which the index refused, for a later retry.
    pub(crate) fn queue_release(&self, release: LeaseRelease) {
        self.queued_releases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(release);
    }

    /// Take every queued release, to retry them.
    pub(crate) fn take_queued_releases(&self) -> Vec<LeaseRelease> {
        std::mem::take(
            &mut *self
                .queued_releases
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Put back the releases a retry could not settle either.
    pub(crate) fn requeue_releases(&self, releases: Vec<LeaseRelease>) {
        if releases.is_empty() {
            return;
        }
        self.queued_releases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(releases);
    }
}

impl Drop for CacheProcess {
    fn drop(&mut self) {
        // A copy in a forked child: its queued releases are the parent's,
        // which settles them, and settling them here too would give each
        // count back twice. Its sentinel is the parent's, locked through a
        // descriptor the parent shares. The fields drop with nothing settled,
        // unlinked or unlocked; see `is_inherited`.
        if self.is_inherited() {
            return;
        }
        // Give back what the index refused earlier while the sentinel still
        // says this owner is live. Once the sentinel is gone, any recovery
        // takes the owner for dead and subtracts every count still under its
        // name itself, so a release settled after that would be subtracted
        // twice. What still fails here stays under this owner's name, and the
        // next recovery reaps it as a dead owner's.
        let queued = std::mem::take(
            self.queued_releases
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if !queued.is_empty()
            && let Some(index) = self.index.as_deref()
        {
            crate::byte::settle_releases_of_exiting_owner(index, &self.owner, queued);
        }
        if let Ok(mut slot) = self.sentinel.lock()
            && let Some(sentinel) = slot.take()
        {
            #[cfg(test)]
            crate::byte::fire_seam(&SENTINEL_DROP_SEAM, sentinel.path.as_path());
            // Unlink while still holding the lock, then release it, as every
            // sentinel holder of this release does. No other owner ever takes
            // this path, so the only party that can lock this file once it is
            // released is a recovery that opened it to probe, and that
            // recovery then finds the path no longer names it. Only while the
            // path still names this file: if something else removed it,
            // whatever is there now is not this owner's to delete.
            if path_names_file(&sentinel.path, &sentinel.file) {
                let _ = std::fs::remove_file(&sentinel.path);
            }
            let _ = sentinel.file.unlock();
            drop(sentinel.file);
        }
        self.applications
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let (lock, ordinary) = self
            .use_lock
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = lock.take() {
            #[cfg(test)]
            lock.releasing();
            if *ordinary {
                lock.stamp();
            }
        }
    }
}

/// Whether `path` still names the file `file` has open: the check that makes a
/// lock taken on a sentinel speak for its path. False when the path is gone or
/// cannot be inspected.
pub(crate) fn path_names_file(path: &Path, file: &File) -> bool {
    let Ok(held) = file.try_clone().and_then(same_file::Handle::from_file) else {
        return false;
    };
    same_file::Handle::from_path(path).is_ok_and(|current| current == held)
}

/// One CAS-bytes lease held by the running process. Eviction skips rows with
/// `lease_count > 0`, and the lease's count stays there, under its owner, for
/// as long as the lease lives. Drop runs `cleanup` exactly once to give the
/// count back and reclaim the blob once nothing else keeps it.
///
/// A lease does not cross `fork()`. The cleanup a cache gives its leases does
/// nothing in a forked child that drops its copy of one: the count is the
/// parent's, and the parent's own copy gives it back.
pub struct Lease {
    pub cas_key: String,
    pub row_id: Option<i64>,
    /// The lease's owner, cloned from the cache, so the lease keeps the
    /// owner's sentinel held, and its count live, for the lease's duration.
    pub process: Arc<CacheProcess>,
    cleanup: Mutex<Option<LeaseCleanup>>,
}

type LeaseCleanup = Box<dyn FnOnce(&Lease) + Send + 'static>;

impl Lease {
    /// Construct a lease. The `cleanup` closure runs exactly once on drop.
    pub fn new(
        cas_key: String,
        row_id: Option<i64>,
        process: Arc<CacheProcess>,
        cleanup: impl FnOnce(&Lease) + Send + 'static,
    ) -> Self {
        Self {
            cas_key,
            row_id,
            process,
            cleanup: Mutex::new(Some(Box::new(cleanup))),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Poisoned mutex skips cleanup rather than risk running it twice.
        if let Ok(mut slot) = self.cleanup.lock()
            && let Some(cleanup) = slot.take()
        {
            cleanup(self);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn lease_drop_runs_cleanup_exactly_once() {
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_for_lease = counter.clone();
        let process = CacheProcess::new(1, 0);
        let lease = Lease::new("deadbeef".into(), Some(7), process, move |l| {
            assert_eq!(l.cas_key, "deadbeef");
            assert_eq!(l.row_id, Some(7));
            counter_for_lease.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        drop(lease);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn lease_extends_process_lifetime_until_drop() {
        let process = CacheProcess::new(99, 0);
        let weak = Arc::downgrade(&process);
        let lease = Lease::new("aa".into(), None, process, |_| {});
        assert!(weak.upgrade().is_some(), "lease must keep process alive");
        drop(lease);
        assert!(
            weak.upgrade().is_none(),
            "process must drop when lease drops"
        );
    }

    #[test]
    fn owner_ids_are_unique_per_owner_and_never_a_bare_pid() {
        // Two owners minted by one process for one cache root, in the same
        // instant, are still two owners: the id, not the pid, names a sentinel.
        let root = Path::new("/state");
        let first = new_owner_id(4242, root);
        let second = new_owner_id(4242, root);
        assert_ne!(first, second, "every owner gets an id of its own");
        for id in [&first, &second] {
            assert!(is_owner_id(id), "{id} has the shape of an owner id");
            assert!(id.starts_with("4242_"), "{id} leads with its pid");
            assert!(!is_legacy_owner(id), "{id} reads as a v2 pid");
        }
        assert!(is_legacy_owner("4242"));
        assert!(
            !is_owner_id("4242"),
            "a v2 sentinel's pid is not an owner id"
        );
    }

    #[test]
    fn an_owner_id_never_names_a_path_outside_processes() {
        // Recovery joins an owner id read from the index onto `processes/`,
        // so every shape that could leave that directory must fail the gate.
        for id in [
            "4242_0123456789abcdef",
            "../4242_0123456789abcde",
            "4242_0123456789abcde/",
            "4242_../../../victim",
            "/4242_0123456789abcdef",
            "4242_0123456789ABCDEF",
            "4242_0123456789abcdef0",
            "_0123456789abcdef",
            "42a2_0123456789abcdef",
            "",
        ] {
            assert_eq!(
                is_owner_id(id),
                id == "4242_0123456789abcdef",
                "is_owner_id({id:?})"
            );
        }
    }
}
