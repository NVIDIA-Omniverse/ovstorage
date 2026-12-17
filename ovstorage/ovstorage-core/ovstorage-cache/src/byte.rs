// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use ovstorage_layer::{Error, ErrorCode, Result};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};

use crate::errors::map_sql;
use crate::fs_probe::{self, FsKind};
use crate::fs_retry::{
    HeldWait, SHARING_RETRY_BUDGET, is_held_rename_failure, is_sharing_violation,
    rename_waiting_out_holds, retry_transient,
};
use crate::lease::{
    CacheProcess, Lease, is_legacy_owner, is_owner_id, new_owner_id, path_names_file,
};
use crate::migrations;
use crate::observer::{EvictionReason, FillOutcome, LookupOutcome, Observer};

/// Where a byte cache lives: one root. Blobs are under `<cache_root>/ovcache-1/sha256/`,
/// staging under `<cache_root>/ovcache-1/staging/`, and the index (`index.sqlite`, the
/// key locks and the lease-owner sentinels) under `<cache_root>/ovcache-1/state/`, so
/// every process that opens one `cache_root` shares its one index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    pub cache_root: PathBuf,
}

impl CacheConfig {
    pub fn new(cache_root: impl Into<PathBuf>) -> Self {
        Self {
            cache_root: cache_root.into(),
        }
    }

    /// Directory for this release’s cache format.
    pub fn store_dir(&self) -> PathBuf {
        self.cache_root.join(crate::FORMAT_DIR)
    }

    /// `<cache_root>/ovcache-1/state`: the index database, key locks and lease-owner
    /// sentinels.
    pub fn state_dir(&self) -> PathBuf {
        self.store_dir().join(STATE_DIR)
    }
}

/// Name of the directory under the store that holds its index.
pub(crate) const STATE_DIR: &str = "state";

/// A separate state directory cannot supply the store’s index.
pub fn state_root_refusal(setting: &str, cache_root: Option<&Path>) -> Error {
    let state_dir = match cache_root {
        Some(root) => format!("{}", CacheConfig::new(root).state_dir().display()),
        None => format!("<cache_root>/ovcache-1/{STATE_DIR}"),
    };
    Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "{setting} is not a byte cache setting: the cache index lives in \
             <cache_root>/ovcache-1/{STATE_DIR} ({state_dir}). Drop {setting}. An index kept in a state_root directory is not carried over"
        ),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteCacheEntry {
    pub resolved_target: String,
    pub cas_key: String,
    pub size: u64,
    /// On-disk CAS path. **Not pinned against eviction.** Callers
    /// handing this path to a downstream reader must obtain it via
    /// [`Cache::lookup`] and keep the paired [`Lease`] alive — without
    /// one, concurrent eviction or invalidation can unlink the file.
    pub path: PathBuf,
    /// The validator the fill that wrote this row proved, from the row's
    /// `etag`, `etag_strength` and `mtime_ns` columns. `None` when the row
    /// records none: a write that named no validator, a build without these
    /// columns, a value this build does not recognise, or a record whose
    /// `validator_cas_key` is not the row's `cas_key` (a build without the
    /// columns replaced the blob and left the record of the previous one).
    pub validator: Option<EntryValidator>,
}

/// The validator a fill proved for the bytes it stored: the object's entity
/// tag, if it had one, and its modification time, if the backend reported
/// one. The cache stores it with the row and returns it on reads; what it
/// proves is for the caller to judge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryValidator {
    pub etag: Option<EntryEtag>,
    /// Nanoseconds since the Unix epoch, negative before it.
    pub mtime_ns: Option<i64>,
}

/// An entity tag and its strength.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryEtag {
    Strong(String),
    Weak(String),
}

impl EntryValidator {
    /// The `(etag, etag_strength, mtime_ns)` column values. `etag_strength`
    /// is never NULL for a recorded validator: `none` marks one with no etag.
    fn columns(&self) -> (Option<&str>, &'static str, Option<i64>) {
        match &self.etag {
            Some(EntryEtag::Strong(etag)) => (Some(etag), "strong", self.mtime_ns),
            Some(EntryEtag::Weak(etag)) => (Some(etag), "weak", self.mtime_ns),
            None => (None, "none", self.mtime_ns),
        }
    }

    /// The record in `row`'s validator columns, starting at column `first`
    /// (`etag`, `etag_strength`, `mtime_ns`, `validator_cas_key`), for the
    /// blob `cas_key`. `None` for a row that records no validator, a record
    /// of another blob, or one this build does not recognise, including a
    /// column holding a value of the wrong type. Only a failure to read the
    /// row is an error.
    fn from_row(
        row: &rusqlite::Row<'_>,
        first: usize,
        cas_key: &str,
    ) -> rusqlite::Result<Option<Self>> {
        use rusqlite::types::ValueRef;
        // `Some(None)` for NULL, `None` for a value that is not UTF-8 text.
        let text = |index: usize| -> rusqlite::Result<Option<Option<String>>> {
            Ok(match row.get_ref(index)? {
                ValueRef::Null => Some(None),
                ValueRef::Text(bytes) => std::str::from_utf8(bytes)
                    .ok()
                    .map(|text| Some(text.to_owned())),
                _ => None,
            })
        };
        let (Some(etag), Some(etag_strength), Some(described)) =
            (text(first)?, text(first + 1)?, text(first + 3)?)
        else {
            return Ok(None);
        };
        let mtime_ns = match row.get_ref(first + 2)? {
            ValueRef::Null => None,
            ValueRef::Integer(ns) => Some(ns),
            _ => return Ok(None),
        };
        if described.as_deref() != Some(cas_key) {
            return Ok(None);
        }
        let etag = match (etag_strength.as_deref(), etag) {
            (Some("strong"), Some(etag)) => Some(EntryEtag::Strong(etag)),
            (Some("weak"), Some(etag)) => Some(EntryEtag::Weak(etag)),
            (Some("none"), None) => None,
            _ => return Ok(None),
        };
        Ok(Some(Self { etag, mtime_ns }))
    }
}

/// The `entries` columns [`entry_in`] reads, in its column order.
const ENTRY_COLUMNS: &str = "cas_key, size, etag, etag_strength, mtime_ns, validator_cas_key";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteCacheObject {
    pub entry: ByteCacheEntry,
    pub bytes: Vec<u8>,
}

/// Precondition on an index publish: the compare half of a compare-and-swap,
/// evaluated inside the same SQLite transaction as the write half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishGuard<'a> {
    /// Publish unconditionally.
    Always,
    /// Publish only while the row's current `cas_key` equals this value;
    /// `None` requires the row to be absent.
    IfCurrent(Option<&'a str>),
}

#[derive(Clone, Default)]
pub struct CacheOptions {
    pub max_bytes: Option<u64>,
    /// `true` when the host supplies `max_bytes` because its configuration names none.
    /// The figure evicts like any other. It does not size the staging allowance
    /// and is not a configured figure.
    /// Ignored when `max_bytes` is `None`.
    pub max_bytes_defaulted: bool,
    /// Product identity to record for ordinary opens.
    pub application: crate::ApplicationIdentity,
    /// Open a `cache_root` that the probe finds on a network filesystem
    /// anyway. Every open refuses one by default (see [`crate::fs_probe`] for
    /// why and what is detected); this, the `byte_cache` layer key
    /// [`ALLOW_NETWORK_FILESYSTEM_KEY`], and `OVSTORAGE_ALLOW_NETWORK_FS` are
    /// the one override, under three names for the three ways to configure a
    /// cache.
    pub allow_network_filesystem: bool,
    /// Optional metric/tracing hook. `None` short-circuits with no allocations.
    pub observer: Option<Arc<dyn Observer>>,
    /// Re-hash every blob on every read to detect bit-rot. Off by default;
    /// the size check alone is sufficient for normal operation and the
    /// SHA-256 over a large file on every lookup is prohibitively expensive.
    pub verify_checksums_on_read: bool,
    /// Max concurrent in-flight streaming fills ([`Cache::begin_streaming_put`])
    /// this cache admits. `None` uses `DEFAULT_MAX_STREAMING_FILLS`. Once the
    /// limit is reached `begin_streaming_put` returns `Err`, which the tee
    /// caller degrades to serving the object uncached — bounding the staging
    /// FDs/bytes N concurrent callers can pin regardless of `max_object_bytes`.
    pub max_streaming_fills: Option<usize>,
    /// Aggregate staging allowance. Defaults to half an explicit `max_bytes`,
    /// or 1 GiB when the host supplies a default or no figure.
    /// `write_chunk` that would push total in-flight staging past this budget
    /// fails the fill so the tee is abandoned and the object served uncached.
    pub max_streaming_staging_bytes: Option<u64>,
}

impl std::fmt::Debug for CacheOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheOptions")
            .field("max_bytes", &self.max_bytes)
            .field("max_bytes_defaulted", &self.max_bytes_defaulted)
            .field("application", &self.application)
            .field("allow_network_filesystem", &self.allow_network_filesystem)
            .field(
                "observer",
                &self.observer.as_ref().map(|_| "<dyn Observer>"),
            )
            .field("verify_checksums_on_read", &self.verify_checksums_on_read)
            .field("max_streaming_fills", &self.max_streaming_fills)
            .field(
                "max_streaming_staging_bytes",
                &self.max_streaming_staging_bytes,
            )
            .finish()
    }
}

impl PartialEq for CacheOptions {
    fn eq(&self, other: &Self) -> bool {
        // Observer is a trait object; compare by Arc pointer equality.
        self.max_bytes == other.max_bytes
            && self.max_bytes_defaulted == other.max_bytes_defaulted
            && self.application == other.application
            && self.allow_network_filesystem == other.allow_network_filesystem
            && self.verify_checksums_on_read == other.verify_checksums_on_read
            && self.max_streaming_fills == other.max_streaming_fills
            && self.max_streaming_staging_bytes == other.max_streaming_staging_bytes
            && match (&self.observer, &other.observer) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for CacheOptions {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteCacheStatus {
    pub budget: crate::BudgetState,
    pub cache_root: PathBuf,
    /// `<cache_root>/ovcache-1/state`, where the index lives.
    pub state_dir: PathBuf,
    pub entries: u64,
    pub total_bytes: u64,
    pub live_process_leases: u64,
    pub staging_files: u64,
    pub max_bytes: Option<u64>,
}

/// Phase reported to a dependent test by [`CompareAndPutSeam`].
#[cfg(any(test, feature = "test-seams"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareAndPutPhase {
    /// The advisory read matched, immediately before the guarded write.
    Observed,
    /// The guarded write and its CAS-file publication completed successfully.
    Published,
}

/// Test-only interposition invoked with the contested key around the guarded
/// write in [`ByteCache::compare_and_put`].
#[cfg(any(test, feature = "test-seams"))]
pub type CompareAndPutSeam = Arc<dyn Fn(&str, CompareAndPutPhase) + Send + Sync>;

/// Portable fault-injection points in [`ByteCache::compare_and_put`].
#[cfg(any(test, feature = "test-seams"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareAndPutFaultPoint {
    /// After the advisory match and `Observed` seam, before staging bytes.
    Stage,
    /// Before the exact-row removal opens its transaction.
    Remove,
}

/// Test-only fault consulted with the contested key at the specified point.
/// Returning an error fails that attempt without applying its mutation.
#[cfg(any(test, feature = "test-seams"))]
pub type CompareAndPutFault =
    Arc<dyn Fn(&str, CompareAndPutFaultPoint) -> Result<()> + Send + Sync>;

/// Test-only observation of an exact-row removal's result, including refusals
/// and injected failures, before the contested key lock is released.
#[cfg(any(test, feature = "test-seams"))]
pub type CompareAndRemoveSeam = Arc<dyn Fn(&str, &Result<bool>) + Send + Sync>;

/// Test-only interposition invoked with the CAS key of a publication whose
/// blob is linked and whose rows are not committed yet. See
/// [`ByteCache::set_publish_commit_seam`].
#[cfg(any(test, feature = "test-seams"))]
pub type PublishCommitSeam = Arc<dyn Fn(&str) + Send + Sync>;

/// Test-only interposition invoked after [`ByteCache::remove_index_returning`]
/// commits the row removal and before it returns the removed value.
#[cfg(any(test, feature = "test-seams"))]
pub type RemoveIndexReturningSeam = Arc<dyn Fn(&str) + Send + Sync>;

/// Test-only interposition invoked with a CAS key at a fixed point inside a
/// mutation, so a test can land a competing operation in exactly that window.
/// Each field that holds one documents where it fires: see
/// [`ByteCache::reclaim_seam`], [`ByteCache::eviction_seam`],
/// [`ByteCache::lease_drop_seam`], [`ByteCache::publish_link_seam`],
/// [`ByteCache::publish_commit_seam`], [`ByteCache::purge_seam`],
/// [`ByteCache::rowless_unlink_seam`], [`ByteCache::orphan_drop_seam`] and
/// [`ByteCache::quarantine_seam`].
#[cfg(test)]
type ReclaimSeam = Arc<dyn Fn(&str) + Send + Sync>;

/// Test-only interposition invoked with a filesystem path. See
/// [`ByteCache::recovery_reap_seam`].
#[cfg(test)]
type PathSeam = Arc<dyn Fn(&Path) + Send + Sync>;

/// Test-only fault for a lease's release, consulted with its CAS key: `true`
/// makes that release fail as a write the database refused would. See
/// [`ByteCache::lease_release_fault`].
#[cfg(test)]
type LeaseReleaseFault = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a test sees of one attempt to run a lease's release, before the
/// attempt touches the index: the key, and the busy timeout in effect on the
/// connection the attempt runs on. See
/// [`ByteCache::lease_release_attempt_seam`].
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeaseReleaseAttempt {
    pub(crate) cas_key: String,
    pub(crate) busy_timeout: Duration,
}

/// Test-only interposition invoked with each [`LeaseReleaseAttempt`].
#[cfg(test)]
type LeaseReleaseAttemptSeam = Arc<dyn Fn(&LeaseReleaseAttempt) + Send + Sync>;

pub struct ByteCache {
    /// `<cache_root>/ovcache-1/state`; see [`CacheConfig::state_dir`].
    state_dir: PathBuf,
    configured_root: PathBuf,
    store_dir: PathBuf,
    staging_root: PathBuf,
    locks_root: PathBuf,
    /// How long, in milliseconds, a publication waits for another process to
    /// stop holding a file one of its renames needs, and a deferred reclaim
    /// is retried: [`HELD_FILE_WAIT`], shortened by tests that wait it out.
    held_file_wait_ms: AtomicU64,
    /// The reclaims whose unlink failed, which the start of each later write
    /// retries; see [`Self::defer_reclaim`]. Shared with this cache's leases,
    /// whose release can reclaim a blob too.
    deferred_reclaims: Arc<DeferredReclaims>,
    max_bytes: Option<u64>,
    max_bytes_defaulted: bool,
    budget: crate::format_records::Budget,
    process_started_unix_ms: i64,
    conn: Mutex<Connection>,
    index_acquisitions: AtomicU64,
    #[cfg(test)]
    key_lock_open_seam: Mutex<Option<PathSeam>>,
    /// Exclusive flock on this instance's staging-dir owner sentinel
    /// (`<staging_root>/.owner`). Held for the cache's lifetime so a sibling's
    /// recovery treats this instance's dir as live and never reaps it; released
    /// on drop, after which the freed sentinel lets a later run reclaim the dir
    /// regardless of PID.
    _staging_owner_lock: File,
    /// The lease owner every cache this process opens over these roots
    /// shares. Cloned into every `Lease` so a live lease keeps the owner's
    /// `<cache_root>/ovcache-1/state/processes/<owner>.lock` flock, and with it the lease's
    /// count, alive. Its queue of refused releases is drained at the start of
    /// this cache's writes; see [`Self::settle_queued_releases`].
    process: Arc<CacheProcess>,
    verify_checksums_on_read: bool,
    observer: Option<Arc<dyn Observer>>,
    /// Shared in-process budget bounding concurrent streaming fills and their
    /// aggregate on-disk staging bytes (single-process scope).
    streaming_budget: Arc<StreamingBudget>,
    /// Test-only interposition fired inside [`Self::compare_and_put`] after the
    /// row's current value has been observed and before it is written, so a
    /// test can land a competing mutation in exactly that window.
    #[cfg(any(test, feature = "test-seams"))]
    compare_and_put_seam: Mutex<Option<CompareAndPutSeam>>,
    /// Test-only faults before guarded staging or exact-row removal.
    #[cfg(any(test, feature = "test-seams"))]
    compare_and_put_fault: Mutex<Option<CompareAndPutFault>>,
    /// Test-only observation of each exact-row removal's settled result.
    #[cfg(any(test, feature = "test-seams"))]
    compare_and_remove_seam: Mutex<Option<CompareAndRemoveSeam>>,
    /// Test-only interposition fired after [`Self::remove_index_returning`]
    /// commits its row removal and before its detached caller can continue
    /// with cleanup derived from the removed value.
    #[cfg(any(test, feature = "test-seams"))]
    remove_index_returning_seam: Mutex<Option<RemoveIndexReturningSeam>>,
    /// Test-only interposition fired inside [`Self::reclaim_within`], the body
    /// [`Self::reclaim_unreferenced_cas`] and eviction's victim transactions
    /// share, after the reference and pin check and before the unlink, so a
    /// test can land a competing publication or lease in exactly that window.
    /// The write lock is held there, so the competitor has to wait for the
    /// reclaiming transaction to end.
    #[cfg(test)]
    reclaim_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired inside [`Self::drop_eviction_victims`]
    /// with a victim's CAS key, once the look without the write lock has
    /// found it unpinned and before the victim's transaction begins. Nothing
    /// holds the write lock there, so a test can land a lease or an
    /// identical-content publication after the victim list was built and
    /// before the transaction that rechecks it.
    #[cfg(test)]
    eviction_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired inside [`Self::drop_eviction_victims`]
    /// each time a page of the LRU order is selected, before that page's
    /// first victim is dropped. No write lock is held, so a test can have a
    /// sibling evict, reclaim or fill while the selected rows can go stale.
    #[cfg(test)]
    eviction_selection_seam: SeamSlot<()>,
    /// Test-only interposition fired inside [`Self::drop_eviction_victims`]
    /// with a victim's CAS key, once its `entries` row is deleted and before
    /// the transaction that deleted it checks whether another row still names
    /// the blob and reclaims it. The write lock is held there, so a sibling's
    /// eviction, publication or lease started from the seam has to wait for
    /// this victim's transaction, unlink included, to commit.
    #[cfg(test)]
    eviction_drop_seam: SeamSlot<str>,
    /// Shared with minted leases, and so with their queued releases, so tests
    /// can install a seam before drop. It fires inside a release's
    /// transaction, after the count is given back and the blob is found
    /// unreferenced, and before the unlink; see [`LeaseRelease::run`].
    #[cfg(test)]
    lease_drop_seam: Arc<Mutex<Option<ReclaimSeam>>>,
    /// Test-only interposition fired inside [`Self::put_staged_locked`] once
    /// the publishing transaction has written the index rows and immediately
    /// before the CAS file is linked, so a test can run a sibling's recovery
    /// in the window between the two.
    #[cfg(test)]
    publish_link_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only stand-in for another process holding a publication's staged
    /// copy: while set, every rename of a staged file whose name contains the
    /// string to its publication marker fails as a sharing violation would,
    /// and the counter counts the renames refused. See
    /// [`Self::hold_staged_renames`].
    #[cfg(test)]
    staged_rename_hold: Mutex<Option<(String, Arc<AtomicUsize>)>>,
    /// Test-only interposition fired inside [`Self::put_staged_locked`] once
    /// the CAS file is linked and before the publishing transaction commits,
    /// so a test can act while the file is on disk and its rows are not yet
    /// visible (a sibling settling a dead run's marker for the same blob, or a
    /// crash before COMMIT).
    #[cfg(any(test, feature = "test-seams"))]
    publish_commit_seam: Mutex<Option<PublishCommitSeam>>,
    #[cfg(any(test, feature = "test-seams"))]
    staging_write_seam: SeamSlot<str>,
    /// Test-only interposition fired inside [`Self::put_staged_locked`] when
    /// the publishing COMMIT has failed and rolled back, before the blob this
    /// call linked is reclaimed, so a test can have a sibling adopt it first.
    #[cfg(test)]
    publish_rollback_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired inside [`Self::purge_corrupt_cas`] once
    /// the purge has found the blob unpinned and immediately before it
    /// unlinks, so a test can land a sibling's lease in that window.
    #[cfg(test)]
    purge_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired when recovery has judged a sentinel dead
    /// and immediately before it unlinks the file, with the lock still held,
    /// so a test can start the path's owner taking it then.
    #[cfg(test)]
    recovery_reap_seam: Mutex<Option<PathSeam>>,
    /// Test-only interposition fired when recovery has opened a sentinel file
    /// to judge its owner and before it probes the lock, so a test can have
    /// another recovery reap it and its owner take the path first.
    #[cfg(test)]
    recovery_probe_seam: Mutex<Option<PathSeam>>,
    /// Test-only interposition fired with a candidate's key when a rowless
    /// blob is about to be rechecked and unlinked (recovery settling a crashed
    /// run's publications, or [`Self::sweep_rowless_blobs`]), once that
    /// candidate's IMMEDIATE transaction has begun on this cache's connection
    /// and before the recheck, so a test can land a sibling's publication of
    /// the same content in that window. The recheck and the unlink both
    /// happen inside that one transaction, and the unlink comes before it
    /// commits or rolls back, as in [`Self::reclaim_unreferenced_cas`].
    /// Publishers link inside their own IMMEDIATE transaction, so only the
    /// write lock orders an unlink against them.
    #[cfg(test)]
    rowless_unlink_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired with the target when a reader is about
    /// to drop a row whose blob it found missing, so a test can repoint the
    /// target in between.
    #[cfg(test)]
    orphan_drop_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired with the target when a reader is about
    /// to quarantine a blob it found corrupt, before the purge's transaction
    /// begins, so a test can repoint the target in between.
    #[cfg(test)]
    quarantine_seam: Mutex<Option<ReclaimSeam>>,
    /// Test-only interposition fired once per recovery, once it has decided
    /// which lease owners are dead and before it acts on that decision, so a
    /// test can have a live sibling take a lease in between. When there is
    /// something to act on it fires inside the IMMEDIATE transaction that
    /// acts; otherwise no transaction is open. See
    /// [`Self::recover_lease_owners`].
    #[cfg(test)]
    recovery_decision_seam: SeamSlot<()>,
    /// Shared with minted leases so a test can make a release fail, including
    /// for leases minted before it was installed. A release the fault refused
    /// is queued with this same fault, and every retry of it consults the
    /// fault again: a test can let a retry through, or keep the release
    /// failing until its owner is gone and only recovery can settle it.
    #[cfg(test)]
    lease_release_fault: Arc<Mutex<Option<LeaseReleaseFault>>>,
    /// Shared with minted leases, like the fault, so a test sees every
    /// attempt to run a release: the one made when the lease drops, on a
    /// connection of its own, and every retry a drain makes on a cache's own
    /// connection. Each attempt reports the busy timeout it runs under, which
    /// is how a test shows that a drain waits no longer than a release does,
    /// without timing anything; see [`LeaseRelease::run`]. A test installs
    /// its seam into this slot directly, under the slot's lock, so it can
    /// refuse to replace one already there.
    #[cfg(test)]
    lease_release_attempt_seam: Arc<Mutex<Option<LeaseReleaseAttemptSeam>>>,
}

pub type Cache = ByteCache;
pub type CacheEntry = ByteCacheEntry;
pub type CacheLookup = ByteCacheLookup;
pub type CachePut = ByteCachePut;
pub type CacheStatus = ByteCacheStatus;
pub type CachedObject = ByteCacheObject;

impl ByteCache {
    pub fn open(config: CacheConfig) -> Result<Self> {
        Self::open_with_options(config, CacheOptions::default())
    }

    pub fn open_with_options(config: CacheConfig, options: CacheOptions) -> Result<Self> {
        Self::open_inner(config, options, true)
    }

    /// Open the cache like [`Self::open_with_options`], but without the crash
    /// recovery and the eviction pass that an ordinary open runs before it
    /// returns. For diagnostics that must see the cache as a crash left it:
    /// [`Self::doctor`] on this handle counts what recovery *would* do, where
    /// on an ordinary handle that recovery has already run and the counts are
    /// whatever was left after it.
    ///
    /// It skips only the repair and reclamation the open would have done. A
    /// dead run's sentinel, process row and staging dir stay, as do index rows
    /// naming a missing blob, orphaned blobs, the publications a crashed run
    /// left unsettled and any stale lease counts; nothing is evicted, however
    /// far over `max_bytes` the cache is.
    ///
    /// It is not a read-only open. Everything else an ordinary open does
    /// still happens: the root and the schema are created or migrated, this
    /// handle takes its own sentinel, process row and staging dir (all
    /// released when it drops), and the handle's methods mutate as they do on
    /// any handle. An explicit [`Self::recover`] or [`Self::gc`] on it does
    /// recover or evict.
    ///
    /// Nor does it hold recovery off: any ordinary open over these roots, in
    /// this process or another, still recovers the cache while this handle
    /// inspects it, and the counts are only as current as the moment they
    /// were taken.
    /// Inspection holds `use.lock` without updating its modification time.
    pub fn open_for_inspection(config: CacheConfig, options: CacheOptions) -> Result<Self> {
        Self::open_inner(config, options, false)
    }

    /// The open sequence both [`Self::open_with_options`] and
    /// [`Self::open_for_inspection`] run; `recover_at_open` decides whether it
    /// ends with crash recovery and an eviction pass.
    fn open_inner(
        config: CacheConfig,
        options: CacheOptions,
        recover_at_open: bool,
    ) -> Result<Self> {
        // The index lives under the root, so the root carries the index's
        // filesystem requirements (advisory locks, SQLite WAL, atomic rename).
        // Every open passes here, so no opener can leave the check out.
        crate::refuse_format_named_root(&config.cache_root)?;
        let store_dir = config.store_dir();
        let allowed = options.allow_network_filesystem || fs_probe::allow_network_fs_override();
        refuse_network_root_unless(&config.cache_root, allowed)?;
        refuse_network_root_unless(&store_dir, allowed)?;
        let lock = crate::use_lock::UseLock::acquire(
            &store_dir,
            crate::use_lock::wait_for(&config.cache_root),
        )?;
        #[cfg(test)]
        lock.held();
        if recover_at_open {
            lock.stamp();
        }
        let state_dir = config.state_dir();
        fs::create_dir_all(&state_dir).map_err(map_io)?;
        let staging_parent = store_dir.join("staging");
        let locks_root = state_dir.join("locks");
        let processes_root = state_dir.join("processes");
        fs::create_dir_all(&staging_parent).map_err(map_io)?;
        fs::create_dir_all(&locks_root).map_err(map_io)?;
        fs::create_dir_all(&processes_root).map_err(map_io)?;
        // Every `Cache::open` against the same canonical state dir in this
        // process shares one `Arc<CacheProcess>`: one lease owner, so one
        // sentinel fd however many caches and leases there are, and one queue
        // of refused releases any of those caches can drain.
        //
        // Held before the staging dir below exists: the dir is named after
        // this owner, and until its `.owner` is published a sibling process's
        // staging sweep judges it by this owner's sentinel, which must
        // therefore already be held.
        let pid = std::process::id();
        let process_started_unix_ms = unix_ms();
        let canonical_state_dir = canonical_state_dir(&processes_root)?;
        let process = process_sentinel(
            &canonical_state_dir,
            &processes_root,
            pid,
            process_started_unix_ms,
        )?;
        process.hold_use_lock(lock, recover_at_open);
        // Instance-scoped staging dir: a sibling cache opening against the same
        // roots must not wipe this instance's live staging files (an in-flight
        // `StreamingPut`). Recovery reaps only loose legacy orphans and
        // instance dirs owned by a provably-dead run — never a live one's.
        let staging_root = staging_parent.join(instance_staging_name(process.owner()));
        fs::create_dir_all(&staging_root).map_err(map_io)?;
        // Until the cache owns it, a failed open removes the dir: left behind,
        // it would read as a crashed run's staging.
        let mut staging_guard = StagingDirGuard(Some(staging_root.clone()));
        // Per-instance ownership sentinel: the flock we hold marks this dir as
        // live so a sibling's reap spares it; a crashed run's sentinel is free
        // and reclaimable independent of PID (fixes the fixed-PID leak).
        let staging_owner_lock = acquire_staging_owner_lock(&staging_root)?;
        // One-shot in-place rename of legacy `cache.sqlite` to `index.sqlite`.
        let new_db_path = state_dir.join("index.sqlite");
        let legacy_db_path = state_dir.join("cache.sqlite");
        if !new_db_path.exists() && legacy_db_path.exists() {
            fs::rename(&legacy_db_path, &new_db_path).map_err(map_io)?;
            // SQLite picks up the WAL/SHM sidecars by filename; rename
            // them alongside. Missing files are normal after clean shutdown.
            for sidecar in ["cache.sqlite-wal", "cache.sqlite-shm"] {
                let from = state_dir.join(sidecar);
                if from.exists() {
                    let to_name = sidecar.replace("cache.sqlite", "index.sqlite");
                    let to = state_dir.join(to_name);
                    let _ = fs::rename(&from, &to);
                }
            }
        }
        let conn = open_index_connection(&new_db_path)?;
        migrations::migrate(&conn)?;
        migrations::ensure_entries_cas_key_index(&conn)?;
        migrations::ensure_entries_lru_index(&conn)?;
        migrations::ensure_entries_total(&conn)?;
        migrations::ensure_entries_validator_columns(&conn)?;

        // After the last step that can refuse the open: only the cache's drop
        // deletes this row, so a refused open must not have written it. The
        // row names its owner, so a recovery that finds the owner dead reaps
        // it whatever the pid, which a later process may have taken over.
        conn.execute(
            "
            INSERT OR REPLACE INTO process_leases (pid, started_unix_ms, state_root, owner)
            VALUES (?1, ?2, ?3, ?4)
            ",
            params![
                pid as i64,
                process_started_unix_ms,
                state_dir.to_string_lossy(),
                process.owner()
            ],
        )
        .map_err(map_sql)?;

        // Only an explicit size controls the default staging allowance.
        let configured = options.max_bytes.filter(|_| !options.max_bytes_defaulted);
        let streaming_budget = Arc::new(StreamingBudget::new(
            options
                .max_streaming_fills
                .unwrap_or(DEFAULT_MAX_STREAMING_FILLS),
            options
                .max_streaming_staging_bytes
                .unwrap_or_else(|| streaming_staging_budget_default(configured)),
        ));

        let cache = Self {
            state_dir,
            configured_root: config.cache_root,
            store_dir,
            staging_root,
            locks_root,
            held_file_wait_ms: AtomicU64::new(HELD_FILE_WAIT.as_millis() as u64),
            deferred_reclaims: Arc::default(),
            max_bytes: options.max_bytes,
            max_bytes_defaulted: options.max_bytes_defaulted && options.max_bytes.is_some(),
            budget: Default::default(),
            process_started_unix_ms,
            conn: Mutex::new(conn),
            index_acquisitions: AtomicU64::new(0),
            #[cfg(test)]
            key_lock_open_seam: Mutex::new(None),
            process,
            verify_checksums_on_read: options.verify_checksums_on_read,
            observer: options.observer,
            streaming_budget,
            _staging_owner_lock: staging_owner_lock,
            #[cfg(any(test, feature = "test-seams"))]
            compare_and_put_seam: Mutex::new(None),
            #[cfg(any(test, feature = "test-seams"))]
            compare_and_put_fault: Mutex::new(None),
            #[cfg(any(test, feature = "test-seams"))]
            compare_and_remove_seam: Mutex::new(None),
            #[cfg(any(test, feature = "test-seams"))]
            remove_index_returning_seam: Mutex::new(None),
            #[cfg(test)]
            reclaim_seam: Mutex::new(None),
            #[cfg(test)]
            eviction_seam: Mutex::new(None),
            #[cfg(test)]
            eviction_selection_seam: Mutex::new(None),
            #[cfg(test)]
            eviction_drop_seam: Mutex::new(None),
            #[cfg(test)]
            lease_drop_seam: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            publish_link_seam: Mutex::new(None),
            #[cfg(test)]
            staged_rename_hold: Mutex::new(None),
            #[cfg(any(test, feature = "test-seams"))]
            publish_commit_seam: Mutex::new(None),
            #[cfg(any(test, feature = "test-seams"))]
            staging_write_seam: Mutex::new(None),
            #[cfg(test)]
            publish_rollback_seam: Mutex::new(None),
            #[cfg(test)]
            purge_seam: Mutex::new(None),
            #[cfg(test)]
            recovery_reap_seam: Mutex::new(None),
            #[cfg(test)]
            recovery_probe_seam: Mutex::new(None),
            #[cfg(test)]
            rowless_unlink_seam: Mutex::new(None),
            #[cfg(test)]
            orphan_drop_seam: Mutex::new(None),
            #[cfg(test)]
            quarantine_seam: Mutex::new(None),
            #[cfg(test)]
            recovery_decision_seam: Mutex::new(None),
            #[cfg(test)]
            lease_release_fault: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            lease_release_attempt_seam: Arc::new(Mutex::new(None)),
        };
        // From here a failure drops `cache`, whose own drop removes the dir.
        staging_guard.0 = None;
        if !recover_at_open {
            // An inspection handle reports the cache as it found it, so it
            // neither recovers nor evicts, and tells the observer of no
            // recovery. Its own sentinel and staging dir are already in place,
            // so a sibling's recovery treats it as the live run it is.
            tracing::info!(
                max_bytes = cache.max_bytes,
                max_bytes_defaulted = cache.max_bytes_defaulted,
                "cache opened for inspection without recovery"
            );
            return Ok(cache);
        }
        // Bounded crash recovery before declaring the cache ready. Every open
        // runs the same recovery, however many caches this process or others
        // have open over these roots: it only ever takes back what a dead
        // owner held, so it is safe to run at any time.
        let recovery_outcome = cache.recover_internal()?;
        if let Some(observer) = cache.observer.as_ref() {
            observer
                .on_crash_recovery(recovery_outcome.rows_examined, recovery_outcome.rows_reaped);
        }
        // The cache is usable from here on; an eviction that fails only leaves
        // it over budget until the next pass, so it must not fail the open.
        if cache.max_bytes_defaulted
            && let Some(max_bytes) = cache.max_bytes
            && let Ok(total_bytes) = cache.conn().and_then(|conn| indexed_bytes(&conn))
            && total_bytes > max_bytes
        {
            tracing::warn!(
                total_bytes,
                max_bytes,
                "cache holds more than the default max_bytes; least recently used entries are evicted"
            );
        }
        cache.evict_after_commit();
        cache.budget.report(cache.max_bytes);
        cache
            .process
            .hold_application(&cache.store_dir, &options.application);
        if let Some(max_bytes) = cache.max_bytes
            && let Err(error) = cache.conn().and_then(|conn| {
                crate::format_records::record_limit(
                    &conn,
                    &cache.store_dir,
                    max_bytes,
                    cache.max_bytes_defaulted,
                )
                .map_err(map_io)
            })
        {
            tracing::warn!(path=%cache.store_dir.join("limit").display(),%error,"cache limit record could not be written");
        }
        tracing::info!(
            max_bytes = cache.max_bytes,
            max_bytes_defaulted = cache.max_bytes_defaulted,
            recovery.rows_examined = recovery_outcome.rows_examined,
            recovery.rows_reaped = recovery_outcome.rows_reaped,
            "cache opened"
        );
        Ok(cache)
    }

    pub fn status(&self) -> Result<ByteCacheStatus> {
        let budget = self.budget.refresh(&self.store_dir, &self.configured_root);
        let conn = self.conn()?;
        let (entries, total_bytes): (u64, u64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM entries",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(map_sql)?;
        let live_process_leases = conn
            .query_row("SELECT COUNT(*) FROM process_leases", [], |row| row.get(0))
            .map_err(map_sql)?;
        Ok(ByteCacheStatus {
            budget,
            cache_root: self.configured_root.clone(),
            state_dir: self.state_dir.clone(),
            entries,
            total_bytes,
            live_process_leases,
            staging_files: count_files(&self.staging_root)?,
            max_bytes: self.max_bytes,
        })
    }

    fn key_lock_path(&self, resolved_target: &str) -> PathBuf {
        self.locks_root
            .join(format!("{}.lock", sha256_hex(resolved_target.as_bytes())))
    }

    #[cfg(test)]
    fn set_key_lock_open_seam(&self, seam: PathSeam) {
        *self.key_lock_open_seam.lock().unwrap() = Some(seam);
    }

    fn lock_file_at(&self, path: &Path, create: bool) -> Result<Option<CacheKeyLock>> {
        for _ in 0..KEY_LOCK_ATTEMPTS {
            if create {
                fs::create_dir_all(&self.locks_root).map_err(map_io)?;
            }
            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .open(path)
            {
                Ok(file) => file,
                Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(map_io(e)),
            };
            #[cfg(test)]
            if let Some(seam) = self.key_lock_open_seam.lock().unwrap().clone() {
                seam(path);
            }
            file.lock_exclusive().map_err(map_io)?;
            // A concurrent cleanup can detach the inode while the writer waits.
            let guard = CacheKeyLock { file };
            if path_names_file(path, &guard.file) {
                return Ok(Some(guard));
            }
        }
        Err(Error::new(
            ErrorCode::CacheLockContention,
            format!("cache lock path kept changing: {}", path.display()),
        ))
    }

    pub fn put(&self, resolved_target: &str, bytes: &[u8]) -> Result<ByteCacheEntry> {
        self.put_validated(resolved_target, bytes, None)
    }

    /// Like [`Self::put`], recording `validator` with the row. A row written
    /// with `None` records no validator, including when it replaces one that
    /// did.
    pub fn put_validated(
        &self,
        resolved_target: &str,
        bytes: &[u8],
        validator: Option<&EntryValidator>,
    ) -> Result<ByteCacheEntry> {
        self.settle_queued_releases();
        let started = std::time::Instant::now();
        let result = self.put_at(resolved_target, bytes, validator, unix_ms());
        if let Some(observer) = self.observer.as_ref() {
            let outcome = match &result {
                Ok(_) => FillOutcome::Success,
                Err(_) => FillOutcome::Failure,
            };
            observer.on_fill(outcome, bytes.len() as u64, started.elapsed());
        }
        result
    }

    /// Fill + lease in one call. The paired [`Lease`] pins the CAS
    /// file so the caller can hand `entry.path` to a downstream
    /// reader without racing eviction.
    pub fn put_and_lease(&self, resolved_target: &str, bytes: &[u8]) -> Result<ByteCachePut> {
        let entry = self.put(resolved_target, bytes)?;
        let lease = self.lease(&entry.cas_key)?;
        Ok(ByteCachePut { entry, lease })
    }

    /// Fill from an existing local file + lease in one call. The file
    /// is copied into cache staging while hashing, then published into
    /// CAS without loading the whole body into memory.
    /// A competing publication can displace this blob before leasing, yielding `lease: None`.
    pub fn put_path_and_lease(&self, resolved_target: &str, source: &Path) -> Result<ByteCachePut> {
        self.put_path_and_lease_sized(resolved_target, source, None)
    }

    /// Like [`Self::put_path_and_lease`], rejecting a copy that differs from
    /// `expected_size` before publishing either the content key or its blob.
    /// A competing publication can displace this blob before leasing, yielding `lease: None`.
    pub fn put_path_and_lease_sized(
        &self,
        resolved_target: &str,
        source: &Path,
        expected_size: Option<u64>,
    ) -> Result<ByteCachePut> {
        self.put_path_and_lease_validated(resolved_target, source, expected_size, None)
    }

    /// Like [`Self::put_path_and_lease_sized`], recording `validator` with the
    /// row as [`Self::put_validated`] does.
    pub fn put_path_and_lease_validated(
        &self,
        resolved_target: &str,
        source: &Path,
        expected_size: Option<u64>,
        validator: Option<&EntryValidator>,
    ) -> Result<ByteCachePut> {
        self.settle_queued_releases();
        let started = std::time::Instant::now();
        let result = self.put_path_at(resolved_target, source, expected_size, validator, unix_ms());
        if let Some(observer) = self.observer.as_ref() {
            let (outcome, size) = match &result {
                Ok(entry) => (FillOutcome::Success, entry.size),
                Err(_) => (FillOutcome::Failure, 0),
            };
            observer.on_fill(outcome, size, started.elapsed());
        }
        let entry = result?;
        let lease = self.lease(&entry.cas_key)?;
        Ok(ByteCachePut { entry, lease })
    }

    /// Begin a streaming fill for `resolved_target`. Chunks written through the
    /// returned [`StreamingPut`] spool to a cache staging file (hashed
    /// incrementally); the `entries`/CAS row is published only on
    /// [`StreamingPut::commit`]. This is the streaming counterpart of
    /// [`put`](Self::put)/[`put_path_and_lease`](Self::put_path_and_lease) — a
    /// caller can tee an object's read stream into the cache without ever
    /// holding the whole body in memory. `max_bytes` caps the object size: a
    /// write past it fails the fill and the staging file is discarded on drop,
    /// so an over-cap object never allocates a whole-object buffer and never
    /// leaves a half-cached row.
    pub fn begin_streaming_put(
        self: &Arc<Self>,
        resolved_target: &str,
        max_bytes: Option<u64>,
    ) -> Result<StreamingPut> {
        // Reserve an in-flight fill slot against the shared budget before
        // spooling anything. At the concurrency limit this returns `Err`, which
        // the tee caller degrades to serving uncached — the reservation (and
        // any bytes it later charges) is released on `StreamingPut`/`Drop`.
        let reservation = self.streaming_budget.try_acquire().ok_or_else(|| {
            Error::new(
                ErrorCode::ResourceExhausted,
                "streaming cache fill concurrency limit reached; serving uncached",
            )
        })?;
        fs::create_dir_all(&self.staging_root).map_err(map_io)?;
        let now = unix_ms();
        let tmp = self.streaming_staging_path(resolved_target, now);
        let file = File::create(&tmp).map_err(map_io)?;
        Ok(StreamingPut {
            cache: Arc::clone(self),
            resolved_target: resolved_target.to_string(),
            tmp,
            file: Some(file),
            hasher: Sha256::new(),
            size: 0,
            max_bytes,
            started: std::time::Instant::now(),
            fill_reported: false,
            reservation,
            validator: None,
        })
    }

    fn put_at(
        &self,
        resolved_target: &str,
        bytes: &[u8],
        validator: Option<&EntryValidator>,
        now: i64,
    ) -> Result<ByteCacheEntry> {
        let cas_key = sha256_hex(bytes);
        fs::create_dir_all(&self.staging_root).map_err(map_io)?;
        let tmp = self.streaming_staging_path(resolved_target, now);
        write_staging_file(&tmp, bytes)?;
        let size = bytes.len() as u64;
        self.publish_staged_locked(resolved_target, cas_key, size, validator, tmp, now)
    }

    fn put_path_at(
        &self,
        resolved_target: &str,
        source: &Path,
        expected_size: Option<u64>,
        validator: Option<&EntryValidator>,
        now: i64,
    ) -> Result<ByteCacheEntry> {
        fs::create_dir_all(&self.staging_root).map_err(map_io)?;
        let tmp = self.streaming_staging_path(resolved_target, now);
        let (cas_key, size) = copy_path_to_staging_and_hash(source, &tmp, expected_size)?;
        self.publish_staged_locked(resolved_target, cas_key, size, validator, tmp, now)
    }

    /// The sequence separates concurrent fills of one key in the same millisecond.
    fn streaming_staging_path(&self, resolved_target: &str, now: i64) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        self.staging_root.join(format!(
            "{}-{}-{}-{}.stream.tmp",
            std::process::id(),
            now,
            sha256_hex(resolved_target.as_bytes()),
            seq
        ))
    }

    /// Publish a staged blob unconditionally as an evictable content row.
    fn publish_staged_locked(
        &self,
        resolved_target: &str,
        cas_key: String,
        size: u64,
        validator: Option<&EntryValidator>,
        tmp: PathBuf,
        now: i64,
    ) -> Result<ByteCacheEntry> {
        self.put_staged_locked(
            resolved_target,
            cas_key,
            size,
            validator,
            tmp,
            now,
            PublishGuard::Always,
        )?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "cache publish reported a refusal for an unguarded put",
            )
        })
    }

    /// Publish a staged blob under `resolved_target`. `guard` is evaluated
    /// inside the publishing transaction, so a compare-and-swap caller sees the
    /// compare and the write as one step against every other writer on this
    /// connection; `Ok(None)` means the guard refused and nothing was written.
    #[expect(
        clippy::too_many_arguments,
        reason = "the row's columns, its staged blob and its guard describe one publication"
    )]
    fn put_staged_locked(
        &self,
        resolved_target: &str,
        cas_key: String,
        size: u64,
        validator: Option<&EntryValidator>,
        tmp: PathBuf,
        now: i64,
        guard: PublishGuard<'_>,
    ) -> Result<Option<ByteCacheEntry>> {
        // The staged blob is renamed to this name, inside the publishing
        // transaction, before it is linked into the CAS, and the name is
        // removed once the rows commit. A crash in between leaves it naming
        // the publication in flight; see [`ByteCache::settle_crashed_staging`].
        let marker = new_publication_marker(&self.staging_root, &cas_key);
        let result = (|| -> Result<Option<ByteCacheEntry>> {
            let path = cas_path(&self.store_dir, &cas_key)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(map_io)?;
            }

            // The rows and the CAS file are published as one step: the file
            // is linked inside the IMMEDIATE transaction that writes the rows,
            // before it commits. So no connection, in this process or
            // another, ever sees a committed row whose file is not there yet;
            // recovery's missing-file repair and a reader's orphan drop act
            // only on files that are really gone. The write lock is held
            // across one hard link, as reclamation holds it across one unlink
            // (and, when the publication replaces a file it must not adopt,
            // across one more link and a rename; see [`publish_cas`]). A
            // replace Windows denies that rename moves the old file aside
            // first, which leaves the path empty for an instant under rows
            // that named the old file. The repair and the orphan drop look
            // for the file again under the write lock, so neither acts on
            // that instant; see [`replace_aside`].
            //
            // Committing first and linking after left that window open to
            // every other connection, and a sibling's recovery in it stranded
            // the blob with no row at all. Linking first and committing in a
            // separate step would strand the same rowless file on a crash in
            // between. Here only a crash between the link and the COMMIT can,
            // and the publication marker records which blob that was.
            //
            // A rename this makes can meet another process's hold on a file
            // (see `crate::fs_retry`). It is made once under the write lock;
            // a hold rolls the whole transaction back, releasing the lock
            // and the connection, and the publication is tried again after a
            // pause, until the held-file wait ends. The try after that
            // deadline is the last, and reports a hold it still meets.
            let mut conn = self.conn()?;
            let mut displaced: Option<String> = None;
            let mut keep_marker = false;
            // Whether the staged copy has been renamed to the marker, by this
            // try or an earlier one.
            let mut at_marker = false;
            let held_file_wait = self.held_file_wait();
            let mut wait = HeldWait::new(held_file_wait);
            // How many tries have met a hold so far.
            let mut tries: u32 = 0;
            // Whether `publish_cas` has logged that this publication replaces
            // a CAS file.
            let mut replace_announced = false;
            let tx_result = loop {
                let last_try = wait.expired();
                let attempt = (|| -> Result<PublishAttempt> {
                    // IMMEDIATE takes the write lock before the guard's read, so
                    // the compare and the write cannot be split by a writer on
                    // another connection either.
                    let tx = conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(map_sql)?;
                    if let PublishGuard::IfCurrent(expected) = guard {
                        let current: Option<String> = tx
                            .query_row(
                                "SELECT cas_key FROM entries WHERE resolved_target = ?1",
                                params![resolved_target],
                                |row| row.get(0),
                            )
                            .optional()
                            .map_err(map_sql)?;
                        if current.as_deref() != expected {
                            // Dropping the transaction rolls back; nothing written.
                            return Ok(PublishAttempt::Done(false));
                        }
                    }
                    // A replace that fails undoes everything from here on, but
                    // keeps the transaction to record the failure in.
                    tx.execute_batch("SAVEPOINT publication_rows")
                        .map_err(map_sql)?;
                    // The blob this row is about to stop naming. Captured before
                    // the upsert overwrites `cas_key`: nothing else ever revisits
                    // it, so leaving it behind orphans the file outside both the
                    // LRU (which walks `entries`) and the size budget.
                    let superseded: Option<String> = tx
                        .query_row(
                            "SELECT cas_key FROM entries WHERE resolved_target = ?1",
                            params![resolved_target],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(map_sql)?;
                    // The validator columns are written on insert and on
                    // replace alike, so a row never keeps a validator the
                    // bytes it names were not filled under. The record names
                    // the blob it describes, so a build without the columns
                    // that replaces the blob leaves a record readers ignore.
                    let (etag, etag_strength, mtime_ns, validator_cas_key) = match validator {
                        Some(validator) => {
                            let (etag, strength, mtime_ns) = validator.columns();
                            (etag, Some(strength), mtime_ns, Some(cas_key.as_str()))
                        }
                        None => (None, None, None, None),
                    };
                    tx.execute(
                        "
                    INSERT INTO entries (
                        resolved_target,
                        cas_key,
                        size,
                        updated_unix_ms,
                        last_access_unix_ms,
                        etag,
                        etag_strength,
                        mtime_ns,
                        validator_cas_key
                    )
                    VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(resolved_target) DO UPDATE SET
                        cas_key = excluded.cas_key,
                        size = excluded.size,
                        updated_unix_ms = excluded.updated_unix_ms,
                        last_access_unix_ms = excluded.last_access_unix_ms,
                        etag = excluded.etag,
                        etag_strength = excluded.etag_strength,
                        mtime_ns = excluded.mtime_ns,
                        validator_cas_key = excluded.validator_cas_key
                    ",
                        params![
                            resolved_target,
                            cas_key,
                            size,
                            now,
                            etag,
                            etag_strength,
                            mtime_ns,
                            validator_cas_key
                        ],
                    )
                    .map_err(map_sql)?;
                    // ON CONFLICT preserves existing lease/pin counts when
                    // the same CAS key is rewritten under a different target.
                    // `verified_at` is left alone here: whether this publication
                    // put its own checked bytes at the CAS path, or adopted a file
                    // it never read, is only known once it has linked, below. A
                    // new row starts at the column's 0, "never verified".
                    tx.execute(
                        "
                    INSERT INTO cache_entries (cas_key, size)
                    VALUES (?1, ?2)
                    ON CONFLICT(cas_key) DO UPDATE SET
                        size = excluded.size
                    ",
                        params![cas_key, size],
                    )
                    .map_err(map_sql)?;
                    displaced = superseded.filter(|key| *key != cas_key);
                    #[cfg(test)]
                    fire_seam(&self.publish_link_seam, &cas_key);
                    if !at_marker {
                        match self.rename_staged_to_marker(&tmp, &marker) {
                            Ok(()) => at_marker = true,
                            // Dropping the transaction rolls back and releases
                            // the write lock for the pause.
                            Err(error) if is_held(&error) && !last_try => {
                                return Ok(PublishAttempt::Held);
                            }
                            Err(error) => {
                                return Err(publish_rename_error(
                                    "move its staged copy to",
                                    &marker,
                                    error,
                                    held_file_wait,
                                ));
                            }
                        }
                    }
                    let created = match publish_cas(
                        &tx,
                        &marker,
                        &path,
                        &cas_key,
                        size,
                        &mut replace_announced,
                        last_try,
                    )? {
                        CasPublication::Own => true,
                        CasPublication::Adopted => false,
                        CasPublication::ReplaceFailed(error)
                            if is_held(&error.error) && !last_try =>
                        {
                            return Ok(PublishAttempt::Held);
                        }
                        CasPublication::ReplaceFailed(error) => {
                            // Undo this publication's rows, record the failure,
                            // and commit only that, so the record lands before
                            // the write lock is released: no publisher waiting
                            // for the lock, here or in another process, tries the
                            // replace again first, and every publish of the key
                            // fails at once until the cooldown ends (see
                            // [`publish_cas`]).
                            tx.execute_batch(
                                "ROLLBACK TO publication_rows; RELEASE publication_rows",
                            )
                            .map_err(map_sql)?;
                            record_failed_replace(&tx, &cas_key)?;
                            tx.commit().map_err(map_sql)?;
                            return Err(error.into_publication_error(&path, held_file_wait));
                        }
                    };
                    // From here a file this call put at the CAS path is on disk,
                    // so every failure, not just the COMMIT's, goes through the
                    // reclaim below. `tx` moves into the closure, so it has been
                    // rolled back, releasing the write lock, by the time either
                    // failure is handled.
                    let committed = (|| -> Result<()> {
                        if created {
                            // The file at the CAS path is now this publication's
                            // own staged copy, whose hash it computed: stamp it
                            // verified, and lift any tombstone, which marked the
                            // corrupt file this one replaced (or a file that is
                            // gone, if something outside this index unlinked it).
                            tx.execute(
                                "UPDATE cache_entries SET verified_at = ?2 WHERE cas_key = ?1",
                                params![cas_key, now],
                            )
                            .map_err(map_sql)?;
                            clear_tombstone(&tx, &cas_key)?;
                        }
                        #[cfg(any(test, feature = "test-seams"))]
                        fire_seam(&self.publish_commit_seam, cas_key.as_str());
                        tx.commit().map_err(map_sql)
                    })();
                    if let Err(error) = committed {
                        // The transaction rolled back and released the write lock,
                        // so a file this call linked has no row. Reclaim it unless
                        // a publisher that took the lock since has adopted it, or
                        // it replaced a blob whose rows still track the key.
                        #[cfg(test)]
                        fire_seam(&self.publish_rollback_seam, &cas_key);
                        if created {
                            match unlink_rowless_cas(&conn, &self.store_dir, &cas_key, || true) {
                                Ok(_) => {}
                                // The marker is now the only record of the blob;
                                // keep it, so a recovery that finds this run dead
                                // retries.
                                Err(reclaim) => {
                                    keep_marker = true;
                                    tracing::warn!(
                                        cas_key = cas_key.as_str(),
                                        error = %reclaim,
                                        "cache could not reclaim the blob of a publication whose commit failed"
                                    );
                                }
                            }
                        }
                        return Err(error);
                    }
                    Ok(PublishAttempt::Done(true))
                })();
                match attempt {
                    Ok(PublishAttempt::Done(published)) => break Ok(published),
                    Ok(PublishAttempt::Held) => {
                        if tries == 0 {
                            tracing::info!(
                                cas_key = cas_key.as_str(),
                                wait_ms = held_file_wait.as_millis() as u64,
                                "cache publication waits for another process to release a \
                                 file its rename needs"
                            );
                        }
                        tries += 1;
                        // Release the connection for the pause too: this
                        // process's other writers share it.
                        drop(conn);
                        wait.pause();
                        conn = match self.conn() {
                            Ok(conn) => conn,
                            Err(error) => {
                                let _ = fs::remove_file(&marker);
                                return Err(error);
                            }
                        };
                    }
                    Err(error) => break Err(error),
                }
            };
            let published = match tx_result {
                Ok(published) => published,
                Err(error) => {
                    let _ = fs::remove_file(&tmp);
                    if !keep_marker {
                        let _ = fs::remove_file(&marker);
                    }
                    return Err(error);
                }
            };
            if !published {
                drop(conn);
                // An earlier try may have moved the staged copy to the marker.
                let _ = fs::remove_file(&tmp);
                let _ = fs::remove_file(&marker);
                return Ok(None);
            }
            // The rows are committed, so the marker no longer records anything
            // a crash could strand. Best-effort: a leftover marker names a
            // tracked blob, which settling leaves alone.
            match fs::remove_file(&marker) {
                // Only with the marker gone, so the CAS path is the blob's one
                // name: on Windows the attribute is the file's, and a marker
                // naming a read-only file could not be removed by the retry.
                // Best-effort, as the attribute only turns away writers outside
                // the cache.
                Ok(()) => {
                    if let Err(error) = set_cas_read_only(&path) {
                        tracing::warn!(
                            error = %error,
                            cas_key = cas_key.as_str(),
                            "cache could not make a published CAS blob read-only"
                        );
                    }
                }
                Err(error) => tracing::warn!(
                    error = %error,
                    marker = %marker.display(),
                    "cache could not remove a committed publication's marker; \
                     the cache's drop retries"
                ),
            }

            // Reclaim the blob this row stopped naming. Done after the commit
            // and while still holding the connection, so the tracking row
            // outlives the unlink and a crash in between leaves something a
            // later pass can find.
            if let Some(displaced) = displaced {
                self.reclaim_best_effort(&conn, &displaced);
            }
            drop(conn);
            // The fill is published and readable; whatever eviction makes of
            // the budget now is not this put's outcome.
            self.evict_after_commit();
            Ok(Some(ByteCacheEntry {
                resolved_target: resolved_target.to_string(),
                cas_key,
                size,
                path,
                validator: validator.cloned(),
            }))
        })();
        // Not the marker: every path that can leave one has already removed
        // it, except a failed commit whose reclaim failed, which keeps it as
        // the only record of the rowless blob it linked.
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    pub fn get(&self, resolved_target: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.get_entry(resolved_target)?.map(|cached| cached.bytes))
    }

    /// Async wrapper for `get`: runs the blocking read on the tokio
    /// blocking pool so async callers don't park a runtime worker on
    /// `fs::read` + SHA-256 verify.
    pub async fn get_async(self: &Arc<Self>, resolved_target: &str) -> Result<Option<Vec<u8>>> {
        let cache = Arc::clone(self);
        let key = resolved_target.to_string();
        tokio::task::spawn_blocking(move || cache.get(&key))
            .await
            .map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("cache get task panicked: {err}"),
                )
            })?
    }

    /// Async wrapper for `get_entry`: runs the blocking read + verify
    /// on the tokio blocking pool.
    pub async fn get_entry_async(
        self: &Arc<Self>,
        resolved_target: &str,
    ) -> Result<Option<ByteCacheObject>> {
        let cache = Arc::clone(self);
        let key = resolved_target.to_string();
        tokio::task::spawn_blocking(move || cache.get_entry(&key))
            .await
            .map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("cache get_entry task panicked: {err}"),
                )
            })?
    }

    /// Read a cached object. **Does not** mint a [`Lease`]; consumers
    /// that hand `entry.path` to a downstream reader must call
    /// [`Cache::lookup`] instead so a lease pins the CAS file.
    pub fn get_entry(&self, resolved_target: &str) -> Result<Option<ByteCacheObject>> {
        self.get_entry_with_verification(resolved_target, self.verify_checksums_on_read)
    }

    /// Read an index value on the blocking pool, always checking its digest.
    /// A damaged blob can retain its original length with invalid
    /// bytes. Quarantine it as a miss rather than returning bytes that cannot
    /// compare equal to the row's stored CAS key.
    pub async fn get_verified_entry_async(
        self: &Arc<Self>,
        resolved_target: &str,
    ) -> Result<Option<ByteCacheObject>> {
        let cache = Arc::clone(self);
        let key = resolved_target.to_string();
        tokio::task::spawn_blocking(move || cache.get_entry_with_verification(&key, true))
            .await
            .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?
    }

    fn get_entry_with_verification(
        &self,
        resolved_target: &str,
        verify: bool,
    ) -> Result<Option<ByteCacheObject>> {
        let (result, quarantined) = self.get_entry_inner(resolved_target, verify);
        let hit = matches!(&result, Ok(Some(_)));
        tracing::debug!(cache.hit = hit, "cache lookup");
        if let Some(observer) = self.observer.as_ref() {
            let outcome = match &result {
                Ok(Some(_)) => LookupOutcome::Hit,
                Ok(None) if quarantined => LookupOutcome::CorruptQuarantine,
                Ok(None) => LookupOutcome::Miss,
                Err(_) => LookupOutcome::Miss,
            };
            observer.on_lookup(outcome);
        }
        result
    }

    fn get_entry_inner(
        &self,
        resolved_target: &str,
        verify: bool,
    ) -> (Result<Option<ByteCacheObject>>, bool) {
        match self.entry(resolved_target) {
            Ok(Some(entry)) => self.read_entry(entry, verify),
            Ok(None) => (Ok(None), false),
            Err(error) => (Err(error), false),
        }
    }

    /// Read the blob `entry` names, verifying it, and touch its target. A
    /// corrupt blob is quarantined and a missing one drops the row; either
    /// way the read is a miss. The bool reports a quarantine.
    fn read_entry(
        &self,
        entry: ByteCacheEntry,
        verify: bool,
    ) -> (Result<Option<ByteCacheObject>>, bool) {
        let read = fs::read(&entry.path).map(|bytes| {
            let intact = bytes.len() as u64 == entry.size
                && (!verify || sha256_hex(&bytes) == entry.cas_key);
            intact.then_some(bytes)
        });
        let (result, quarantined) = self.settle_blob_read(&entry, read);
        (
            result.map(|bytes| bytes.map(|bytes| ByteCacheObject { entry, bytes })),
            quarantined,
        )
    }

    /// As [`Self::read_entry`], without buffering the blob: the size comes
    /// from file metadata and the checksum, when enabled, from a hash over
    /// bounded chunks.
    fn check_entry(&self, entry: ByteCacheEntry) -> (Result<Option<ByteCacheEntry>>, bool) {
        let checked = blob_intact(&entry, self.verify_checksums_on_read);
        let (result, quarantined) =
            self.settle_blob_read(&entry, checked.map(|intact| intact.then_some(())));
        (result.map(|intact| intact.map(|()| entry)), quarantined)
    }

    /// Settle a read of the blob `entry` names: `Some` is an intact blob,
    /// whose target is touched; `None` is a corrupt one, quarantined; a
    /// missing file drops the row. The bool reports a quarantine.
    fn settle_blob_read<T>(
        &self,
        entry: &ByteCacheEntry,
        read: std::io::Result<Option<T>>,
    ) -> (Result<Option<T>>, bool) {
        match read {
            Ok(Some(value)) => match self.touch(&entry.resolved_target) {
                Ok(()) => (Ok(Some(value)), false),
                Err(error) => (Err(error), false),
            },
            Ok(None) => match self.quarantine_corrupt(entry) {
                Ok(()) => (Ok(None), true),
                Err(error) => (Err(error), true),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Backing file is gone (external deletion, or purged while a
                // sibling target sharing this CAS blob was quarantined). Drop
                // the orphaned row so it stops counting toward cache size and
                // the lookup self-heals to a clean miss rather than lingering
                // forever. Best-effort.
                let _ = self.drop_orphan_entry(entry);
                (Ok(None), false)
            }
            Err(error) => (Err(map_io(error)), false),
        }
    }

    /// Remove an `entries` row whose backing CAS file has vanished.
    fn drop_orphan_entry(&self, entry: &ByteCacheEntry) -> Result<()> {
        #[cfg(test)]
        fire_seam(&self.orphan_drop_seam, &entry.resolved_target);
        let conn = self.conn()?;
        // Only while the row still names the blob this reader found missing.
        // A sibling may have repointed the target at a linked blob since the
        // read, and deleting by target alone would drop that fresh fill.
        drop_row_of_missing_blob(&conn, &entry.resolved_target, &entry.cas_key, &entry.path)?;
        // Deliberately does NOT reclaim the blob. This runs because a reader
        // found the file missing, and an older release that commits its rows
        // before it links can still be mid-publication over the same roots.
        // Dropping `cache_entries` then leaves that publisher's blob with no
        // rows at all once it does link: unbudgeted, invisible to recovery's
        // orphan sweep, and driven by read traffic so it compounds.
        //
        // Leaving the tracking row is safe either way. A genuinely absent blob
        // has its row reclaimed by recovery at next open -- once per process
        // rather than once per read -- and a mid-flight one is superseded by
        // the publisher's own rows.
        Ok(())
    }

    fn quarantine_corrupt(&self, entry: &ByteCacheEntry) -> Result<()> {
        #[cfg(test)]
        fire_seam(&self.quarantine_seam, &entry.resolved_target);
        let conn = self.conn()?;
        // A content-hash mismatch means the CAS *file* is bad, so every other
        // `entries` row sharing this cas_key is equally corrupt. Purge the file
        // + cache_entries row regardless of those references (unless an active
        // lease pins it); the siblings then self-heal via the NotFound path on
        // next access instead of each re-detecting the corruption.
        self.purge_corrupt_cas(&conn, entry)?;
        drop(conn);
        tracing::warn!(
            cas_key = entry.cas_key.as_str(),
            size_bytes = entry.size,
            "cache row quarantined: CAS verification failed"
        );
        if let Some(observer) = self.observer.as_ref() {
            observer.on_eviction(EvictionReason::Corrupt, entry.size);
        }
        Ok(())
    }

    /// Mint a [`Lease`] for the given CAS key. Eviction skips rows
    /// with `lease_count > 0`. Returns `None` when no row exists.
    pub fn lease(&self, cas_key: &str) -> Result<Option<Lease>> {
        self.settle_queued_releases();
        let mut conn = self.conn()?;
        // Hold the cross-process writer lock through the existence probe and
        // increment. Reclamation holds the same lock through unlink.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql)?;
        if !self.count_lease(&tx, cas_key)? {
            return Ok(None);
        }
        tx.commit().map_err(map_sql)?;
        drop(conn);
        Ok(Some(self.mint_lease(cas_key)))
    }

    /// Inside the caller's IMMEDIATE transaction, count one more lease on
    /// `cas_key` for this cache's owner, if its blob is tracked, not
    /// tombstoned, and on disk. Returns whether it did.
    ///
    /// The lease counts twice, in one transaction: in its owner's `cas_leases`
    /// row, which is how recovery knows whose lease it is, and in the
    /// aggregate `cache_entries.lease_count`, which is what every eligibility
    /// check (eviction, reclamation, the purge) reads. A v2 process still
    /// running over these roots counts only in the aggregate, and keeps
    /// honouring this lease because it reads the aggregate too. So
    /// `lease_count` is never below the sum of its owners' rows; whatever it
    /// holds beyond that sum is v2 processes' leases.
    ///
    /// A tombstoned blob is a corrupt file a purge had to leave in place, so
    /// it is not leased, and neither count moves: [`Self::lookup`] of any
    /// target that still names it misses, and that caller refetches, which
    /// replaces the file.
    fn count_lease(&self, tx: &Connection, cas_key: &str) -> Result<bool> {
        let exists: i64 = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM cache_entries WHERE cas_key = ?1)",
                params![cas_key],
                |row| row.get(0),
            )
            .map_err(map_sql)?;
        if exists == 0 || is_tombstoned(tx, cas_key)? {
            return Ok(false);
        }
        let path = cas_path(&self.store_dir, cas_key)?;
        if !path.exists() {
            return Ok(false);
        }
        tx.execute(
            "
            INSERT INTO cas_leases (cas_key, owner, count) VALUES (?1, ?2, 1)
            ON CONFLICT(cas_key, owner) DO UPDATE SET count = count + 1
            ",
            params![cas_key, self.process.owner()],
        )
        .map_err(map_sql)?;
        tx.execute(
            "UPDATE cache_entries SET lease_count = lease_count + 1 WHERE cas_key = ?1",
            params![cas_key],
        )
        .map_err(map_sql)?;
        Ok(true)
    }

    /// The [`Lease`] for a count [`Self::count_lease`] committed. Called with
    /// the connection released: the observer may run arbitrary cache work.
    fn mint_lease(&self, cas_key: &str) -> Lease {
        if let Some(observer) = self.observer.as_ref() {
            observer.on_lease(1);
        }
        // The release runs on a connection of its own, opened when the lease
        // drops: a Lease can outlive the Cache, so its cleanup must not
        // capture `&self`, and the thread dropping it may be holding this
        // cache's connection. A release the index refuses is queued on the
        // lease's owner rather than lost; see `LeaseRelease`.
        let release = LeaseRelease {
            cas_key: cas_key.to_string(),
            store_dir: self.store_dir.clone(),
            deferred_reclaims: Arc::clone(&self.deferred_reclaims),
            held_file_wait: self.held_file_wait(),
            #[cfg(test)]
            lease_drop_seam: Arc::clone(&self.lease_drop_seam),
            #[cfg(test)]
            fault: Arc::clone(&self.lease_release_fault),
            #[cfg(test)]
            attempt_seam: Arc::clone(&self.lease_release_attempt_seam),
        };
        let index = self.state_dir.join("index.sqlite");
        let observer = self.observer.clone();
        Lease::new(
            cas_key.to_string(),
            None,
            self.process.clone(),
            move |lease| {
                // A copy a forked child inherited: the count is the parent's,
                // whose own copy of the lease gives it back. Released here as
                // well, it would be given back twice, and the parent's blob
                // unpinned while it still reads it.
                if lease.process.is_inherited() {
                    return;
                }
                // No index means the roots are gone, and every count with them.
                // Only a missing one: an index that cannot be looked at just
                // now still counts the lease, so the release is tried and,
                // failing, queued like any other.
                if !index_is_gone(&index)
                    && let Err(error) =
                        release_on_own_connection(&index, lease.process.owner(), &release)
                {
                    tracing::debug!(
                        cas_key = release.cas_key.as_str(),
                        error = %error,
                        "cache could not release a lease; it is queued on its owner for a retry"
                    );
                    lease.process.queue_release(release);
                }
                if let Some(o) = observer.as_ref() {
                    o.on_lease(-1);
                }
            },
        )
    }

    /// Lookup that pairs the cached entry with a [`Lease`] in one
    /// call. The lease is minted **before** the blob is checked so the
    /// CAS file is pinned against eviction for the check and every read
    /// the caller makes of `entry.path` while it holds the lease.
    ///
    /// The blob is checked as [`Self::get_entry`] checks it, but never
    /// buffered: its size comes from file metadata, and the SHA-256, when
    /// `verify_checksums_on_read` is set, from a hash over bounded chunks.
    /// A caller that wants the body in memory calls [`Self::get_entry`].
    ///
    /// The target is resolved and the blob it names is leased in one IMMEDIATE
    /// transaction, and the check then follows the leased entry rather than
    /// resolving the target again. A put that repoints the target in
    /// between therefore cannot hand back a path the lease does not pin: the
    /// lookup returns the blob it leased, which was the target's content when
    /// the lookup took effect.
    ///
    /// A target whose blob is tombstoned (found corrupt and left in place by
    /// a purge) is a miss, so the caller refetches and its publication
    /// replaces the file.
    pub fn lookup(&self, resolved_target: &str) -> Result<Option<ByteCacheLookup>> {
        self.settle_queued_releases();
        let leased = {
            let mut conn = self.conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            match entry_in(&tx, &self.store_dir, resolved_target)? {
                Some(entry) if self.count_lease(&tx, &entry.cas_key)? => {
                    tx.commit().map_err(map_sql)?;
                    Some(entry)
                }
                _ => None,
            }
        };
        let Some(entry) = leased else {
            if let Some(observer) = self.observer.as_ref() {
                observer.on_lookup(LookupOutcome::Miss);
            }
            return Ok(None);
        };
        let lease = self.mint_lease(&entry.cas_key);
        let (result, quarantined) = self.check_entry(entry);
        if let Some(observer) = self.observer.as_ref() {
            let outcome = match &result {
                Ok(Some(_)) => LookupOutcome::Hit,
                Ok(None) if quarantined => LookupOutcome::CorruptQuarantine,
                Ok(None) => LookupOutcome::Miss,
                Err(_) => LookupOutcome::Miss,
            };
            observer.on_lookup(outcome);
        }
        match result? {
            Some(entry) => Ok(Some(ByteCacheLookup {
                entry,
                lease: Some(lease),
            })),
            None => Ok(None),
        }
    }

    /// Run a GC pass. Currently equivalent to `evict_to_limit`, after the
    /// lease releases queued on this cache's owner are retried: it fails only
    /// when it cannot select victims. A blob it cannot reclaim is logged and
    /// left tracked for recovery, as on every eviction path.
    pub fn gc(&self) -> Result<()> {
        self.settle_queued_releases();
        self.evict_to_limit()
    }

    /// Dry-run recovery sweep. Returns what `recover` would touch.
    ///
    /// An ordinary open has already recovered the cache by the time this can
    /// be called, so on such a handle it reports only what has gone stale
    /// since. Call it on a handle from [`Self::open_for_inspection`] to count
    /// what a crash left for recovery.
    pub fn doctor(&self) -> Result<RecoveryOutcome> {
        self.recover_dry_run()
    }

    pub fn entry(&self, resolved_target: &str) -> Result<Option<ByteCacheEntry>> {
        entry_in(&*self.conn()?, &self.store_dir, resolved_target)
    }

    pub fn remove_index(&self, resolved_target: &str) -> Result<()> {
        self.settle_queued_releases();
        let conn = self.conn()?;
        let cas_key: Option<String> = conn
            .query_row(
                "SELECT cas_key FROM entries WHERE resolved_target = ?1",
                params![resolved_target],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql)?;
        conn.execute(
            "DELETE FROM entries WHERE resolved_target = ?1",
            params![resolved_target],
        )
        .map_err(map_sql)?;
        if let Some(key) = cas_key {
            // Best-effort: the row is already gone, which is the whole of the
            // caller's invalidation. A blob that cannot be unlinked keeps its
            // tracking row, so recovery retries it.
            self.reclaim_best_effort(&conn, &key);
        }
        Ok(())
    }

    /// Remove `resolved_target` and return the exact object its row named.
    ///
    /// The row read and delete share one IMMEDIATE transaction, so a sibling
    /// writer cannot replace the row between them. This is the removal
    /// counterpart of [`Self::compare_and_put`] for callers whose cleanup
    /// depends on the value they actually made unreachable rather than on an
    /// earlier observation.
    ///
    /// This operation is intended only for small index values. It reads and
    /// verifies the blob while holding the cache's single SQLite connection
    /// and an IMMEDIATE transaction so neither an in-process operation nor a
    /// sibling process can reclaim or replace the selected value. Do not use
    /// it to return object bodies.
    ///
    /// A missing or unreadable CAS file fails without deleting the row. A
    /// caller that must invalidate even under that corruption can fall back to
    /// [`Self::remove_index`], but cannot safely infer the missing value.
    pub fn remove_index_returning(&self, resolved_target: &str) -> Result<Option<ByteCacheObject>> {
        self.settle_queued_releases();
        let mut conn = self.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql)?;
        let Some(entry) = entry_in(&tx, &self.store_dir, resolved_target)? else {
            return Ok(None);
        };
        let ByteCacheEntry {
            cas_key,
            size,
            path,
            validator,
            ..
        } = entry;
        let bytes = fs::read(&path).map_err(map_io)?;
        // Unlike an ordinary cache read, these bytes drive a destructive
        // secondary cleanup. A same-length corruption must not be parsed into
        // a key that deletes an unrelated content row, so integrity
        // verification is unconditional here.
        if bytes.len() as u64 != size || sha256_hex(&bytes) != cas_key {
            return Err(Error::new(
                ErrorCode::Internal,
                "cache row selected for removal names corrupt content",
            ));
        }
        tx.execute(
            "DELETE FROM entries WHERE resolved_target = ?1",
            params![resolved_target],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(map_sql)?;
        self.reclaim_best_effort(&conn, &cas_key);
        drop(conn);
        #[cfg(any(test, feature = "test-seams"))]
        self.fire_remove_index_returning_seam(resolved_target);
        Ok(Some(ByteCacheObject {
            entry: ByteCacheEntry {
                resolved_target: resolved_target.to_string(),
                cas_key,
                size,
                path,
                validator,
            },
            bytes,
        }))
    }

    /// Atomically set (`new = Some`) or remove (`new = None`) the `entries` row
    /// for `resolved_target` **iff its current value equals `expected`**,
    /// returning whether the swap was applied. The stored value is
    /// content-addressed, so the row's `cas_key` (`= sha256(bytes)`) identifies
    /// it exactly — the compare is by hash, no CAS file is read.
    /// `expected = None` means "the row must currently be absent";
    /// `new = None` removes it.
    ///
    /// The compare and the mutation run in one IMMEDIATE SQLite transaction, so
    /// they are indivisible with respect to every other row mutator —
    /// including the ones that take no per-key lock ([`Self::remove_index`],
    /// [`Self::remove_prefix`], size-pressure eviction). A removal landing
    /// between them therefore refuses the swap instead of letting it succeed
    /// against a value that is no longer current, which is what a caller
    /// building a read-modify-write on this (the byte-cache availability
    /// index's fenced publication) depends on.
    pub fn compare_and_put(
        &self,
        resolved_target: &str,
        expected: Option<&[u8]>,
        new: Option<&[u8]>,
    ) -> Result<bool> {
        // An unregistered swap leaves a lock file as a conservative lookup hint.
        let path = self.key_lock_path(resolved_target);
        let Some(_registration) = self.lock_file_at(&path.with_extension("tracked-lock"), false)?
        else {
            let _lock = self.lock_file_at(&path, true)?;
            return self.compare_and_put_locked(resolved_target, expected, new);
        };
        let marker = path.with_extension("live");
        if new.is_some() {
            // The marker signals a possible publication before the row can
            // become visible. Never modify a file already at this path.
            match File::create_new(&marker) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(map_io(error)),
            }
        }
        let swapped = self.compare_and_put_locked(resolved_target, expected, new)?;
        if swapped && new.is_none() {
            // Failure leaves a conservative marker for the next lookup.
            let _ = fs::remove_file(marker);
        }
        Ok(swapped)
    }

    /// Compare and delete an index row without staging or publishing a blob.
    pub fn compare_and_delete(
        &self,
        resolved_target: &str,
        expected: Option<&[u8]>,
    ) -> Result<bool> {
        self.compare_and_put(resolved_target, expected, None)
    }

    /// Clear a registered key’s lookup marker only while its expected row is current.
    pub fn clear_marker_if_current(
        &self,
        resolved_target: &str,
        expected: Option<&[u8]>,
    ) -> Result<()> {
        let path = self.key_lock_path(resolved_target);
        let Some(_registration) = self.lock_file_at(&path.with_extension("tracked-lock"), false)?
        else {
            return Ok(());
        };
        if self.entry(resolved_target)?.map(|entry| entry.cas_key) == expected.map(sha256_hex) {
            let _ = fs::remove_file(path.with_extension("live"));
        }
        Ok(())
    }

    fn compare_and_put_locked(
        &self,
        resolved_target: &str,
        expected: Option<&[u8]>,
        new: Option<&[u8]>,
    ) -> Result<bool> {
        self.settle_queued_releases();
        let expected_cas = expected.map(sha256_hex);
        match new {
            Some(bytes) => {
                // Advisory pre-check. Refusal is the common outcome for the
                // fenced publish this exists to serve, and staging costs a
                // create + write + fsync + unlink; a mismatch visible here is
                // one the transaction would refuse anyway. It is advisory
                // only — the in-transaction guard remains authoritative, so a
                // value that changes between the two is still caught.
                if self.current_cas_key(resolved_target)? != expected_cas {
                    return Ok(false);
                }
                // Test seam: the point AFTER the row's value has been observed
                // and BEFORE it is written. A check-then-act implementation
                // acts on the observation made above; this one re-derives it
                // inside the transaction below, so a mutation landing here
                // changes the outcome of exactly one of the two.
                #[cfg(any(test, feature = "test-seams"))]
                self.fire_compare_and_put_seam(resolved_target, CompareAndPutPhase::Observed);
                #[cfg(any(test, feature = "test-seams"))]
                self.check_compare_and_put_fault(resolved_target, CompareAndPutFaultPoint::Stage)?;
                let now = unix_ms();
                let cas_key = sha256_hex(bytes);
                fs::create_dir_all(&self.staging_root).map_err(map_io)?;
                // SQLite orders the swap against concurrent content writes.
                let tmp = self.streaming_staging_path(resolved_target, now);
                write_staging_file(&tmp, bytes)?;
                let published = self.put_staged_locked(
                    resolved_target,
                    cas_key,
                    bytes.len() as u64,
                    None,
                    tmp,
                    now,
                    PublishGuard::IfCurrent(expected_cas.as_deref()),
                )?;
                #[cfg(any(test, feature = "test-seams"))]
                if published.is_some() {
                    self.fire_compare_and_put_seam(resolved_target, CompareAndPutPhase::Published);
                }
                Ok(published.is_some())
            }
            None => {
                #[cfg(any(test, feature = "test-seams"))]
                {
                    let result = self
                        .check_compare_and_put_fault(
                            resolved_target,
                            CompareAndPutFaultPoint::Remove,
                        )
                        .and_then(|()| {
                            self.compare_and_remove(resolved_target, expected_cas.as_deref())
                        });
                    self.fire_compare_and_remove_seam(resolved_target, &result);
                    result
                }
                #[cfg(not(any(test, feature = "test-seams")))]
                self.compare_and_remove(resolved_target, expected_cas.as_deref())
            }
        }
    }

    /// Run the registered compare-and-swap seam, if any.
    #[cfg(any(test, feature = "test-seams"))]
    fn fire_compare_and_put_seam(&self, resolved_target: &str, phase: CompareAndPutPhase) {
        let seam = self
            .compare_and_put_seam
            .lock()
            .ok()
            .and_then(|seam| seam.clone());
        if let Some(seam) = seam {
            seam(resolved_target, phase);
        }
    }

    /// Install a hook that runs at deterministic phases of each guarded write.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_compare_and_put_seam(&self, seam: CompareAndPutSeam) {
        *self.compare_and_put_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install portable faults for guarded staging and exact-row removal.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_compare_and_put_fault(&self, fault: CompareAndPutFault) {
        *self.compare_and_put_fault.lock().expect("fault lock") = Some(fault);
    }

    #[cfg(any(test, feature = "test-seams"))]
    fn check_compare_and_put_fault(
        &self,
        resolved_target: &str,
        point: CompareAndPutFaultPoint,
    ) -> Result<()> {
        let fault = self
            .compare_and_put_fault
            .lock()
            .expect("fault lock")
            .clone();
        match fault {
            Some(fault) => fault(resolved_target, point),
            None => Ok(()),
        }
    }

    /// Install an observer of exact-row removal results, including faults.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_compare_and_remove_seam(&self, seam: CompareAndRemoveSeam) {
        *self.compare_and_remove_seam.lock().expect("seam lock") = Some(seam);
    }

    #[cfg(any(test, feature = "test-seams"))]
    fn fire_compare_and_remove_seam(&self, resolved_target: &str, result: &Result<bool>) {
        let seam = self
            .compare_and_remove_seam
            .lock()
            .expect("seam lock")
            .clone();
        if let Some(seam) = seam {
            seam(resolved_target, result);
        }
    }

    /// Run the registered remove-and-return seam, if any.
    #[cfg(any(test, feature = "test-seams"))]
    fn fire_remove_index_returning_seam(&self, resolved_target: &str) {
        let seam = self
            .remove_index_returning_seam
            .lock()
            .ok()
            .and_then(|seam| seam.clone());
        if let Some(seam) = seam {
            seam(resolved_target);
        }
    }

    /// Install a hook that runs after an exact row removal commits.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_remove_index_returning_seam(&self, seam: RemoveIndexReturningSeam) {
        *self.remove_index_returning_seam.lock().expect("seam lock") = Some(seam);
    }

    /// The `cas_key` of `resolved_target`'s row, or `None` when it is absent.
    fn current_cas_key(&self, resolved_target: &str) -> Result<Option<String>> {
        self.conn()?
            .query_row(
                "SELECT cas_key FROM entries WHERE resolved_target = ?1",
                params![resolved_target],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql)
    }

    /// Remove `resolved_target`'s row iff its current `cas_key` equals
    /// `expected_cas`, in one transaction with the compare. The CAS blob is
    /// reclaimed after the commit, by [`Self::reclaim_unreferenced_cas`] in a
    /// transaction of its own, so the swap never waits on or fails with the
    /// unlink; an `entries` row is authoritative over the blob.
    fn compare_and_remove(
        &self,
        resolved_target: &str,
        expected_cas: Option<&str>,
    ) -> Result<bool> {
        let mut conn = self.conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql)?;
        let current: Option<String> = tx
            .query_row(
                "SELECT cas_key FROM entries WHERE resolved_target = ?1",
                params![resolved_target],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql)?;
        if current.as_deref() != expected_cas {
            return Ok(false);
        }
        let Some(cas_key) = current else {
            // The row is absent and the caller expected it absent: the
            // requested end state already holds.
            return Ok(true);
        };
        tx.execute(
            "DELETE FROM entries WHERE resolved_target = ?1",
            params![resolved_target],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(map_sql)?;
        // After the commit, in reclamation's own transaction: the blob's
        // tracking row survives until its file is gone, and the swap has
        // already been applied, so reclamation cannot fail it.
        self.reclaim_best_effort(&conn, &cas_key);
        drop(conn);
        Ok(true)
    }

    /// Whether any row's key starts with `resolved_prefix`.
    ///
    /// A half-open range on the primary key, for the reason spelled out on
    /// [`Self::remove_prefix`]: a `LIKE` over a concatenation expression cannot
    /// use the index and full-scans `entries`.
    pub fn has_any_with_prefix(&self, resolved_prefix: &str) -> Result<bool> {
        let conn = self.conn()?;
        let upper = prefix_upper_bound(resolved_prefix);
        match &upper {
            // `CAST(?2 AS TEXT)` is load-bearing here too -- see
            // [`Self::remove_prefix`].
            Some(upper) => conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM entries \
                 WHERE resolved_target >= ?1 AND resolved_target < CAST(?2 AS TEXT))",
                params![resolved_prefix, upper],
                |row| row.get(0),
            ),
            None => conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM entries WHERE resolved_target >= ?1)",
                params![resolved_prefix],
                |row| row.get(0),
            ),
        }
        .map_err(map_sql)
    }

    /// List up to `limit` indexed keys in a half-open range whose body is at
    /// least `min_size` bytes. This reads the index without opening CAS files.
    pub fn entry_keys_in_range(
        &self,
        targets: std::ops::Range<&str>,
        min_size: u64,
        limit: u32,
    ) -> Result<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT resolved_target FROM entries WHERE resolved_target >= ?1
                 AND resolved_target < ?2 AND size >= ?3 ORDER BY resolved_target LIMIT ?4",
            )
            .map_err(map_sql)?;
        stmt.query_map(
            params![targets.start, targets.end, min_size, limit],
            |row| row.get(0),
        )
        .map_err(map_sql)?
        .collect::<rusqlite::Result<_>>()
        .map_err(map_sql)
    }

    pub fn remove_prefix(&self, resolved_prefix: &str) -> Result<()> {
        self.settle_queued_releases();
        let conn = self.conn()?;
        // A half-open range on the primary key, not `LIKE ?1 || '%'`: SQLite
        // cannot use the index for a LIKE whose pattern is a concatenation
        // expression, so that form full-scans `entries` on every call --
        // including the construction-time sweep of an abandoned namespace,
        // which then rescans a warm cache forever for rows that are already
        // gone. `prefix_upper_bound` is `None` only for a prefix with no
        // successor, which degrades to a scan from the prefix onward.
        let upper = prefix_upper_bound(resolved_prefix);
        let rows = {
            let mut statement = match &upper {
                // CAST(?2 AS TEXT) is load-bearing. The bound is bytes, so
                // rusqlite binds it as a BLOB, and SQLite orders every TEXT
                // before every BLOB -- an uncast comparison is therefore always
                // true and the range degenerates to [prefix, infinity). Column
                // affinity does not rescue it: SQLite's pre-comparison
                // conversions are INTEGER/REAL <-> TEXT only, never BLOB.
                Some(_) => conn.prepare(
                    "SELECT resolved_target, cas_key FROM entries \
                     WHERE resolved_target >= ?1 AND resolved_target < CAST(?2 AS TEXT)",
                ),
                None => conn.prepare(
                    "SELECT resolved_target, cas_key FROM entries \
                     WHERE resolved_target >= ?1",
                ),
            }
            .map_err(map_sql)?;
            let map_row =
                |row: &rusqlite::Row<'_>| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
            match &upper {
                Some(upper) => statement
                    .query_map(params![resolved_prefix, upper], map_row)
                    .map_err(map_sql)?
                    .collect::<std::result::Result<Vec<_>, _>>(),
                None => statement
                    .query_map(params![resolved_prefix], map_row)
                    .map_err(map_sql)?
                    .collect::<std::result::Result<Vec<_>, _>>(),
            }
            .map_err(map_sql)?
        };
        // The range narrows the scan; `starts_with` remains the authoritative
        // filter, since the bound is a byte successor rather than a
        // collation-aware one.
        // Every row is attempted even if one fails, and the rows that did
        // delete are still reclaimed. A caller's mutation has already committed
        // at the backend by the time this runs, so aborting partway leaves the
        // remaining keys naming pre-mutation state, which is the same reason
        // the callers of this sweep run every step before reporting. The first
        // error is reported once the pass is complete.
        let mut affected: Vec<String> = Vec::new();
        let mut outcome: Result<()> = Ok(());
        for (key, cas_key) in rows {
            if !key.starts_with(resolved_prefix) {
                continue;
            }
            match conn
                .execute(
                    "DELETE FROM entries WHERE resolved_target = ?1",
                    params![key],
                )
                .map_err(map_sql)
            {
                Ok(_) => affected.push(cas_key),
                Err(error) => {
                    if outcome.is_ok() {
                        outcome = Err(error);
                    }
                }
            }
        }
        // Best-effort, as in `remove_index`: the rows are already deleted.
        for cas_key in affected {
            self.reclaim_best_effort(&conn, &cas_key);
        }
        outcome
    }

    /// Retry the lease releases queued on this cache's owner, and the reclaims
    /// this cache deferred (see [`Self::retry_deferred_reclaims`]), on this
    /// cache's own connection. Called at the start of each write (`put`,
    /// `lease`, `lookup`, the removals, `gc`, recovery), by every cache that
    /// shares the owner, so a release the index refused when its lease dropped
    /// is given back by the next write any of them makes. It is not left to
    /// pin its blob until the owner exits.
    ///
    /// Called with the connection mutex free and no transaction open on it:
    /// a release takes the write lock, and on this cache's own connection it
    /// can never be stuck behind a transaction this thread holds on it, which
    /// a second connection opened here could be. A release that still fails
    /// is queued again.
    ///
    /// The drain waits for the write lock no longer than a release on its own
    /// connection does ([`LEASE_RELEASE_BUSY_TIMEOUT`]), and the connection's
    /// own [`INDEX_BUSY_TIMEOUT`] is back in place before the caller's write
    /// begins. A release is queued because the lock was held too long, and it
    /// is usually still held when the drain comes: waiting the connection's
    /// full busy timeout there would make every write behind a held lock,
    /// `lookup` included, wait two busy timeouts before it failed instead of
    /// one. Draining is opportunistic; a release it gives up on waits for the
    /// next write.
    fn settle_queued_releases(&self) {
        let queued = self.process.take_queued_releases();
        let deferred = self.deferred_reclaims.take();
        if queued.is_empty() && deferred.is_empty() {
            return;
        }
        let mut evicted = Vec::new();
        let (unsettled, unreclaimed) = match self.conn() {
            Ok(conn) => match ReleaseBusyTimeout::set(&conn) {
                Ok(_restores) => (
                    settle_releases(&conn, self.process.owner(), queued),
                    self.retry_deferred_reclaims(&conn, deferred, &mut evicted),
                ),
                Err(_) => (queued, deferred),
            },
            Err(_) => (queued, deferred),
        };
        self.process.requeue_releases(unsettled);
        for (cas_key, reclaim) in unreclaimed {
            self.deferred_reclaims.queue(cas_key, reclaim);
        }
        // With the connection's guard dropped, as eviction reports.
        self.report_evicted(evicted);
    }

    /// Defer the reclaim of the blob `cas_key`, whose unlink just failed with
    /// `error`: most often another process's hold on Windows that outlasted
    /// the unlink's retry under the write lock (see [`crate::fs_retry`]). The
    /// caller leaves the blob tracked in `cache_entries`, so nothing is lost
    /// meanwhile but disk space.
    ///
    /// The start of each later write of this cache retries it (see
    /// [`Self::retry_deferred_reclaims`]) until [`HELD_FILE_WAIT`] has passed
    /// since it was first deferred, the longest any hold is waited out. An
    /// eviction passes the blob's size as `evicted_bytes`, and the retry that
    /// unlinks it reports those bytes as evicted, since the eviction that
    /// dropped its row could not.
    fn defer_reclaim(&self, cas_key: &str, evicted_bytes: Option<u64>, error: &std::io::Error) {
        self.deferred_reclaims.defer(
            &self.store_dir,
            cas_key,
            evicted_bytes,
            self.held_file_wait(),
            error,
        );
    }

    /// Retry each of the `deferred` reclaims once, on `conn`, and return the
    /// ones to queue again. Each retry is [`Self::reclaim_within`] in an
    /// IMMEDIATE transaction of its own, which rechecks that nothing names or
    /// holds the blob before it unlinks it.
    ///
    /// - Untracked since: dropped from the queue without touching the file.
    ///   Another pass reclaimed the blob, and whatever is at its path now is
    ///   a later publication's, which tracks it again before it is published:
    ///   only a tracking row makes the file the reclaim's to unlink.
    /// - Unlinked, or found gone: the reclaim is done. If an eviction deferred
    ///   it and this retry unlinked the file, its size goes onto `evicted`.
    /// - Named or held again: dropped from the queue. The path that drops that
    ///   last reference reclaims the blob, as it does any other.
    /// - Refused again: queued again, unless its deadline has passed, when
    ///   this retry was the last. The blob then stays tracked, and the next
    ///   recovery (every open, and [`Self::recover`]) reclaims it.
    /// - The write lock unavailable, or any other index failure: this reclaim
    ///   and the ones not yet tried are queued again without an attempt.
    fn retry_deferred_reclaims(
        &self,
        conn: &Connection,
        deferred: HashMap<String, DeferredReclaim>,
        evicted: &mut Vec<u64>,
    ) -> HashMap<String, DeferredReclaim> {
        if deferred.is_empty() {
            return deferred;
        }
        // Every writer of this cache root uses the one index under it, so the
        // IMMEDIATE transaction each retry takes below orders it against
        // every lease, publication and reclaim that could touch the blob,
        // as it does the reclaim that deferred it: the recheck under that
        // lock is the whole exclusion a reclaim needs.
        let mut unreclaimed = HashMap::new();
        let mut pending = deferred.into_iter();
        while let Some((cas_key, reclaim)) = pending.next() {
            let last = Instant::now() >= reclaim.deadline;
            let retried = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                .map_err(map_sql)
                .and_then(|tx| {
                    if !cas_is_tracked(&tx, &cas_key)? {
                        return Ok(None);
                    }
                    // One attempt: a retry runs at the start of a write, and
                    // a blob still held is retried by the next one.
                    let outcome = self.reclaim_within(&tx, &cas_key, Duration::ZERO)?;
                    // Kept and refused changed nothing, so the rollback as the
                    // transaction drops loses nothing.
                    if matches!(outcome, Reclaim::Removed { .. }) {
                        tx.commit().map_err(map_sql)?;
                    }
                    Ok(Some(outcome))
                });
            match retried {
                Ok(None) => tracing::debug!(
                    cas_key = cas_key.as_str(),
                    "cache dropped a deferred reclaim: another pass untracked the blob"
                ),
                Ok(Some(Reclaim::Removed { unlinked, .. })) => {
                    tracing::info!(
                        cas_key = cas_key.as_str(),
                        "cache reclaimed a blob whose unlink it had deferred"
                    );
                    if let Some(size) = reclaim.evicted_bytes.filter(|_| unlinked) {
                        evicted.push(size);
                    }
                }
                Ok(Some(Reclaim::Kept)) => tracing::debug!(
                    cas_key = cas_key.as_str(),
                    "cache dropped a deferred reclaim: the blob is named or held again"
                ),
                Ok(Some(Reclaim::UnlinkFailed(error))) if last => tracing::warn!(
                    cas_key = cas_key.as_str(),
                    error = %error,
                    wait_ms = self.held_file_wait().as_millis() as u64,
                    "cache stopped retrying the unlink of a blob it reclaims; the blob stays \
                     tracked, and the next recovery reclaims it"
                ),
                Ok(Some(Reclaim::UnlinkFailed(_))) => {
                    unreclaimed.insert(cas_key, reclaim);
                }
                Err(error) => {
                    tracing::debug!(
                        error = %error,
                        "cache could not retry its deferred reclaims; the next write retries them"
                    );
                    unreclaimed.insert(cas_key, reclaim);
                    unreclaimed.extend(pending.by_ref());
                    break;
                }
            }
        }
        unreclaimed
    }

    /// Report each blob size pressure removed from the disk, as
    /// [`Self::evict_to_limit`] does. Called with no connection guard held,
    /// so an observer that calls back into this cache cannot deadlock.
    fn report_evicted(&self, evicted: Vec<u64>) {
        for size in evicted {
            tracing::debug!(size_bytes = size, "cache eviction: size pressure");
            if let Some(observer) = self.observer.as_ref() {
                observer.on_eviction(EvictionReason::SizePressure, size);
            }
        }
    }

    /// Stop retrying every deferred reclaim, as their deadlines passing would:
    /// the blobs stay tracked for recovery. Stands, in a test, for a hold
    /// that outlasts the retries.
    #[cfg(test)]
    fn abandon_deferred_reclaims(&self) {
        self.deferred_reclaims.take();
    }

    /// Move every deferred reclaim's deadline to now, so its next retry is
    /// its last: a test's stand-in for the deferral running out, which leaves
    /// the cache's own held-file wait, and with it every publication's, as it
    /// is.
    #[cfg(test)]
    fn expire_deferred_reclaims(&self) {
        let now = Instant::now();
        for reclaim in self.deferred_reclaims.lock().values_mut() {
            reclaim.deadline = now;
        }
    }

    /// Write (`gc`) until no reclaim is deferred, for at most
    /// [`HELD_FILE_WAIT`], and return the keys still deferred. Each write
    /// retries a deferred reclaim once, and on Windows a scanner can still
    /// hold a blob after a test's own refusal or hold has ended, so a test
    /// that expects the reclaim to land waits for it as the cache does.
    #[cfg(test)]
    fn write_until_deferred_reclaims_land(&self) -> Vec<String> {
        let mut wait = HeldWait::new(HELD_FILE_WAIT);
        loop {
            self.gc()
                .expect("a write that retries the deferred reclaims");
            let deferred = self.deferred_reclaim_keys();
            if deferred.is_empty() || wait.expired() {
                return deferred;
            }
            wait.pause();
        }
    }

    /// The CAS keys whose reclaim is deferred, for tests.
    #[cfg(test)]
    fn deferred_reclaim_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.deferred_reclaims.lock().keys().cloned().collect();
        keys.sort();
        keys
    }

    /// [`Self::reclaim_unreferenced_cas`], for callers whose authoritative
    /// mutation has already landed, so a reclamation failure must not be
    /// reported as a failure of theirs.
    fn reclaim_best_effort(&self, conn: &Connection, cas_key: &str) {
        if let Err(error) = self.reclaim_unreferenced_cas(conn, cas_key) {
            tracing::debug!(
                cas_key,
                error = %error,
                "cache could not reclaim an unreferenced blob; its tracking row is retained for a later pass"
            );
        }
    }

    /// Reclaim a blob nothing references: **unlink the file, then drop its
    /// tracking row**.
    ///
    /// The order is the point. `cache_entries` is the only record that a blob
    /// exists, so dropping it first and crashing before the unlink leaves a
    /// file with neither an `entries` nor a `cache_entries` row — invisible to
    /// recovery and the size budget, and found only by the explicit
    /// [`Self::sweep_rowless_blobs`]. This order can instead leave a row whose
    /// file is already gone, which the next access or recovery pass
    /// re-examines and drops.
    ///
    /// # Why the check and the unlink share one IMMEDIATE transaction
    ///
    /// "Nothing references this blob" is only true for as long as nothing can
    /// make it false, and the writer that would is not necessarily in this
    /// process: sibling caches over one pair of roots are explicitly supported,
    /// and the connection mutex does not exclude them. Checked outside a
    /// transaction, a sibling can publish the same content under another
    /// target, commit its `entries` row and take a lease, all between the check
    /// and the unlink — and because [`publish_cas`] accepts an existing file,
    /// its publication is a no-op that leaves the file this call then deletes.
    /// The result is a live row, and possibly a live lease, over a missing
    /// file: at best a self-healed miss, at worst a `LocalDelegate` whose path
    /// vanishes under a reader that was promised it would not.
    ///
    /// IMMEDIATE takes SQLite's write lock at BEGIN, which is cross-process, so
    /// the two orderings are the only two: a publisher that commits first is
    /// seen by the recheck and stops the reclaim, and a publisher that arrives
    /// second waits, then republishes the file from its own staged copy. The
    /// unlink runs inside the transaction because holding the exclusion across
    /// it is the entire point; it is one bounded filesystem call on the
    /// reclamation path only.
    ///
    /// # What it returns
    ///
    /// Which of three outcomes the call met; see [`CasReclaim`]. A blob that
    /// stays on disk, because a row names it or a lease or pin holds it, is
    /// [`CasReclaim::Kept`], and a failed unlink is an error. A blob that is
    /// gone is told apart by who dropped its tracking row. Two callers can find
    /// the same key unreferenced -- two lease releases, a recovery and a lease
    /// release, two recoveries -- and the one whose transaction runs second
    /// finds no row and no file. [`cas_is_reclaimable`] cannot tell that apart
    /// from a blob that was never leased, and the missing file is tolerated,
    /// so the row's change count is what separates [`CasReclaim::Reclaimed`]
    /// from [`CasReclaim::AlreadyGone`]. A caller that counts what it
    /// reclaimed, as recovery's `rows_reaped` does, counts only the first.
    ///
    /// Eviction does not come through here. It runs the same body,
    /// [`Self::reclaim_within`], inside the transaction that drops its
    /// victim's row, so no other path can find the blob unreferenced in
    /// between (see [`Self::drop_eviction_victims`]).
    fn reclaim_unreferenced_cas(&self, conn: &Connection, cas_key: &str) -> Result<CasReclaim> {
        // `new_unchecked` because the callers hold the connection through a
        // guard rather than by `&mut`. Dropping the transaction rolls back, so
        // an error below leaves the row untouched.
        let tx =
            Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
        let reclaimed = match self.reclaim_within(&tx, cas_key, SHARING_RETRY_BUDGET)? {
            Reclaim::Kept => CasReclaim::Kept,
            Reclaim::Removed {
                untracked: true, ..
            } => CasReclaim::Reclaimed,
            Reclaim::Removed {
                untracked: false, ..
            } => CasReclaim::AlreadyGone,
            // Nothing was changed, so the rollback loses nothing, and the
            // blob stays tracked for the deferred retry.
            Reclaim::UnlinkFailed(error) => {
                self.defer_reclaim(cas_key, None, &error);
                return Err(map_io(error));
            }
        };
        tx.commit().map_err(map_sql)?;
        Ok(reclaimed)
    }

    /// The body every reclaim of a blob nothing may reference shares: inside
    /// the caller's IMMEDIATE transaction, recheck that no `entries` row names
    /// `cas_key`'s blob and no lease or pin holds it, then **unlink the file,
    /// then drop its tracking row** and lift any tombstone, for the reasons
    /// given on [`Self::reclaim_unreferenced_cas`].
    ///
    /// The caller begins the transaction and commits it, which is what lets
    /// eviction drop its victim's row, recheck and reclaim under one hold of
    /// the write lock (see [`Self::drop_eviction_victims`]). The unlink runs
    /// before that commit, as it must: holding the exclusion across it is what
    /// keeps a sibling's publication of the same content from adopting the
    /// file this call is about to delete.
    ///
    /// An error is the caller's to roll back. Every [`Reclaim`] can be
    /// committed as it stands: on [`Reclaim::UnlinkFailed`] this call has
    /// changed nothing, so the blob stays tracked for a later pass whatever
    /// else the caller's transaction commits.
    ///
    /// The unlink retries another process's hold for up to `hold_retry` (see
    /// [`remove_cas_file`]).
    fn reclaim_within(
        &self,
        tx: &Connection,
        cas_key: &str,
        hold_retry: Duration,
    ) -> Result<Reclaim> {
        debug_assert!(
            !tx.is_autocommit(),
            "a reclaim must recheck and unlink under its caller's transaction"
        );
        if !cas_is_reclaimable(tx, cas_key)? {
            return Ok(Reclaim::Kept);
        }
        // A key that is not a digest names no file this cache ever wrote, and
        // no path may be derived from it -- see `is_valid_cas_key`. Dropping
        // the tracking row is the one safe action: it reclaims the row without
        // a filesystem operation, and it keeps the sweep converging instead of
        // reconsidering an unusable row on every open.
        if !is_valid_cas_key(cas_key) {
            tracing::warn!(
                cas_key,
                "cache dropped a tracking row whose CAS key is not a SHA-256 digest \
                 without touching the filesystem"
            );
            let untracked = tx
                .execute(
                    "DELETE FROM cache_entries WHERE cas_key = ?1",
                    params![cas_key],
                )
                .map_err(map_sql)?;
            return Ok(Reclaim::Removed {
                unlinked: false,
                untracked: untracked > 0,
            });
        }
        #[cfg(test)]
        self.fire_reclaim_seam(cas_key);
        let path = cas_path(&self.store_dir, cas_key)?;
        // A missing file is tolerated, so a tracking row whose file is
        // already gone still converges: the row is dropped below either way.
        let unlinked = match remove_cas_file(&path, hold_retry) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Ok(Reclaim::UnlinkFailed(error)),
        };
        let untracked = tx
            .execute(
                "DELETE FROM cache_entries WHERE cas_key = ?1",
                params![cas_key],
            )
            .map_err(map_sql)?;
        clear_tombstone(tx, cas_key)?;
        Ok(Reclaim::Removed {
            unlinked,
            untracked: untracked > 0,
        })
    }

    /// Run the registered reclamation seam, if any.
    #[cfg(test)]
    fn fire_reclaim_seam(&self, cas_key: &str) {
        fire_seam(&self.reclaim_seam, cas_key);
    }

    /// Install a reclamation seam. See [`Self::reclaim_seam`].
    #[cfg(test)]
    fn set_reclaim_seam(&self, seam: ReclaimSeam) {
        *self.reclaim_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a final-lease reclamation seam, including for existing leases.
    #[cfg(test)]
    fn set_lease_drop_seam(&self, seam: ReclaimSeam) {
        *self.lease_drop_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Shorten (or lengthen) how long a publication waits for a held file, and
    /// a deferred reclaim is retried.
    #[cfg(test)]
    fn set_held_file_wait(&self, wait: Duration) {
        self.held_file_wait_ms
            .store(wait.as_millis() as u64, Ordering::Relaxed);
    }

    /// How long a publication waits for a held file, and a deferred reclaim is
    /// retried; see [`HELD_FILE_WAIT`].
    fn held_file_wait(&self) -> Duration {
        Duration::from_millis(self.held_file_wait_ms.load(Ordering::Relaxed))
    }

    /// Hold every staged copy of `resolved_target` against its rename to a
    /// publication marker, as a scanner holding the freshly written file
    /// would, until [`Self::release_staged_renames`]. Returns the count of
    /// renames refused.
    #[cfg(test)]
    fn hold_staged_renames(&self, resolved_target: &str) -> Arc<AtomicUsize> {
        let attempts = Arc::new(AtomicUsize::new(0));
        *self.staged_rename_hold.lock().expect("seam lock") = Some((
            sha256_hex(resolved_target.as_bytes()),
            Arc::clone(&attempts),
        ));
        attempts
    }

    /// End [`Self::hold_staged_renames`].
    #[cfg(test)]
    fn release_staged_renames(&self) {
        *self.staged_rename_hold.lock().expect("seam lock") = None;
    }

    /// Rename a publication's staged copy `tmp` to its `marker`.
    fn rename_staged_to_marker(&self, tmp: &Path, marker: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(attempts) = self
            .staged_rename_hold
            .lock()
            .ok()
            .and_then(|hold| hold.clone())
            .filter(|(target_hash, _)| tmp.to_string_lossy().contains(target_hash.as_str()))
            .map(|(_, attempts)| attempts)
        {
            attempts.fetch_add(1, Ordering::SeqCst);
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                SeamHold,
            ));
        }
        fs::rename(tmp, marker)
    }

    /// Install a publish seam. See [`Self::publish_link_seam`].
    #[cfg(test)]
    fn set_publish_link_seam(&self, seam: ReclaimSeam) {
        *self.publish_link_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a hook that runs once a publication's blob is linked into the
    /// CAS and before its rows commit, with the publishing transaction and the
    /// write lock held. Dependent-crate tests use it to crash a process in
    /// exactly that window.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_publish_commit_seam(&self, seam: PublishCommitSeam) {
        *self.publish_commit_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Pause a streaming fill immediately before it writes to its staging file.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_staging_write_seam(&self, seam: Arc<dyn Fn(&str) + Send + Sync>) {
        *self.staging_write_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a failed-commit publish seam. See [`Self::publish_rollback_seam`].
    #[cfg(test)]
    fn set_publish_rollback_seam(&self, seam: ReclaimSeam) {
        *self.publish_rollback_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a corrupt-blob purge seam. See [`Self::purge_seam`].
    #[cfg(test)]
    fn set_purge_seam(&self, seam: ReclaimSeam) {
        *self.purge_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a sentinel-reap seam. See [`Self::recovery_reap_seam`].
    #[cfg(test)]
    fn set_recovery_reap_seam(&self, seam: PathSeam) {
        *self.recovery_reap_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a sentinel-probe seam. See [`Self::recovery_probe_seam`].
    #[cfg(test)]
    fn set_recovery_probe_seam(&self, seam: PathSeam) {
        *self.recovery_probe_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a rowless-unlink seam. See [`Self::rowless_unlink_seam`].
    #[cfg(test)]
    fn set_rowless_unlink_seam(&self, seam: ReclaimSeam) {
        *self.rowless_unlink_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install an orphan-drop seam. See [`Self::orphan_drop_seam`].
    #[cfg(test)]
    fn set_orphan_drop_seam(&self, seam: ReclaimSeam) {
        *self.orphan_drop_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a quarantine seam. See [`Self::quarantine_seam`].
    #[cfg(test)]
    fn set_quarantine_seam(&self, seam: ReclaimSeam) {
        *self.quarantine_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a recovery-decision seam. See [`Self::recovery_decision_seam`].
    #[cfg(test)]
    fn set_recovery_decision_seam(&self, seam: Arc<dyn Fn(&()) + Send + Sync>) {
        *self.recovery_decision_seam.lock().expect("seam lock") = Some(seam);
    }

    /// Install a lease-release fault, including for existing leases. See
    /// [`Self::lease_release_fault`].
    #[cfg(test)]
    fn set_lease_release_fault(&self, fault: LeaseReleaseFault) {
        *self.lease_release_fault.lock().expect("seam lock") = Some(fault);
    }

    /// The recovery `Cache::open` runs, for tests that drive it on an open
    /// cache. Every open runs the same one, and so does [`Self::recover`];
    /// there is no longer a recovery that only a process's first open of a
    /// cache root runs.
    #[cfg(test)]
    fn recover_as_first_open(&self) -> Result<RecoveryOutcome> {
        self.recover_internal()
    }

    /// Drop `entry`'s row and remove the CAS blob it names, known to be
    /// corrupt. Unlike [`Self::reclaim_unreferenced_cas`], this ignores other
    /// `entries` rows referencing the key — a content-hash mismatch means the
    /// file is bad for all of them. The only thing that stays our hand is an
    /// active lease/pin: we can't yank a file out from under a reader
    /// mid-stream, so we leave it (new lookups still miss because this
    /// target's row is gone).
    ///
    /// # Tombstones
    ///
    /// A corrupt file left in place, because a lease or pin holds it or its
    /// unlink fails, is tombstoned in the same transaction that drops the
    /// row. The pinned case is not rare: `lookup` leases the blob before it
    /// reads it, so its own lease always stops its own purge, and when another
    /// target still names the blob, releasing that lease reclaims nothing
    /// either. Without the tombstone the refetch the dropped row causes would
    /// publish the same content, meet the corrupt file at the CAS path, and
    /// adopt it. With it, that publication replaces the file (see
    /// [`publish_cas`]), and until then no lookup leases the blob, so a
    /// sibling target that shares it misses and refetches too. A purge that
    /// does unlink the file lifts any tombstone along with the tracking row.
    ///
    /// The row drop, the pin check, the unlink and the untrack share one
    /// IMMEDIATE transaction, as in [`Self::reclaim_unreferenced_cas`]: a
    /// sibling's `lease()` takes the same cross-process write lock, so it
    /// either commits first and stops the purge, or waits and then finds no
    /// tracking row. The row is dropped only while it still names the corrupt
    /// blob, so a sibling's repoint of the target to a good blob survives.
    fn purge_corrupt_cas(&self, conn: &Connection, entry: &ByteCacheEntry) -> Result<()> {
        let cas_key = entry.cas_key.as_str();
        // Dropping the transaction rolls back, so every early exit below
        // leaves the rows untouched.
        let tx =
            Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
        tx.execute(
            "DELETE FROM entries WHERE resolved_target = ?1 AND cas_key = ?2",
            params![entry.resolved_target, cas_key],
        )
        .map_err(map_sql)?;
        let pinned: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(lease_count + pin_count), 0) FROM cache_entries WHERE cas_key = ?1",
                params![cas_key],
                |row| row.get(0),
            )
            .map_err(map_sql)?;
        if pinned > 0 {
            mark_tombstone(&tx, cas_key)?;
            tx.commit().map_err(map_sql)?;
            return Ok(());
        }
        #[cfg(test)]
        fire_seam(&self.purge_seam, cas_key);
        // Unlink before untracking, as in `reclaim_unreferenced_cas`: the
        // `cache_entries` row is the only record the blob exists, so dropping
        // it first and failing the unlink strands a known-corrupt file with no
        // row -- past recovery's orphan query, which reads `cache_entries`.
        // And unlink before COMMIT: the write lock is what keeps a sibling's
        // lease out until the file is gone.
        debug_assert!(
            !tx.is_autocommit(),
            "the purge must unlink under its transaction"
        );
        let path = cas_path(&self.store_dir, cas_key)?;
        match remove_cas_file(&path, SHARING_RETRY_BUDGET) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                // Keep the row drop: the target stops resolving to the corrupt
                // blob, so later reads miss and refetch instead of failing on
                // it again. The blob stays tracked, and tombstoned, so the
                // refetch replaces it meanwhile; and its reclaim is deferred,
                // so it goes once no other row names it.
                mark_tombstone(&tx, cas_key)?;
                tx.commit().map_err(map_sql)?;
                self.defer_reclaim(cas_key, None, &error);
                return Err(map_io(error));
            }
        }
        tx.execute(
            "DELETE FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
        )
        .map_err(map_sql)?;
        clear_tombstone(&tx, cas_key)?;
        tx.commit().map_err(map_sql)?;
        Ok(())
    }

    fn touch(&self, resolved_target: &str) -> Result<()> {
        self.conn()?
            .execute(
                "UPDATE entries SET last_access_unix_ms = ?2 WHERE resolved_target = ?1",
                params![resolved_target, unix_ms()],
            )
            .map_err(map_sql)?;
        Ok(())
    }

    /// Evict least recently used rows until the indexed bytes fit
    /// `max_bytes`, reclaiming each blob a victim was the last to name in the
    /// transaction that drops the victim's row.
    ///
    /// # What it reports
    ///
    /// `on_eviction(SizePressure, size)` feeds `cache_evicted_bytes_total`, so
    /// it fires once for each blob size pressure actually removed from the
    /// disk, with that blob's size. Dropping a victim's row is not enough.
    /// Another target may still name the blob, and its unlink may fail; each
    /// time the bytes stay on disk, and counting them would make the metric
    /// over-count exactly when the cache is under pressure. A blob leased
    /// after its victim was selected does not even lose its row: the victim's
    /// transaction checks the pin again under the write lock and passes the
    /// victim over.
    ///
    /// Who reports a blob is settled by the transaction that removes it.
    /// [`Self::drop_eviction_victims`] drops each victim's row, checks for
    /// another row naming the blob and, finding none, unlinks and untracks the
    /// blob, all under one hold of the write lock, and pushes the blob exactly
    /// when that transaction removed it. No other writer runs between the
    /// last reference going and the unlink, so no other path ever finds the
    /// blob unreferenced first. With the row drop and the reclaim in separate
    /// transactions, a blob could be counted wrongly in two ways:
    ///
    /// - A sibling's open-time recovery, or the release of a lease taken and
    ///   dropped in between, reclaimed the blob first. Either the evicter
    ///   reported a blob it had not unlinked, or no evicter reported it.
    /// - A sibling's fill of the same content adopted the file in between,
    ///   and a sibling evicter evicted that fill and reported the blob. This
    ///   evicter then unlinked the file and reported the same bytes again.
    ///
    /// Each removal of a blob from the disk is reported once, by the evicter
    /// whose transaction removed it.
    ///
    /// # What it returns
    ///
    /// Only a failure of the pass itself: reading the indexed total or the
    /// LRU order, or a victim's transaction failing anywhere but the unlink.
    /// That victim's transaction rolls back and the pass stops, and the blobs
    /// of the victims already evicted are still reported before it returns.
    ///
    /// A failed unlink is deferred and skipped, never returned. The victim's
    /// row drop commits regardless, the blob stays tracked in `cache_entries`,
    /// and the cache's next writes retry the unlink and report the bytes once
    /// they leave the disk (see [`Self::defer_reclaim`]), so the error would
    /// tell the caller nothing it could act on. It would not stop anything
    /// either: the remaining victims are still evicted.
    ///
    /// Callers whose own work has already committed go one step further and
    /// log any failure too; see [`Self::evict_after_commit`].
    fn evict_to_limit(&self) -> Result<()> {
        let budget = self.budget.refresh(&self.store_dir, &self.configured_root);
        let Some(max_bytes) = budget.effective_limit(self.max_bytes) else {
            return Ok(());
        };

        // Evict under the mutex, one IMMEDIATE transaction per victim. The
        // size of each blob a victim's transaction removed is collected as
        // that transaction commits, so a failure partway through still
        // reports the blobs already gone.
        let mut evicted: Vec<u64> = Vec::new();
        let outcome = self
            .conn()
            .and_then(|conn| self.drop_eviction_victims(&conn, max_bytes, &mut evicted));

        // The guard dropped with the statement above, before the observer
        // runs, so an observer that calls back into this cache cannot
        // deadlock on the connection.
        self.report_evicted(evicted);
        outcome
    }

    /// [`Self::evict_to_limit`] for a caller whose own work has already
    /// committed: a `put` whose rows are published, or an open whose recovery
    /// has finished. Any failure is logged, not returned.
    ///
    /// The caller's result is already true -- the fill is readable, the cache
    /// is usable -- and returning an eviction error would make it report
    /// failure for work that succeeded: a filler would serve the bytes uncached
    /// and fetch them again next time, and a host would refuse to open a cache
    /// that is fine. That holds for a failed selection as much as for a failed
    /// victim's transaction. What realistically fails there is SQLite's write
    /// lock staying busy past `busy_timeout`, which costs only this pass: a
    /// cache left over its budget is evicted again by the next fill, `gc` or
    /// open. Only [`Self::gc`], whose whole job is eviction, returns it.
    fn evict_after_commit(&self) {
        if let Err(error) = self.evict_to_limit() {
            tracing::warn!(
                error = %error,
                "cache eviction failed after a committed change; the cache may stay over its \
                 size budget until the next pass"
            );
        }
    }

    /// Evict `entries` rows in least recently used order, skipping leased and
    /// pinned blobs, until the indexed bytes fit `max_bytes`, and reclaim each
    /// blob a dropped row was the last to name. The size of every blob this
    /// removes from the disk is pushed onto `evicted` as its victim's
    /// transaction commits, so the caller reports what was evicted even if
    /// this fails partway through.
    ///
    /// # A page at a time
    ///
    /// Each page holds at most `EVICTION_PAGE_ROWS` consecutive candidates
    /// from the LRU index, so reaching the budget leaves at most one page
    /// partially used. The last LRU key at the start bounds the walk so it
    /// finishes even as siblings move rows beyond it. Each page and its byte
    /// total share a read snapshot. Each victim's transaction handles rows
    /// that go stale after the page was read.
    ///
    /// # One transaction per victim
    ///
    /// Each victim's pin check, row drop, reference check and reclaim share
    /// one IMMEDIATE transaction, and only that victim's: the write lock is
    /// taken and released per row, never held across the victim list, so a
    /// sibling's lookup or fill waits behind one victim at most. That is the
    /// row drop and, when the blob goes with it, one unlink attempt, as every
    /// unlink under the write lock is (see [`remove_cas_file`]). A reclaim in
    /// a transaction of its own would hold the lock across the same unlink.
    ///
    /// The victims are selected outside the write lock, and sibling caches
    /// over these roots, on connections of their own, evict, fill, repoint
    /// targets and take leases meanwhile. Under the lock each step of a
    /// victim reads the index as it is, with no other writer between the
    /// steps:
    ///
    /// - The pin check sees every lease committed before it. A lease taken
    ///   later waits for this transaction to end, and then finds the blob
    ///   either kept, because another row names it, or gone, and misses: never
    ///   a path that is about to vanish.
    /// - The row is dropped only while it still names the blob selected. A
    ///   sibling may have repointed the target at another blob since, leased
    ///   or not, which the pin check never looked at. That row is not this
    ///   victim, and the blob the repoint displaced was the repoint's to
    ///   reclaim.
    /// - Two evicters that each drop one of two rows sharing a blob cannot
    ///   both find the other row gone -- drop, drop, check, check -- since
    ///   each drop and its check run with no other writer between them.
    ///   Exactly one of them sees the blob's last reference go.
    /// - Nothing lands between that last reference going and the unlink. A
    ///   fill of the same content either commits first, and its row keeps the
    ///   blob, or waits, finds the file gone and links its own copy. Were the
    ///   reclaim a transaction of its own, such a fill could adopt the file in
    ///   between, and a sibling evicter evict and report it before this pass
    ///   unlinked the file and reported the same bytes again.
    ///
    /// So a victim's blob is pushed exactly when the victim's own transaction
    /// unlinked its file. A blob whose file was already missing is only
    /// untracked, not pushed: its bytes left the disk some other way (a
    /// purge, an earlier eviction whose COMMIT failed after its unlink, a file
    /// removed from outside the cache). Bytes another writer removed are never
    /// pushed here.
    ///
    /// A failed unlink keeps the blob tracked and defers its reclaim, and the
    /// row drop commits all the same: the target is evicted, and the deferred
    /// retry unlinks the blob and reports its bytes. Any other failure inside
    /// a victim's transaction rolls its row drop back with it and ends the
    /// pass.
    fn drop_eviction_victims(
        &self,
        conn: &Connection,
        max_bytes: u64,
        evicted: &mut Vec<u64>,
    ) -> Result<()> {
        // Zero also evicts empty entries, which the byte total cannot detect.
        let within_limit = |total| max_bytes != 0 && total <= max_bytes;
        if within_limit(indexed_bytes(conn)?) {
            return Ok(());
        }
        let Some(end) = lru_end(conn)? else {
            return Ok(());
        };
        let mut after = LRU_START;
        let mut total_bytes;
        'walk: loop {
            // A sibling can remove a row from an unread page. Read its total
            // and candidates together so the missing row's bytes are gone
            // from both. Release the WAL snapshot before any BEGIN IMMEDIATE.
            let snapshot = conn.unchecked_transaction().map_err(map_sql)?;
            total_bytes = indexed_bytes(&snapshot)?;
            if within_limit(total_bytes) {
                break;
            }
            let page = lru_page(&snapshot, after, end)?;
            snapshot.commit().map_err(map_sql)?;
            #[cfg(test)]
            fire_seam(&self.eviction_selection_seam, &());
            let Some(last) = page.last() else { break };
            // Advance past every position in this page, including leased or
            // pinned rows, so the pass never revisits the same position.
            after = last.cursor;
            let last_page = after == end || (page.len() as i64) < EVICTION_PAGE_ROWS;
            for LruRow {
                resolved_target,
                cas_key,
                size,
                ..
            } in page
            {
                if within_limit(total_bytes) {
                    break 'walk;
                }
                // Skip rows with live leases — eviction must not yank
                // bytes a `Lease` holder is still using. Looked at first without
                // the write lock: a cache stuck over budget walks every pinned row
                // on every fill, and taking the cross-process lock for each would
                // contend with siblings' writes and lease releases for nothing.
                if cas_is_pinned(conn, &cas_key)? {
                    continue;
                }
                #[cfg(test)]
                fire_seam(&self.eviction_seam, cas_key.as_str());
                // `new_unchecked` because the caller holds the connection through
                // a guard rather than by `&mut`. Dropping the transaction rolls
                // back, so every early exit below leaves the victim's row in place.
                let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                // And again under the lock, which a lease taken since the look
                // above is ordered against.
                if cas_is_pinned(&tx, &cas_key)? {
                    continue;
                }
                // Only while the row still names the blob just found unpinned.
                let removed = tx
                    .execute(
                        "DELETE FROM entries WHERE resolved_target = ?1 AND cas_key = ?2",
                        params![resolved_target, cas_key],
                    )
                    .map_err(map_sql)?;
                // The victims were selected outside the write lock, and the row
                // may have changed since. A sibling cache over these roots, on a
                // connection of its own, can select the same victims from the
                // same snapshot, and when its DELETE lands first this one matches
                // nothing: the row, and the blob behind it, were that evicter's to
                // reclaim and report. Or a sibling's fill has repointed the target
                // at another blob since, which the pin check above never looked at
                // and which may well be leased. That row is not the one this pass
                // selected. Dropping it would evict a target, leased or not, on
                // the strength of another blob's pin check; and the blob selected
                // was the repoint's to reclaim once the target stopped naming it,
                // so its bytes are not this pass's to report.
                //
                // The running total is stale too. A sibling freed bytes this pass
                // never counted, a repoint changed the target's size, and fills
                // may have landed since the snapshot, so it is read again rather
                // than adjusted. Subtracting this victim's size would count bytes
                // this pass did not free: with a fill landed in between, that can
                // read as within budget while the cache is still over it, and stop
                // the pass early.
                if removed == 0 {
                    total_bytes = indexed_bytes(&tx)?;
                    continue;
                }
                #[cfg(test)]
                fire_seam(&self.eviction_drop_seam, cas_key.as_str());
                // The reference check and the reclaim run in the transaction that
                // dropped the row, so neither a sibling's drop of another row
                // naming the blob nor a publication of the same content falls
                // between the drop and the unlink. A blob several victims share is
                // reclaimed, and pushed, once: by the last of them to drop.
                let removed_blob = match self.reclaim_within(&tx, &cas_key, SHARING_RETRY_BUDGET)? {
                    // Only bytes this transaction unlinked are size pressure's. A
                    // blob already gone, whose tracking row this only untracks,
                    // left the disk some other way: a purge of a sibling target,
                    // an earlier eviction whose COMMIT failed after its unlink, or
                    // a file removed from outside the cache. Reporting it here
                    // would count bytes this pass did not free.
                    Reclaim::Removed { unlinked, .. } => unlinked,
                    // Another row still names the blob. No lease or pin holds it:
                    // that was checked under this same lock.
                    Reclaim::Kept => false,
                    // Tracked still, and reported as evicted by the deferred
                    // retry that unlinks it.
                    Reclaim::UnlinkFailed(error) => {
                        self.defer_reclaim(&cas_key, Some(size), &error);
                        false
                    }
                };
                tx.commit().map_err(map_sql)?;
                total_bytes = total_bytes.saturating_sub(size);
                if removed_blob {
                    evicted.push(size);
                }
            }
            if within_limit(total_bytes) || last_page {
                break;
            }
        }
        // A lease can keep a candidate on disk, and a sibling can move a row
        // past this pass's endpoint. A later eviction pass considers them again.
        if total_bytes > max_bytes {
            tracing::warn!(
                total_bytes,
                max_bytes,
                "cache is over its size budget after eviction: remaining rows may be lease-pinned or may have moved past the endpoint during the pass"
            );
        }
        Ok(())
    }
}

/// What [`ByteCache::reclaim_unreferenced_cas`] found and did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CasReclaim {
    /// This call dropped the blob's tracking row, and unlinked its file if one
    /// was still there.
    Reclaimed,
    /// Nothing named or held the blob, and its tracking row was already gone:
    /// another caller reclaimed it first. Any file still at its path was
    /// unlinked, so the blob is gone either way, but this call is not the one
    /// that untracked it.
    AlreadyGone,
    /// An `entries` row names the blob, or a lease or pin holds it, so it
    /// stays, tracking row and file both.
    Kept,
}

/// What [`ByteCache::reclaim_within`] found and did, inside a transaction its
/// caller commits.
#[derive(Debug)]
enum Reclaim {
    /// An `entries` row names the blob, or a lease or pin holds it. Nothing
    /// was changed.
    Kept,
    /// Nothing named or held the blob, and this call removed what was left of
    /// it: `unlinked` if a file was at its path, `untracked` if a tracking row
    /// was there to drop. Neither means another caller removed both first.
    Removed { unlinked: bool, untracked: bool },
    /// Nothing named or held the blob, but its unlink failed. Nothing was
    /// changed, so the file and its tracking row both stay for a later pass.
    UnlinkFailed(std::io::Error),
}

/// The reclaims a cache and its leases deferred because their unlink failed,
/// by CAS key; see [`ByteCache::defer_reclaim`].
#[derive(Debug, Default)]
pub(crate) struct DeferredReclaims(Mutex<HashMap<String, DeferredReclaim>>);

impl DeferredReclaims {
    /// The queue. A panic while it was held leaves at worst a reclaim queued
    /// twice or not at all, which recovery covers, so a poisoned queue is used
    /// as it stands.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, DeferredReclaim>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queue the reclaim of `cas_key` under `store_dir`, whose unlink failed
    /// with `error`, to be retried for `wait`; logged the first time.
    fn defer(
        &self,
        store_dir: &Path,
        cas_key: &str,
        evicted_bytes: Option<u64>,
        wait: Duration,
        error: &std::io::Error,
    ) {
        let first = self.queue(
            cas_key.to_owned(),
            DeferredReclaim {
                evicted_bytes,
                deadline: Instant::now() + wait,
            },
        );
        if first {
            tracing::warn!(
                cas_key,
                path = %cas_path(store_dir, cas_key)
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                error = %error,
                wait_ms = wait.as_millis() as u64,
                "cache could not unlink a blob it reclaims; the blob stays tracked, and the \
                 cache's next writes retry the unlink"
            );
        }
    }

    /// Queue `reclaim` for `cas_key`, merged with one already queued: the
    /// earlier deadline, and the eviction's size if either has one. Returns
    /// whether none was queued.
    fn queue(&self, cas_key: String, reclaim: DeferredReclaim) -> bool {
        match self.lock().entry(cas_key) {
            std::collections::hash_map::Entry::Occupied(mut queued) => {
                let queued = queued.get_mut();
                queued.deadline = queued.deadline.min(reclaim.deadline);
                queued.evicted_bytes = queued.evicted_bytes.or(reclaim.evicted_bytes);
                false
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(reclaim);
                true
            }
        }
    }

    /// Take every queued reclaim, to retry them.
    fn take(&self) -> HashMap<String, DeferredReclaim> {
        std::mem::take(&mut *self.lock())
    }
}

/// A reclaim whose unlink failed; see [`ByteCache::defer_reclaim`].
#[derive(Clone, Copy, Debug)]
struct DeferredReclaim {
    /// The blob's size, when an eviction deferred it: the retry that unlinks
    /// the file reports these bytes as evicted.
    evicted_bytes: Option<u64>,
    /// When the retries stop: [`HELD_FILE_WAIT`] after the first failure. The
    /// first retry at or after it is the last.
    deadline: Instant,
}

const INDEXED_BYTES_SQL: &str = "SELECT bytes FROM entries_total WHERE rowid = 1";

const EVICTION_PAGE_ROWS: i64 = 32;
const LRU_END_SQL: &str = "
    SELECT last_access_unix_ms, updated_unix_ms, rowid FROM entries
    ORDER BY last_access_unix_ms DESC, updated_unix_ms DESC, rowid DESC
    LIMIT 1
";
// Give the rowid bounds the collation of the index's implicit rowid key.
// SQLite can then seek past earlier rows even when both timestamps tie.
const LRU_PAGE_SQL: &str = "
    SELECT resolved_target, cas_key, size, last_access_unix_ms, updated_unix_ms, rowid
    FROM entries
    WHERE (last_access_unix_ms, updated_unix_ms, rowid) > (?1, ?2, ?3 COLLATE BINARY)
      AND (last_access_unix_ms, updated_unix_ms, rowid) <= (?4, ?5, ?6 COLLATE BINARY)
    ORDER BY last_access_unix_ms ASC, updated_unix_ms ASC, rowid ASC
    LIMIT ?7
";
// Start before every row. The strict comparison could exclude only a row
// with both timestamps and its rowid at i64::MIN. Cache writers use
// auto-assigned rowids, so they never produce that rowid.
const LRU_START: (i64, i64, i64) = (i64::MIN, i64::MIN, i64::MIN);

struct LruRow {
    resolved_target: String,
    cas_key: String,
    size: u64,
    cursor: (i64, i64, i64),
}

fn lru_end(conn: &Connection) -> Result<Option<(i64, i64, i64)>> {
    conn.query_row(LRU_END_SQL, [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })
    .optional()
    .map_err(map_sql)
}

fn lru_page(
    conn: &Connection,
    after: (i64, i64, i64),
    end: (i64, i64, i64),
) -> Result<Vec<LruRow>> {
    let mut statement = conn.prepare(LRU_PAGE_SQL).map_err(map_sql)?;
    statement
        .query_map(
            params![
                after.0,
                after.1,
                after.2,
                end.0,
                end.1,
                end.2,
                EVICTION_PAGE_ROWS
            ],
            |row| {
                Ok(LruRow {
                    resolved_target: row.get(0)?,
                    cas_key: row.get(1)?,
                    size: row.get::<_, u64>(2)?,
                    cursor: (row.get(3)?, row.get(4)?, row.get(5)?),
                })
            },
        )
        .map_err(map_sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_sql)
}

/// The total used for eviction. Triggers on `entries` maintain the
/// `entries_total` row (see [`migrations::ensure_entries_total`]), including
/// writes by sibling caches and older releases. A missing or negative total
/// falls back to scanning the entries.
fn indexed_bytes(conn: &Connection) -> Result<u64> {
    let total: Option<i64> = conn
        .query_row(INDEXED_BYTES_SQL, [], |row| row.get(0))
        .optional()
        .map_err(map_sql)?;
    if let Some(bytes) = total.and_then(|bytes| u64::try_from(bytes).ok()) {
        return Ok(bytes);
    }
    conn.query_row("SELECT COALESCE(SUM(size), 0) FROM entries", [], |row| {
        row.get(0)
    })
    .map_err(map_sql)
}

impl ByteCache {
    /// Count of SQLite index acquisitions performed through this cache handle,
    /// including `lookup`, `entry`, and `has_any_with_prefix`.
    #[doc(hidden)]
    pub fn index_acquisitions(&self) -> u64 {
        self.index_acquisitions.load(Ordering::Relaxed)
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.index_acquisitions.fetch_add(1, Ordering::Relaxed);
        self.conn.lock().map_err(|_| {
            Error::new(
                ErrorCode::StateRootUnavailable,
                "cache SQLite connection lock is poisoned",
            )
        })
    }
}

/// `resolved_target`'s index row, read on `conn` (inside the caller's
/// transaction, if it has one).
fn entry_in(
    conn: &Connection,
    store_dir: &Path,
    resolved_target: &str,
) -> Result<Option<ByteCacheEntry>> {
    conn.query_row(
        &format!("SELECT {ENTRY_COLUMNS} FROM entries WHERE resolved_target = ?1"),
        params![resolved_target],
        |row| {
            let cas_key: String = row.get(0)?;
            let size: u64 = row.get(1)?;
            let validator = EntryValidator::from_row(row, 2, &cas_key)?;
            let path = cas_path(store_dir, &cas_key).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok(ByteCacheEntry {
                resolved_target: resolved_target.to_string(),
                cas_key,
                size,
                path,
                validator,
            })
        },
    )
    .optional()
    .map_err(map_sql)
}

/// How long a connection to the index waits for another's lock before
/// SQLITE_BUSY. Sibling processes share one index (a broker and a CLI,
/// say), and writers take the write lock at BEGIN, so ordinary contention needs
/// a bounded wait rather than an immediate SQLITE_BUSY to whichever arrives
/// second.
const INDEX_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Open the index database at `path` as a cache does: the busy timeout first,
/// so every statement after it waits out a sibling, then WAL and NORMAL sync.
///
/// The switch to WAL is retried for as long as the busy timeout would wait.
/// First opens of a new database that race one another all switch it, and
/// one of them can see SQLITE_BUSY from the switch without the busy handler
/// being consulted (the WAL set-up does not wait), which would fail that open
/// outright.
pub(crate) fn open_index_connection(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path).map_err(map_sql)?;
    conn.busy_timeout(INDEX_BUSY_TIMEOUT).map_err(map_sql)?;
    let deadline = Instant::now() + INDEX_BUSY_TIMEOUT;
    loop {
        match conn.execute_batch("PRAGMA journal_mode = WAL;") {
            Ok(()) => break,
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::DatabaseBusy && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(map_sql(error)),
        }
    }
    conn.execute_batch("PRAGMA synchronous = NORMAL;")
        .map_err(map_sql)?;
    Ok(conn)
}

/// Where a test seam taking `&A` is installed: empty until a test sets one.
#[cfg(any(test, feature = "test-seams"))]
pub(crate) type SeamSlot<A> = Mutex<Option<Arc<dyn Fn(&A) + Send + Sync>>>;

/// Run the test seam installed in `slot`, if any. The seam is cloned out
/// first, so it runs without the slot's lock held.
#[cfg(any(test, feature = "test-seams"))]
pub(crate) fn fire_seam<A: ?Sized>(slot: &SeamSlot<A>, arg: &A) {
    let seam = slot.lock().ok().and_then(|seam| seam.clone());
    if let Some(seam) = seam {
        seam(arg);
    }
}

/// Unlink a CAS blob. Every path that removes one goes through here, so a test
/// can make the unlink fail (see `refuse_cas_unlink`) without permission
/// tricks that root and Windows ignore.
///
/// Every caller unlinks inside an IMMEDIATE transaction, so SQLite's
/// cross-process write lock is held for as long as this call runs. A hold on
/// Windows (see [`crate::fs_retry`]) is retried for up to `hold_retry`: at
/// most [`SHARING_RETRY_BUDGET`], which outlasts a scanner's usual hold and
/// keeps a sibling queued behind the lock well inside its own busy timeout.
/// The bound is not what reclaims the blob: a failure it does not end,
/// however long the hold, is returned, the caller keeps the blob tracked and
/// defers its reclaim (see [`ByteCache::defer_reclaim`]), and the deferred
/// retries pass `Duration::ZERO`, one attempt each.
///
/// A test refusal fails at once, before the retry: it stands for a permanent
/// denial, which is never retried, and the tests that use it must not pay the
/// budget.
fn remove_cas_file(path: &Path, hold_retry: Duration) -> std::io::Result<()> {
    debug_assert!(hold_retry <= SHARING_RETRY_BUDGET);
    #[cfg(test)]
    if let Some(refusals) = REFUSED_CAS_UNLINKS.lock().ok().and_then(|refused| {
        refused
            .iter()
            .find(|(refused, _)| refused == path)
            .map(|(_, refusals)| Arc::clone(refusals))
    }) {
        refusals.fetch_add(1, Ordering::SeqCst);
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    retry_transient(
        || {
            clear_cas_read_only(path)?;
            fs::remove_file(path)
        },
        is_sharing_violation,
        hold_retry,
    )
    .inspect_err(|_| {
        // The blob stays published, and may be leased again; put its
        // attribute back, as a failed replace does.
        let _ = set_cas_read_only(path);
    })
}

// A sibling queued behind an unlink's retry must still get the write lock
// within its busy timeout, with room to spare.
const _: () = assert!(SHARING_RETRY_BUDGET.as_millis() * 4 <= INDEX_BUSY_TIMEOUT.as_millis());

/// Delete `target`'s row while it still names `cas_key` and the file at
/// `path`, the key's CAS path, is still missing, and return how many rows
/// that removed.
///
/// The caller found the file missing without the write lock. A publication
/// holds that lock from before it touches the CAS path until its rows commit,
/// and a replace that sets the old file aside leaves the path empty for an
/// instant inside that span (see [`replace_aside`]). So the file is looked
/// for again under the lock, where that instant cannot be seen, and a row is
/// dropped only for a file that is really gone: a lookup that fails for any
/// other reason is inconclusive, and keeps the row.
fn drop_row_of_missing_blob(
    conn: &Connection,
    target: &str,
    cas_key: &str,
    path: &Path,
) -> Result<u64> {
    // `new_unchecked` because the callers hold the connection through a guard.
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
    if !matches!(path.try_exists(), Ok(false)) {
        return Ok(0);
    }
    let removed = tx
        .execute(
            "DELETE FROM entries WHERE resolved_target = ?1 AND cas_key = ?2",
            params![target, cas_key],
        )
        .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;
    Ok(removed as u64)
}

/// Make a published CAS blob read-only: its write bits cleared on POSIX
/// (`0444` from the usual `0644`), `FILE_ATTRIBUTE_READONLY` on Windows. Only
/// write access is taken away: a blob created owner-only under a restrictive
/// umask stays unreadable to others. Nothing in ovstorage writes a blob
/// once it is published, so this only turns away writers outside the cache,
/// such as a consumer that opens a pinned delegate's path for write by
/// mistake. The cache's own unlink and replace clear it first where the
/// platform needs that (see [`clear_cas_read_only`]).
fn set_cas_read_only(path: &Path) -> std::io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = permissions.mode() & !0o222;
        permissions.set_mode(mode);
    }
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)
}

/// Clear [`set_cas_read_only`]'s attribute before the cache unlinks or
/// renames over the blob at `path`. Windows refuses both on a read-only file;
/// POSIX decides them by the directory's permissions, not the file's, so there
/// it does nothing. A file already gone is not an error: the caller's own
/// call reports that.
fn clear_cas_read_only(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    match fs::metadata(path) {
        Ok(metadata) if metadata.permissions().readonly() => {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions)?;
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

/// Overwrite the published CAS blob at `path` with `bytes`, as damage from
/// outside the cache would: a test's stand-in for a corrupted file, which
/// first lifts the read-only attribute publication put on it.
#[cfg(test)]
pub(crate) fn damage_cas_blob(path: &Path, bytes: &[u8]) {
    let mut permissions = fs::metadata(path).expect("blob metadata").permissions();
    #[cfg(unix)]
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions).expect("make the blob writable");
    fs::write(path, bytes).expect("damage the blob");
}

/// CAS paths whose unlink [`remove_cas_file`] refuses. Keyed by absolute path
/// under each test's own temp dir, so tests running in parallel never see one
/// another's entries.
/// Each entry counts the unlinks it refused.
#[cfg(test)]
static REFUSED_CAS_UNLINKS: Mutex<Vec<(PathBuf, Arc<AtomicUsize>)>> = Mutex::new(Vec::new());

/// Make every unlink of `path` through [`remove_cas_file`] fail with
/// `PermissionDenied` until the returned guard drops.
#[cfg(test)]
pub(crate) fn refuse_cas_unlink(path: &Path) -> RefusedCasUnlink {
    let refusals = Arc::new(AtomicUsize::new(0));
    REFUSED_CAS_UNLINKS
        .lock()
        .expect("refused unlinks lock")
        .push((path.to_path_buf(), Arc::clone(&refusals)));
    RefusedCasUnlink {
        path: path.to_path_buf(),
        refusals,
    }
}

/// Guard from [`refuse_cas_unlink`]: unlinks of its path succeed again once it
/// drops.
#[cfg(test)]
pub(crate) struct RefusedCasUnlink {
    path: PathBuf,
    refusals: Arc<AtomicUsize>,
}

#[cfg(test)]
impl RefusedCasUnlink {
    /// How many unlinks of the path this guard has refused: the evidence, for
    /// [`seam_fired`], that the operation under test reached the unlink.
    pub(crate) fn refusals(&self) -> usize {
        self.refusals.load(Ordering::SeqCst)
    }

    /// [`Self::refusals`] as [`seam_fired`] evidence: `Some` once one unlink
    /// was refused.
    pub(crate) fn fired(&self) -> Option<usize> {
        let refusals = self.refusals();
        (refusals > 0).then_some(refusals)
    }
}

#[cfg(test)]
impl Drop for RefusedCasUnlink {
    fn drop(&mut self) {
        if let Ok(mut refused) = REFUSED_CAS_UNLINKS.lock()
            && let Some(index) = refused
                .iter()
                .position(|(refused, _)| *refused == self.path)
        {
            refused.remove(index);
        }
    }
}

/// Whether `cas_key`'s blob may be reclaimed: no `entries` row names it and
/// no lease or pin holds it. A lease is a promise that the path stays
/// readable for the lease's lifetime, so it outranks reclamation.
fn cas_is_reclaimable(conn: &Connection, cas_key: &str) -> Result<bool> {
    let still_referenced: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE cas_key = ?1)",
            params![cas_key],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    if still_referenced {
        return Ok(false);
    }
    let pinned: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(lease_count + pin_count), 0) FROM cache_entries WHERE cas_key = ?1",
            params![cas_key],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    Ok(pinned == 0)
}

/// One lease's release, made when the lease is minted: give back the count
/// its owner holds on `cas_key`, and reclaim the blob under `store_dir` if
/// that count was the last thing keeping it.
///
/// A release normally runs once, as its lease drops, on a connection of its
/// own (see [`release_on_own_connection`]). When the index refuses it (the
/// write lock held past the release's short busy timeout, a full disk, an I/O
/// error), it is not dropped. It is queued on the lease's owner, a
/// [`CacheProcess`], and retried from this value:
/// - at the start of the next write by any cache sharing that owner, on that
///   cache's own connection ([`ByteCache::settle_queued_releases`]);
/// - once more when the owner drops, before its sentinel goes
///   ([`settle_releases_of_exiting_owner`]).
///
/// Whatever is still queued once the owner is gone stays counted under its
/// name, and the next recovery takes it back with the rest of the dead
/// owner's counts. A refused release over-retains its blob for a while; a
/// release that was simply dropped, as one whose write failed used to be,
/// pinned the blob with no lease out until a wholesale reset that an
/// always-on sibling, such as a broker, kept from ever running.
pub(crate) struct LeaseRelease {
    cas_key: String,
    store_dir: PathBuf,
    /// The minting cache's deferred reclaims, which a reclaim whose unlink
    /// fails joins, and how long they are retried.
    deferred_reclaims: Arc<DeferredReclaims>,
    held_file_wait: Duration,
    /// The minting cache's [`ByteCache::lease_drop_seam`].
    #[cfg(test)]
    lease_drop_seam: Arc<Mutex<Option<ReclaimSeam>>>,
    /// The minting cache's [`ByteCache::lease_release_fault`], consulted by
    /// the first attempt and by every retry.
    #[cfg(test)]
    fault: Arc<Mutex<Option<LeaseReleaseFault>>>,
    /// The minting cache's [`ByteCache::lease_release_attempt_seam`], told of
    /// the first attempt and of every retry.
    #[cfg(test)]
    attempt_seam: Arc<Mutex<Option<LeaseReleaseAttemptSeam>>>,
}

impl std::fmt::Debug for LeaseRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseRelease")
            .field("cas_key", &self.cas_key)
            .field("store_dir", &self.store_dir)
            .finish_non_exhaustive()
    }
}

impl LeaseRelease {
    /// Release on `conn`, which must have no transaction open: one IMMEDIATE
    /// transaction gives back `owner`'s count and, if nothing else keeps the
    /// blob, reclaims it.
    ///
    /// The count leaves the owner's `cas_leases` row and the aggregate
    /// `lease_count` together, as [`ByteCache::count_lease`] put it in both.
    /// The aggregate is decremented only when the owner's row still had a
    /// count to give. If the row is gone, a recovery already took this owner
    /// for dead and subtracted its counts, and decrementing the aggregate
    /// again would take away a count some other lease holds.
    ///
    /// The reclaim checks references and pins, unlinks and untracks under the
    /// same write lock as the decrement, in the order and for the reasons
    /// given on [`ByteCache::reclaim_unreferenced_cas`]: a publisher of the
    /// same content either commits first and stops it, or waits and
    /// republishes from its own staged copy. A blob whose unlink fails keeps
    /// its tracking row for a later pass, and the count is given back all the
    /// same. Releases used to decrement and reclaim in two transactions, and
    /// the decrement's error was discarded, so a refused decrement left the
    /// blob pinned for good. Here the decrement either commits with the
    /// reclaim or fails as a whole, and a failure is the caller's to queue.
    fn run(&self, conn: &Connection, owner: &str) -> Result<()> {
        #[cfg(test)]
        self.report_attempt(conn);
        #[cfg(test)]
        if self.refused_by_fault() {
            return Err(Error::new(
                ErrorCode::Transient,
                "a test fault refused the lease release",
            ));
        }
        let cas_key = self.cas_key.as_str();
        // `new_unchecked` because callers hold the connection through a shared
        // borrow. Dropping the transaction rolls back, so an error anywhere
        // below gives back nothing and reclaims nothing.
        let tx =
            Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
        // `cas_leases` has `CHECK (count > 0)`: the last count goes with its
        // row, and the other statement then finds nothing to do.
        let released = tx
            .execute(
                "DELETE FROM cas_leases WHERE cas_key = ?1 AND owner = ?2 AND count = 1",
                params![cas_key, owner],
            )
            .map_err(map_sql)?
            + tx.execute(
                "UPDATE cas_leases SET count = count - 1 \
                 WHERE cas_key = ?1 AND owner = ?2 AND count > 1",
                params![cas_key, owner],
            )
            .map_err(map_sql)?;
        if released > 0 {
            tx.execute(
                "UPDATE cache_entries SET lease_count = MAX(0, lease_count - 1) WHERE cas_key = ?1",
                params![cas_key],
            )
            .map_err(map_sql)?;
        }
        if cas_is_reclaimable(&tx, cas_key)? {
            #[cfg(test)]
            fire_seam(&self.lease_drop_seam, cas_key);
            // A leased key passed `cas_path` when it was counted, so a path
            // error here is not expected; it keeps the row like a failed
            // unlink does.
            let unlinked = match cas_path(&self.store_dir, cas_key)
                .map(|path| remove_cas_file(&path, SHARING_RETRY_BUDGET))
            {
                Ok(Ok(())) => true,
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => true,
                // The tracking row stays, and the minting cache's next
                // writes retry the reclaim.
                Ok(Err(error)) => {
                    self.deferred_reclaims.defer(
                        &self.store_dir,
                        cas_key,
                        None,
                        self.held_file_wait,
                        &error,
                    );
                    false
                }
                Err(_) => false,
            };
            if unlinked {
                tx.execute(
                    "DELETE FROM cache_entries WHERE cas_key = ?1",
                    params![cas_key],
                )
                .map_err(map_sql)?;
                // The file is gone, so a tombstone on it goes too.
                clear_tombstone(&tx, cas_key)?;
            }
        }
        tx.commit().map_err(map_sql)
    }

    /// Tell the minting cache's attempt seam, if one is installed, that this
    /// release is about to run on `conn`, and under which busy timeout. The
    /// fault has not been consulted yet, so an attempt the fault refuses is
    /// reported too. This also runs from the owner's drop, which may be
    /// unwinding a failed assertion, so a busy timeout that cannot be read
    /// reports nothing rather than panicking there; a test expecting the
    /// attempt then fails on the missing report.
    #[cfg(test)]
    fn report_attempt(&self, conn: &Connection) {
        let seam = self.attempt_seam.lock().ok().and_then(|seam| seam.clone());
        let Some(seam) = seam else {
            return;
        };
        let Ok(busy_timeout_ms) =
            conn.query_row("PRAGMA busy_timeout", [], |row| row.get::<_, u64>(0))
        else {
            return;
        };
        seam(&LeaseReleaseAttempt {
            cas_key: self.cas_key.clone(),
            busy_timeout: Duration::from_millis(busy_timeout_ms),
        });
    }

    /// Whether the minting cache's test fault refuses this release.
    #[cfg(test)]
    fn refused_by_fault(&self) -> bool {
        self.fault
            .lock()
            .ok()
            .and_then(|fault| fault.clone())
            .is_some_and(|fault| fault(self.cas_key.as_str()))
    }
}

/// How long a lease's release waits for the index's write lock before it
/// gives up and is queued on its owner.
///
/// A release runs on whatever thread drops the lease, which should not stall
/// for the 5 s a cache's own connection waits behind a sibling's long write
/// (or a transaction the same thread holds on another connection). A release
/// that gives up is retried by the owner's next write, so a short wait costs
/// only a short delay in giving the count back. That retry waits no longer
/// than this either, ahead of the write's own wait; see
/// [`ByteCache::settle_queued_releases`].
const LEASE_RELEASE_BUSY_TIMEOUT: Duration = Duration::from_millis(1000);

/// A cache's own index connection waiting at most
/// [`LEASE_RELEASE_BUSY_TIMEOUT`] for the write lock while it drains queued
/// releases ([`ByteCache::settle_queued_releases`]). Dropping it gives the
/// connection back its [`INDEX_BUSY_TIMEOUT`], on every way out of the drain,
/// so the caller's own write waits as long as it always has.
struct ReleaseBusyTimeout<'a>(&'a Connection);

impl<'a> ReleaseBusyTimeout<'a> {
    fn set(conn: &'a Connection) -> Result<Self> {
        conn.busy_timeout(LEASE_RELEASE_BUSY_TIMEOUT)
            .map_err(map_sql)?;
        Ok(Self(conn))
    }
}

impl Drop for ReleaseBusyTimeout<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.0.busy_timeout(INDEX_BUSY_TIMEOUT) {
            tracing::warn!(
                error = %error,
                "cache could not restore its index connection's busy timeout after draining \
                 queued lease releases; its writes give up on a held lock sooner until it reopens"
            );
        }
    }
}

/// Run `release` for `owner` on a connection of its own to the index at
/// `index`; see [`release_connection`].
fn release_on_own_connection(index: &Path, owner: &str, release: &LeaseRelease) -> Result<()> {
    release.run(&release_connection(index)?, owner)
}

/// A connection to the index at `index` for releasing leases, waiting at most
/// [`LEASE_RELEASE_BUSY_TIMEOUT`] for the write lock. It is opened without
/// `SQLITE_OPEN_CREATE`: a release never brings an index back into existence.
fn release_connection(index: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        index,
        OpenFlags::default().difference(OpenFlags::SQLITE_OPEN_CREATE),
    )
    .map_err(map_sql)?;
    conn.busy_timeout(LEASE_RELEASE_BUSY_TIMEOUT)
        .map_err(map_sql)?;
    // As on the cache's own connection: in WAL mode, NORMAL syncs at checkpoints.
    conn.execute_batch("PRAGMA synchronous = NORMAL;")
        .map_err(map_sql)?;
    Ok(conn)
}

/// Retry `releases` for `owner` on `conn`, in order, and return the ones left
/// unsettled.
///
/// The first one the index refuses stops the retry: what refuses a release
/// (the write lock held past the connection's busy timeout, a full disk, an
/// I/O error) refuses the next one as well, and trying each in turn would
/// hold up the write that drains the queue for one busy timeout per release.
/// The refused release and every one after it stay queued, in order.
fn settle_releases(
    conn: &Connection,
    owner: &str,
    releases: Vec<LeaseRelease>,
) -> Vec<LeaseRelease> {
    let mut releases = releases.into_iter();
    while let Some(release) = releases.next() {
        if let Err(error) = release.run(conn, owner) {
            tracing::debug!(
                cas_key = release.cas_key.as_str(),
                error = %error,
                "cache could not settle a queued lease release; it stays queued"
            );
            return std::iter::once(release).chain(releases).collect();
        }
    }
    Vec::new()
}

/// A dropping [`CacheProcess`]'s last try at the releases still queued on it,
/// on a connection of its own, made while its sentinel still says the owner
/// is live. What the index refuses this time stays counted under `owner`,
/// which is about to read as dead, and the next recovery takes it back.
pub(crate) fn settle_releases_of_exiting_owner(
    index: &Path,
    owner: &str,
    releases: Vec<LeaseRelease>,
) {
    // No index means the roots are gone, and every count with them.
    if index_is_gone(index) {
        return;
    }
    let unsettled = match release_connection(index) {
        Ok(conn) => settle_releases(&conn, owner, releases),
        Err(error) => {
            tracing::debug!(error = %error, "cache could not open its index to settle lease releases");
            releases
        }
    };
    if !unsettled.is_empty() {
        tracing::warn!(
            owner,
            releases = unsettled.len(),
            "cache lease owner exited with releases its index refused; the next recovery \
             takes their counts back"
        );
    }
}

/// Whether the index at `index` is gone, and every count in it with it. Only
/// a missing file is: one whose metadata cannot be read (a permission or I/O
/// error, say) may still hold counts, and a release against it is tried and,
/// failing, queued rather than dropped.
fn index_is_gone(index: &Path) -> bool {
    matches!(fs::metadata(index), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// Whether a live lease or a pin holds `cas_key`'s blob.
fn cas_is_pinned(conn: &Connection, cas_key: &str) -> Result<bool> {
    conn.query_row(
        "SELECT COALESCE(MAX(lease_count + pin_count), 0) > 0 FROM cache_entries WHERE cas_key = ?1",
        params![cas_key],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

/// Whether a row names `cas_key`'s blob: a `cache_entries` row, or an
/// `entries` row (a reader follows that to the file even when `cache_entries`
/// has lost its own).
fn cas_is_tracked(conn: &Connection, cas_key: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM cache_entries WHERE cas_key = ?1) \
         OR EXISTS(SELECT 1 FROM entries WHERE cas_key = ?1)",
        params![cas_key],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

/// Unlink `cas_key`'s blob if no row names it (no `cache_entries` and no
/// `entries` row). Returns whether it unlinked one.
///
/// The recheck and the unlink share one IMMEDIATE transaction, and the unlink
/// comes before that transaction ends. A publisher of this index links inside
/// its own IMMEDIATE transaction, so while this one holds the write lock no
/// such publication is between its link and its commit: a tracking row seen
/// here is committed, and a publisher that adopts the file must first wait for
/// this transaction, after which it finds the file gone and links its own copy.
/// Unlinking after COMMIT would instead leave a gap in which a publisher could
/// commit a row for the file this then deletes. Every publisher into the
/// root is one of this index's, since a `cache_root` has one index.
///
/// `may_unlink` runs once the write lock is held, before the recheck; false
/// leaves the blob.
fn unlink_rowless_cas(
    conn: &Connection,
    store_dir: &Path,
    cas_key: &str,
    may_unlink: impl FnOnce() -> bool,
) -> Result<bool> {
    let path = cas_path(store_dir, cas_key)?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
    if !may_unlink() {
        return Ok(false);
    }
    if cas_is_tracked(&tx, cas_key)? {
        return Ok(false);
    }
    debug_assert!(
        !tx.is_autocommit(),
        "a rowless unlink must run under its transaction"
    );
    let unlinked = match remove_cas_file(&path, SHARING_RETRY_BUDGET) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(map_io(error)),
    };
    // A tombstone can outlive its key's rows: a v2 process that was already
    // running when the index migrated reclaims blobs without knowing of
    // tombstones. The file is gone either way, so the tombstone goes too.
    clear_tombstone(&tx, cas_key)?;
    tx.commit().map_err(map_sql)?;
    Ok(unlinked)
}

impl Drop for ByteCache {
    fn drop(&mut self) {
        // A copy a forked child inherited is the parent's cache: its process
        // row and its staging dir both belong to the parent, which still has
        // the original open. Only the descriptors close as the fields drop,
        // which releases none of the parent's locks.
        if self.process.is_inherited() {
            return;
        }
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "
                DELETE FROM process_leases
                WHERE pid = ?1 AND started_unix_ms = ?2
                ",
                params![std::process::id() as i64, self.process_started_unix_ms],
            );
        }
        // Remove this instance's staging dir on clean drop so a fixed-PID
        // container that restarts against a persistent cache root doesn't
        // accrete abandoned instance dirs. The dir is instance-unique and, by
        // the time this runs, every `StreamingPut` that cloned our `Arc` has
        // dropped, so no live fill still spools into it. The still-held
        // `_staging_owner_lock` is unlinked with the dir (harmless on unix).
        //
        // Unless it holds a marker a failed publication kept: the only record
        // of a blob it linked and could not reclaim. Then the dir stays; once
        // the owner lock is released below it reads as a dead run's, and the
        // next recovery of this index settles the blob from it. A marker whose
        // blob a row tracks records nothing (it outlived a removal that failed
        // after its rows committed), and as a second link it would keep the
        // blob's space alive past eviction, so it is removed here instead.
        let kept = publication_markers(&self.staging_root)
            .into_iter()
            .filter(|(cas_key, marker)| {
                let tracked = self
                    .conn
                    .lock()
                    .ok()
                    .and_then(|conn| cas_is_tracked(&conn, cas_key).ok())
                    .unwrap_or(false);
                if tracked && fs::remove_file(marker).is_ok() {
                    // The publication left the blob writable while the marker
                    // still named it (see `put_staged_locked`); with the
                    // marker gone it is published like any other.
                    if let Ok(path) = cas_path(&self.store_dir, cas_key) {
                        let _ = set_cas_read_only(&path);
                    }
                    false
                } else {
                    true
                }
            })
            .count();
        if kept == 0
            && let Err(error) = fs::remove_dir_all(&self.staging_root)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            // Held by another process, most often. Once the owner lock is
            // released below the dir reads as a dead run's, and the next
            // recovery of these roots removes it.
            tracing::warn!(
                dir = %self.staging_root.display(),
                error = %error,
                "cache could not remove its staging dir; the next recovery removes it"
            );
        }
    }
}

/// Result of [`Cache::lookup`]. The lease pins the CAS file `entry.path`
/// names against eviction for as long as it lives.
pub struct ByteCacheLookup {
    pub entry: ByteCacheEntry,
    pub lease: Option<Lease>,
}

/// Result of [`Cache::put_and_lease`]. The lease pins the CAS file
/// against eviction for the lifetime of any downstream read.
pub struct ByteCachePut {
    pub entry: ByteCacheEntry,
    pub lease: Option<Lease>,
}

/// An in-progress streaming fill from [`Cache::begin_streaming_put`]. Chunks
/// appended via [`write_chunk`](Self::write_chunk) spool to a disk staging file
/// and are hashed as they arrive; the cache row is published only on
/// [`commit`](Self::commit). Dropping the handle without committing discards the
/// staging file, so a cancelled or truncated fill leaves no half-cached row.
pub struct StreamingPut {
    cache: Arc<ByteCache>,
    resolved_target: String,
    tmp: PathBuf,
    /// `Some` until the handle is finalized (committed or aborted); `None`
    /// tells `Drop` the staging file is already gone.
    file: Option<File>,
    hasher: Sha256,
    size: u64,
    max_bytes: Option<u64>,
    /// Fill start, for the terminal `on_fill` observer callback.
    started: std::time::Instant,
    /// Guards `on_fill` to exactly one emission across commit / error / drop.
    fill_reported: bool,
    /// Slot + staging-byte reservation against the cache's shared budget.
    /// Bytes are charged as chunks are written; the slot and all charged bytes
    /// are released exactly once when this handle drops (commit or abandon).
    reservation: StreamingReservation,
    /// Recorded with the row on commit; see [`Self::set_validator`].
    validator: Option<EntryValidator>,
}

impl StreamingPut {
    /// Emit the single terminal `on_fill` for this streaming fill. Idempotent:
    /// commit, a commit error, and an un-committed drop all funnel here, but
    /// only the first call reports.
    fn report_fill(&mut self, outcome: FillOutcome, size: u64) {
        if self.fill_reported {
            return;
        }
        self.fill_reported = true;
        if let Some(observer) = self.cache.observer.as_ref() {
            observer.on_fill(outcome, size, self.started.elapsed());
        }
    }

    /// Append `chunk` to the staging file, enforcing the optional size cap. A
    /// cap breach or staging I/O error returns an error and leaves the staging
    /// file for [`Drop`] to remove; the caller stops teeing but its own stream
    /// is unaffected. Never buffers more than the current chunk in memory.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        if self.file.is_none() {
            return Err(Error::new(
                ErrorCode::Internal,
                "streaming cache fill already finalized",
            ));
        }
        let delta = chunk.len() as u64;
        let projected = self.size.saturating_add(delta);
        if let Some(cap) = self.max_bytes
            && projected > cap
        {
            return Err(streaming_put_cap_error(cap));
        }
        // Charge the chunk against the shared aggregate staging budget before
        // writing. A breach returns `Err` (leaving nothing written) so the tee
        // is abandoned; the staging file is discarded and the reservation
        // released on `Drop`.
        self.reservation.charge(delta)?;
        #[cfg(any(test, feature = "test-seams"))]
        fire_seam(&self.cache.staging_write_seam, &self.resolved_target);
        let file = self
            .file
            .as_mut()
            .expect("file presence checked above under &mut self");
        file.write_all(chunk).map_err(map_io)?;
        self.hasher.update(chunk);
        self.size = projected;
        Ok(())
    }

    /// Bytes spooled so far.
    pub fn staged_len(&self) -> u64 {
        self.size
    }

    /// Record `validator` with the row the commit writes, as
    /// [`ByteCache::put_validated`] does. A fill that never calls this
    /// records no validator.
    pub fn set_validator(&mut self, validator: EntryValidator) {
        self.validator = Some(validator);
    }

    /// Publish the staged bytes into the CAS under the fill's key and return the
    /// committed entry. Consumes the handle; because the row is written only
    /// here, an un-committed handle (dropped) leaves the cache untouched.
    pub fn commit(mut self) -> Result<ByteCacheEntry> {
        self.commit_inner()
    }

    /// Publish the staged bytes under `resolved_target` instead of the key the
    /// fill began with — the streamed-**write**-through counterpart of
    /// [`commit`](Self::commit). A streamed write learns its object's validator
    /// only from the write *result*, so its tee spools under a provisional key
    /// and retargets to the post-write validator key here. The staging file and
    /// content hash are unaffected (the target names only the `entries` index
    /// row); otherwise identical to [`commit`](Self::commit).
    pub fn commit_to(mut self, resolved_target: &str) -> Result<ByteCacheEntry> {
        resolved_target.clone_into(&mut self.resolved_target);
        self.commit_inner()
    }

    fn commit_inner(&mut self) -> Result<ByteCacheEntry> {
        let file = self.file.take().ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "streaming cache fill already finalized",
            )
        })?;
        // Clean up the staging file if `sync_all` fails: `Drop` now sees
        // `file == None` and would otherwise leave the blob orphaned on disk.
        if let Err(error) = file.sync_all() {
            let _ = fs::remove_file(&self.tmp);
            self.report_fill(FillOutcome::Failure, 0);
            return Err(map_io(error));
        }
        drop(file);
        let cas_key = hex_bytes(&std::mem::take(&mut self.hasher).finalize());
        let tmp = std::mem::take(&mut self.tmp);
        // Stamp the committed row with a fresh timestamp: a multi-second stream
        // drain would otherwise commit a row already aged by the fill's
        // begin-time timestamp.
        let now = unix_ms();
        self.cache.settle_queued_releases();
        let entry = self.cache.publish_staged_locked(
            &self.resolved_target,
            cas_key,
            self.size,
            self.validator.as_ref(),
            tmp,
            now,
        );
        match &entry {
            Ok(_) => self.report_fill(FillOutcome::Success, self.size),
            Err(_) => self.report_fill(FillOutcome::Failure, 0),
        }
        entry
    }
}

impl Drop for StreamingPut {
    fn drop(&mut self) {
        // Un-committed: discard the staging file so a cancelled/truncated tee
        // never leaves an orphaned blob behind.
        if self.file.is_some() {
            let _ = fs::remove_file(&self.tmp);
        }
        // A fill that was never committed (cancelled/truncated tee) still emits
        // exactly one terminal `on_fill`.
        if !self.fill_reported {
            self.report_fill(FillOutcome::Failure, 0);
        }
    }
}

fn streaming_put_cap_error(cap: u64) -> Error {
    Error::new(
        ErrorCode::ResourceExhausted,
        format!("streaming cache fill exceeded the {cap}-byte object cap"),
    )
}

fn streaming_budget_exhausted_error(budget: u64) -> Error {
    Error::new(
        ErrorCode::ResourceExhausted,
        format!("streaming cache staging budget ({budget} bytes) is exhausted; serving uncached"),
    )
}

/// Default cap on concurrent in-flight streaming fills when the caller doesn't
/// set [`CacheOptions::max_streaming_fills`]. Bounds staging FDs and, with the
/// byte budget, staging bytes N concurrent callers can pin.
const DEFAULT_MAX_STREAMING_FILLS: usize = 64;

/// Default aggregate staging-byte budget for an uncapped cache
/// (`max_bytes = None`). 1 GiB is generous for legitimate concurrent
/// warms yet a hard ceiling against the unbounded-staging DoS.
const DEFAULT_STREAMING_STAGING_BYTES: u64 = 1 << 30;

/// Derive the aggregate streaming staging-byte budget from the cache cap: half
/// the cap (leaving room for the CAS the fills publish into), or the fixed
/// default when the cache is uncapped.
fn streaming_staging_budget_default(max_bytes: Option<u64>) -> u64 {
    match max_bytes {
        Some(cap) => (cap / 2).max(1),
        None => DEFAULT_STREAMING_STAGING_BYTES,
    }
}

/// Process-local budget shared by every in-flight streaming fill on a cache. It
/// bounds both the count of concurrent fills and their aggregate on-disk
/// staging bytes. **Single-process scope only** — cross-process staging
/// accounting (multiple host processes sharing one cache root) is
/// unimplemented; one process cannot see another's in-flight reservations.
struct StreamingBudget {
    max_fills: usize,
    in_flight: AtomicUsize,
    max_bytes: u64,
    reserved_bytes: AtomicU64,
}

impl StreamingBudget {
    fn new(max_fills: usize, max_bytes: u64) -> Self {
        Self {
            max_fills,
            in_flight: AtomicUsize::new(0),
            max_bytes,
            reserved_bytes: AtomicU64::new(0),
        }
    }

    /// Reserve one in-flight fill slot, or `None` when the cache is already at
    /// its concurrency limit. The returned guard releases the slot — and any
    /// bytes later charged against it — exactly once on drop.
    fn try_acquire(self: &Arc<Self>) -> Option<StreamingReservation> {
        let prev = self.in_flight.fetch_add(1, Ordering::SeqCst);
        if prev >= self.max_fills {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(StreamingReservation {
            budget: Arc::clone(self),
            bytes_charged: 0,
        })
    }
}

/// RAII reservation for one in-flight streaming fill. Holds a slot in the
/// cache's [`StreamingBudget`] and tracks the staging bytes charged so far;
/// drop releases the slot and all charged bytes exactly once, whether the fill
/// committed or was abandoned.
struct StreamingReservation {
    budget: Arc<StreamingBudget>,
    bytes_charged: u64,
}

impl StreamingReservation {
    /// Charge `delta` more staging bytes against the shared budget. Returns an
    /// error (leaving this reservation's charge unchanged) when the charge would
    /// push aggregate in-flight staging past the budget, so the caller abandons
    /// the fill and serves uncached.
    fn charge(&mut self, delta: u64) -> Result<()> {
        let prev = self
            .budget
            .reserved_bytes
            .fetch_add(delta, Ordering::SeqCst);
        if prev.saturating_add(delta) > self.budget.max_bytes {
            self.budget
                .reserved_bytes
                .fetch_sub(delta, Ordering::SeqCst);
            return Err(streaming_budget_exhausted_error(self.budget.max_bytes));
        }
        self.bytes_charged = self.bytes_charged.saturating_add(delta);
        Ok(())
    }
}

impl Drop for StreamingReservation {
    fn drop(&mut self) {
        self.budget
            .reserved_bytes
            .fetch_sub(self.bytes_charged, Ordering::SeqCst);
        self.budget.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Summary of a recovery / doctor pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryOutcome {
    /// Process sentinels found under `<cache_root>/ovcache-1/state/processes/`, this cache's
    /// own included.
    pub rows_examined: u64,
    /// Rows torn down or rewritten: the `cas_leases` and `process_leases` rows
    /// of lease owners found dead, the `process_leases` rows of v2 processes
    /// found dead, the `cache_entries` rows whose `lease_count` was set back
    /// to the sum of their owners' counts once no v2 process could still
    /// hold the difference, and the tracking rows of orphaned blobs
    /// reclaimed. From [`ByteCache::doctor`], all of those recovery would
    /// touch now except the orphans.
    pub rows_reaped: u64,
    /// CAS files whose on-disk SHA-256 didn't match the column.
    pub quarantined: u64,
    /// Entries removed because their CAS file was gone.
    pub missing_cas_removed: u64,
    /// Blobs a crashed run of this index linked and never committed rows
    /// for, unlinked when recovery settled that run's staging dir; see
    /// [`ByteCache::recover`]. From [`ByteCache::doctor`], the ones recovery
    /// would unlink now.
    pub stranded_publications_reclaimed: u64,
}

/// The sum of the counts every owner holds on a `cache_entries` row's blob:
/// what its `lease_count` would be if no v2 process held a lease on it.
const OWNERS_LEASE_SUM: &str = "(SELECT COALESCE(SUM(count), 0) FROM cas_leases \
                                WHERE cas_leases.cas_key = cache_entries.cas_key)";

/// The `cache_entries` rows whose `lease_count` is not [`OWNERS_LEASE_SUM`].
/// A row with no count and no owner's row, nearly every row, is ruled out
/// before the sum is taken, so the scan costs a lookup only for leased blobs.
const LEASE_COUNT_DIFFERS: &str = "(lease_count > 0 OR cas_key IN (SELECT cas_key FROM cas_leases)) \
                                   AND lease_count <> (SELECT COALESCE(SUM(count), 0) FROM cas_leases \
                                   WHERE cas_leases.cas_key = cache_entries.cas_key)";

/// What [`ByteCache::recover_lease_owners`] found to settle.
struct LeaseSurvey {
    /// Owners with rows in the index whose sentinel says they are dead.
    dead_owners: Vec<String>,
    /// v2 processes with `process_leases` rows, which a v2 process writes with
    /// no owner, whose `<pid>.lock` and latest row's age say they are dead.
    dead_legacy_pids: Vec<i64>,
    /// No v2 process is live, and some `lease_count` is not the sum of its
    /// owners' counts.
    legacy_excess: bool,
}

impl LeaseSurvey {
    fn is_empty(&self) -> bool {
        self.dead_owners.is_empty() && self.dead_legacy_pids.is_empty() && !self.legacy_excess
    }

    /// Settle what the survey found inside recovery's IMMEDIATE transaction
    /// `tx`. Returns how many rows it deleted or rewrote.
    fn settle(&self, tx: &Connection) -> Result<u64> {
        let mut rows = 0;
        for owner in &self.dead_owners {
            // Out of the aggregate first, while the rows still say how much.
            tx.execute(
                "
                UPDATE cache_entries SET lease_count = MAX(0, lease_count - (
                    SELECT count FROM cas_leases
                    WHERE cas_leases.cas_key = cache_entries.cas_key AND cas_leases.owner = ?1))
                WHERE cas_key IN (SELECT cas_key FROM cas_leases WHERE owner = ?1)
                ",
                params![owner],
            )
            .map_err(map_sql)?;
            rows += tx
                .execute("DELETE FROM cas_leases WHERE owner = ?1", params![owner])
                .map_err(map_sql)? as u64;
            rows += tx
                .execute(
                    "DELETE FROM process_leases WHERE owner = ?1",
                    params![owner],
                )
                .map_err(map_sql)? as u64;
        }
        for pid in &self.dead_legacy_pids {
            // By pid only for rows with no owner: a v3 row with the same pid
            // is its owner's, judged by its own sentinel.
            rows += tx
                .execute(
                    "DELETE FROM process_leases WHERE owner IS NULL AND pid = ?1",
                    params![pid],
                )
                .map_err(map_sql)? as u64;
        }
        if self.legacy_excess {
            rows += tx
                .execute(
                    &format!(
                        "UPDATE cache_entries SET lease_count = {OWNERS_LEASE_SUM} \
                         WHERE {LEASE_COUNT_DIFFERS}"
                    ),
                    [],
                )
                .map_err(map_sql)? as u64;
        }
        Ok(rows)
    }

    /// How many rows [`Self::settle`] would delete or rewrite, read on `conn`
    /// without changing any.
    fn rows_to_settle(&self, conn: &Connection) -> Result<u64> {
        let count = |sql: &str, owner_or_pid: &dyn rusqlite::ToSql| -> Result<u64> {
            conn.query_row(sql, [owner_or_pid], |row| row.get(0))
                .map_err(map_sql)
        };
        let mut rows = 0;
        for owner in &self.dead_owners {
            rows += count("SELECT COUNT(*) FROM cas_leases WHERE owner = ?1", owner)?;
            rows += count(
                "SELECT COUNT(*) FROM process_leases WHERE owner = ?1",
                owner,
            )?;
        }
        for pid in &self.dead_legacy_pids {
            rows += count(
                "SELECT COUNT(*) FROM process_leases WHERE owner IS NULL AND pid = ?1",
                pid,
            )?;
        }
        if self.legacy_excess {
            rows += conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM cache_entries WHERE {LEASE_COUNT_DIFFERS}"),
                    [],
                    |row| row.get::<_, u64>(0),
                )
                .map_err(map_sql)?;
        }
        Ok(rows)
    }
}

impl ByteCache {
    /// Bounded crash-recovery sweep. Called from `Cache::open`;
    /// surfaced separately so tests can exercise each step.
    ///
    /// It first settles the lease accounting of owners that are gone: each
    /// owner with rows is judged by its sentinel, never by pid, and a dead
    /// one's counts are taken back under the write lock. That makes it safe
    /// to run at any time, with any number of caches open over the roots in
    /// this process and others: it only ever takes back counts a dead owner
    /// held, or counts v2 processes left once none of them is live.
    ///
    /// Then it repairs rows whose CAS file is gone, reclaims tracked blobs no
    /// row names, and reaps staging dirs left by runs that died, settling
    /// any publication such a run of this index had in flight: a blob linked
    /// into the CAS whose rows never committed. Nothing else would find that
    /// blob, because eviction and `status` walk rows. It never walks
    /// `sha256/`; [`Self::sweep_rowless_blobs`] is the explicit full sweep.
    pub fn recover(&self) -> Result<RecoveryOutcome> {
        self.recover_internal()
    }

    fn recover_internal(&self) -> Result<RecoveryOutcome> {
        self.settle_queued_releases();
        let mut outcome = RecoveryOutcome::default();
        self.recover_lease_owners(&mut outcome)?;
        // Index repair: remove rows whose CAS file is gone.
        {
            let conn = self.conn()?;
            let mut stmt = conn
                .prepare("SELECT resolved_target, cas_key FROM entries")
                .map_err(map_sql)?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(map_sql)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_sql)?;
            drop(stmt);
            for (target, cas_key) in &rows {
                let path = cas_path(&self.store_dir, cas_key)?;
                if !path.exists() {
                    // Only while the row still names the blob found missing.
                    // `rows` predates any wait for the write lock here, and a
                    // publisher holding it may have repointed the target at a
                    // linked blob and reclaimed the one `rows` names.
                    outcome.missing_cas_removed +=
                        drop_row_of_missing_blob(&conn, target, cas_key, &path)?;
                }
            }
            // Orphaned blobs: tracked, but named by no `entries` row.
            //
            // A live lease or pin outranks reclamation — a lease promises the
            // path stays readable for its lifetime, and a blob can be leased
            // while its logical entry has been invalidated. Ordinary pruning
            // and eviction both honour that; recovery must too, or a sibling
            // cache opening the same roots unlinks a file a `LocalDelegate`
            // holder is about to read.
            let orphans: Vec<String> = {
                let mut statement = conn
                    .prepare(
                        "SELECT cas_key FROM cache_entries \
                         WHERE cas_key NOT IN (SELECT cas_key FROM entries) \
                           AND lease_count + pin_count = 0",
                    )
                    .map_err(map_sql)?;
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(map_sql)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(map_sql)?
            };
            // `orphans` is a snapshot, and a sibling cache over these same
            // roots can publish, reference and lease any of those blobs before
            // this loop reaches them. So each candidate is re-examined under
            // the write lock rather than trusted from the query: the shared
            // reclaim path rechecks references and leases, unlinks and untracks
            // inside one IMMEDIATE transaction, and reports whether it acted.
            // Recovery holds no exclusion the ordinary pruning paths lack --
            // the sentinels it probed speak for dead owners' leases, not for
            // live siblings' blobs.
            for cas_key in &orphans {
                match self.reclaim_unreferenced_cas(&conn, cas_key) {
                    Ok(CasReclaim::Reclaimed) => outcome.rows_reaped += 1,
                    // Re-referenced or leased since the snapshot, so the
                    // tracking row stays and the next pass reconsiders it.
                    Ok(CasReclaim::Kept) => {}
                    // A sibling reclaimed it first: another recovery, which
                    // counts it in its own `rows_reaped`, an evicter, which
                    // reports it as evicted bytes, or a lease release. It is
                    // not reaped twice.
                    Ok(CasReclaim::AlreadyGone) => {}
                    Err(error) => tracing::debug!(
                        cas_key,
                        error = %error,
                        "cache recovery could not reclaim an orphaned blob; \
                         its tracking row is retained for a later pass"
                    ),
                }
            }
            outcome.stranded_publications_reclaimed = self.settle_crashed_staging(&conn);
        }
        Ok(outcome)
    }

    /// Settle the lease accounting of owners that are gone.
    ///
    /// A lease counts twice: in its owner's `cas_leases` row and in the
    /// aggregate `cache_entries.lease_count` (see [`Self::count_lease`]). A v2
    /// process, still running from before the index moved to schema v3,
    /// counts only in the aggregate. So recovery:
    ///
    /// 1. probes every sentinel under `processes/`, an owner's
    ///    `<owner>.lock` or a v2 process's `<pid>.lock`, and reaps the dead
    ///    ones' files, and the pending sentinels of owners that died before
    ///    publishing theirs ([`Self::sweep_sentinels`]);
    /// 2. judges each owner with rows by its sentinel alone: missing or free
    ///    is dead, held is live, and this cache's own owner is live. Never by
    ///    pid, which another process may have taken over since the owner died;
    /// 3. judges each v2 process with rows (`process_leases` rows with no
    ///    owner) by its `<pid>.lock` much the same way: free is dead, held is
    ///    live, and missing is dead once its latest row is older than the
    ///    setup grace, since a v2 process writes its row before it creates
    ///    its sentinel ([`Self::legacy_process_is_dead`]);
    /// 4. takes each dead owner's counts out of the aggregate, clamped at
    ///    zero, and deletes its `cas_leases` and `process_leases` rows, and
    ///    deletes the rows of v2 processes found dead;
    /// 5. once no v2 process is live (no `<pid>.lock` is held), sets every
    ///    aggregate to the sum of its owners' rows. What it held beyond that
    ///    was v2 processes' leases, and none of them is left to release it.
    ///
    /// Steps 2 and 3 start from the rows, never from what step 1 reaped. Step
    /// 1 runs without the write lock, ahead of the transaction that deletes
    /// the rows, so that transaction failing (the write lock held past the
    /// busy timeout, an I/O error) or the process being killed in between
    /// leaves rows whose sentinel is already gone. A missing sentinel reads as
    /// dead (a v2 process's once its row is past the setup grace), so a later
    /// recovery still finds them.
    ///
    /// The decision and the writes share one IMMEDIATE transaction. `lease()`,
    /// `lookup()` and every release count under the same write lock, so a
    /// sibling's lease lands either before the decision, where its owner's
    /// row shows it and its held sentinel keeps it, or after the writes,
    /// where nothing touches it. A v2 process's lease is ordered the same way:
    /// one that committed before the transaction began comes with a held
    /// `<pid>.lock`, which keeps step 5 from running. This is what lets
    /// recovery run at any time, rather than only on a process's first open
    /// of the roots while no other process had them open, and so reach a
    /// crashed owner's counts while an always-on sibling stays open.
    ///
    /// The write lock is taken only when there is something to settle: the
    /// survey is made first without it, and only work it finds sends
    /// recovery to BEGIN IMMEDIATE and survey again under the lock before it
    /// acts. Most recoveries find nothing, and one that took the lock anyway
    /// would wait out a sibling's open write transaction (a publication
    /// between its link and its commit, say) for nothing. The sentinel probes
    /// only ever try a lock, so neither survey blocks on a sentinel.
    fn recover_lease_owners(&self, outcome: &mut RecoveryOutcome) -> Result<()> {
        let processes_root = self.state_dir.join("processes");
        self.sweep_sentinels(&processes_root, outcome, false)?;
        let conn = self.conn()?;
        if self
            .survey_leases(&conn, &processes_root, false)?
            .is_empty()
        {
            drop(conn);
            #[cfg(test)]
            fire_seam(&self.recovery_decision_seam, &());
            return Ok(());
        }
        // `new_unchecked` because the connection is held through its guard;
        // dropping the transaction rolls back, so an error settles nothing.
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(map_sql)?;
        // Decided again under the write lock: the first survey only showed
        // there was work. Another recovery may have settled it since, and any
        // owner whose lease landed since then has a held sentinel.
        let survey = self.survey_leases(&tx, &processes_root, false)?;
        #[cfg(test)]
        fire_seam(&self.recovery_decision_seam, &());
        outcome.rows_reaped += survey.settle(&tx)?;
        tx.commit().map_err(map_sql)
    }

    /// Probe every sentinel under `processes_root` but this cache's own
    /// owner's, counting each in `rows_examined`, and reap the file of each
    /// dead one unless `dry_run`.
    ///
    /// A sentinel is dead when a fresh descriptor takes its lock and the path
    /// still names the file that lock was taken on; see [`probe_sentinel`].
    /// The file is unlinked while that lock is held, and the lock released
    /// after, the protocol every sentinel holder of this release follows. A
    /// released v2 binary's recovery releases first and unlinks after, which
    /// is why an owner publishes its sentinel already locked; see
    /// [`lock_owner_sentinel`]. Whose rows are a dead process's is not taken
    /// from what this sweep reaps: the survey reads it from the rows, and
    /// [`Self::recover_lease_owners`] settles them under the write lock. With
    /// its sentinel gone, every later recovery finds the process dead too
    /// until they are settled.
    ///
    /// It also reaps the pending sentinel of an owner that died between
    /// creating it and publishing it, once that is free and older than
    /// [`STAGING_SETUP_GRACE`]: until then its owner may be in the moment
    /// between its create and its lock. A pending sentinel is not counted,
    /// since its owner wrote no row before it would have published.
    fn sweep_sentinels(
        &self,
        processes_root: &Path,
        outcome: &mut RecoveryOutcome,
        dry_run: bool,
    ) -> Result<()> {
        if !processes_root.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(processes_root).map_err(map_io)? {
            let path = entry.map_err(map_io)?.path();
            if is_pending_sentinel(&path) {
                if !dry_run
                    && older_than_setup_grace(&path)
                    && let SentinelProbe::Free(file) = self.probe_for_recovery(&path)
                {
                    self.reap_sentinel(&path, file);
                }
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("lock") {
                continue;
            }
            outcome.rows_examined += 1;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if stem == self.process.owner() {
                continue;
            }
            if let SentinelProbe::Free(file) = self.probe_for_recovery(&path) {
                if dry_run {
                    let _ = FileExt::unlock(&file);
                } else {
                    self.reap_sentinel(&path, file);
                }
            }
        }
        Ok(())
    }

    /// Whether `owner`, which has rows in the index, is dead. A free sentinel
    /// found here is reaped unless `dry_run`.
    ///
    /// An owner locks its sentinel before it writes any row, and only that
    /// owner, or a recovery that found the sentinel free, removes the file.
    /// So an owner with rows whose sentinel is gone is dead, and stays dead:
    /// no other owner ever takes its id. This cache's own owner is live.
    fn owner_is_dead(&self, processes_root: &Path, owner: &str, dry_run: bool) -> bool {
        if owner == self.process.owner() {
            return false;
        }
        // No owner this crate starts has any other shape of id, so no live
        // one does, and no path may be derived from a string the index merely
        // holds; see `is_owner_id`.
        if !is_owner_id(owner) {
            return true;
        }
        self.sentinel_is_dead(&processes_root.join(format!("{owner}.lock")), dry_run)
    }

    /// Whether the v2 process `pid`, which has `process_leases` rows with no
    /// owner, the latest written at `started_unix_ms`, is dead. A free
    /// sentinel found here is reaped unless `dry_run`.
    ///
    /// Not quite the rule for an owner. Every released v2 binary (v0.2.x,
    /// v0.3.0) commits its row first and only then creates its `<pid>.lock`
    /// and blocks locking it, so a v2 process still opening has a row and no
    /// sentinel. Under a v3 index that is a process that had passed its
    /// migrate check before the index moved on, and whose row then waited
    /// out the migration on its busy timeout, so it can land just before a
    /// recovery surveys. A missing `<pid>.lock` therefore marks the process
    /// dead only once its latest row is older than [`STAGING_SETUP_GRACE`],
    /// far longer than any open spends between that write and its create.
    /// Past that, the rule is an owner's: a v2 process deletes its row before
    /// it gives its sentinel up, and only a recovery that found the file free
    /// removes it otherwise, so rows whose `<pid>.lock` is gone are a dead
    /// process's.
    ///
    /// A free `<pid>.lock` marks the process dead whatever the row's age, and
    /// is reaped. A v2 process caught between its create and its lock is the
    /// one live process that misjudges, and no grace could spare it without
    /// also sparing the dead: no released v2 binary looks at the path again
    /// once it has the lock, so after the reap it runs on holding an unlinked
    /// file and reads as dead from then on (see [`Self::reap_sentinel`]).
    /// That, and a v2 binary old enough to lose its own sentinel, is the
    /// window the README's notes on v2 processes accept, in which recovery
    /// clears counts the process may still hold.
    fn legacy_process_is_dead(
        &self,
        processes_root: &Path,
        pid: i64,
        started_unix_ms: i64,
        dry_run: bool,
    ) -> bool {
        let path = processes_root.join(format!("{pid}.lock"));
        match self.probe_for_recovery(&path) {
            SentinelProbe::Missing => !within_setup_grace(started_unix_ms),
            SentinelProbe::Held => false,
            SentinelProbe::Free(file) => {
                self.settle_free_sentinel(&path, file, dry_run);
                true
            }
        }
    }

    /// Whether the sentinel at `path` says its process is dead: missing, or
    /// free and still named by `path`. A free one is reaped unless `dry_run`.
    fn sentinel_is_dead(&self, path: &Path, dry_run: bool) -> bool {
        match self.probe_for_recovery(path) {
            SentinelProbe::Missing => true,
            SentinelProbe::Held => false,
            SentinelProbe::Free(file) => {
                self.settle_free_sentinel(path, file, dry_run);
                true
            }
        }
    }

    /// Reap the free sentinel at `path`, whose lock `file` holds, or for a
    /// `dry_run` only give the lock back.
    fn settle_free_sentinel(&self, path: &Path, file: File, dry_run: bool) {
        if dry_run {
            let _ = FileExt::unlock(&file);
        } else {
            self.reap_sentinel(path, file);
        }
    }

    /// What [`Self::recover_lease_owners`] has to settle, read on `conn`
    /// (inside its transaction when it is about to act).
    fn survey_leases(
        &self,
        conn: &Connection,
        processes_root: &Path,
        dry_run: bool,
    ) -> Result<LeaseSurvey> {
        let owners: Vec<String> = {
            let mut statement = conn
                .prepare(
                    "SELECT owner FROM cas_leases \
                     UNION SELECT owner FROM process_leases WHERE owner IS NOT NULL",
                )
                .map_err(map_sql)?;
            statement
                .query_map([], |row| row.get(0))
                .map_err(map_sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(map_sql)?
        };
        let dead_owners = owners
            .into_iter()
            .filter(|owner| self.owner_is_dead(processes_root, owner, dry_run))
            .collect();
        // Each pid with when its latest row was written: a young row may be a
        // v2 process's still opening; see `legacy_process_is_dead`.
        let legacy_pids: Vec<(i64, i64)> = {
            let mut statement = conn
                .prepare(
                    "SELECT pid, MAX(started_unix_ms) FROM process_leases \
                     WHERE owner IS NULL GROUP BY pid",
                )
                .map_err(map_sql)?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(map_sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(map_sql)?
        };
        // A released v2 binary writes its row before it creates and locks its
        // sentinel, so a v2 process that has only just opened can be live with
        // no sentinel to show for it. Its row is spared for the setup grace
        // (see `legacy_process_is_dead`), and so is any excess it may come to
        // hold: none is cleared while such a row is that young.
        let legacy_opening = legacy_pids
            .iter()
            .any(|&(_, started_unix_ms)| within_setup_grace(started_unix_ms));
        let dead_legacy_pids = legacy_pids
            .into_iter()
            .filter(|&(pid, started_unix_ms)| {
                self.legacy_process_is_dead(processes_root, pid, started_unix_ms, dry_run)
            })
            .map(|(pid, _)| pid)
            .collect();
        // While a v2 process is live it may hold any part of the excess, so
        // the excess is only looked for once none is.
        let legacy_excess = !legacy_opening
            && !legacy_sentinel_live(processes_root)
            && conn
                .query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM cache_entries WHERE {LEASE_COUNT_DIFFERS})"
                    ),
                    [],
                    |row| row.get(0),
                )
                .map_err(map_sql)?;
        Ok(LeaseSurvey {
            dead_owners,
            dead_legacy_pids,
            legacy_excess,
        })
    }

    /// [`probe_sentinel`], firing the test-only `recovery_probe_seam` once the
    /// file is open.
    fn probe_for_recovery(&self, path: &Path) -> SentinelProbe {
        probe_sentinel(path, || {
            #[cfg(test)]
            fire_seam(&self.recovery_probe_seam, path);
        })
    }

    /// Unlink the dead sentinel at `path` while still holding the lock
    /// [`probe_sentinel`] took on it, then release the lock. An owner never
    /// waits on its sentinel's lock, which it publishes already held (see
    /// [`lock_owner_sentinel`]). A v2 process opens `<pid>.lock`, creating it
    /// if need be, and only then locks it, though, and the file it goes on
    /// to lock can be one this reaps: a dead process's whose pid it took
    /// over, or its own, found free between its create and its lock. No
    /// released v2 binary (v0.2.x, v0.3.0) looks at the path again once it
    /// has the lock, so either way it runs on holding a file no path names,
    /// and reads as dead from then on (see [`Self::legacy_process_is_dead`]);
    /// the unlink-before-unlock order spares it nothing.
    fn reap_sentinel(&self, path: &Path, file: File) {
        #[cfg(test)]
        fire_seam(&self.recovery_reap_seam, path);
        let _ = fs::remove_file(path);
        let _ = FileExt::unlock(&file);
    }

    /// Whether settling may unlink `cas_key`'s blob on the word of `marker`:
    /// only a blob the dead run's own link created, or its own replace put at
    /// the CAS path (see [`replace_cas_file`]), whose marker is then that
    /// very file. A marker that is a separate copy means the link found the
    /// blob already there, published by someone else.
    fn may_settle(&self, marker: &Path, cas_key: &str) -> bool {
        cas_path(&self.store_dir, cas_key)
            .is_ok_and(|blob| same_file::is_same_file(marker, blob).unwrap_or(false))
    }

    /// How many blobs [`Self::settle_crashed_staging`] would unlink now,
    /// without unlinking or removing anything.
    fn stranded_publications(&self, conn: &Connection) -> Result<u64> {
        let processes_root = self.state_dir.join("processes");
        let self_pid = std::process::id() as i64;
        let mut stranded = 0;
        for entry in fs::read_dir(self.store_dir.join("staging"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let dir = entry.path();
            if dir == self.staging_root
                || !entry.file_type().is_ok_and(|kind| kind.is_dir())
                || !instance_dir_is_orphan(&dir, &processes_root, self_pid)
            {
                continue;
            }
            for (cas_key, marker) in publication_markers(&dir) {
                if !cas_is_tracked(conn, &cas_key)? && self.may_settle(&marker, &cas_key) {
                    stranded += 1;
                }
            }
        }
        Ok(stranded)
    }

    /// Reap the staging dirs of runs that died, and settle the publications
    /// such a run had in flight when it did.
    ///
    /// A publication renames its staged blob to `<cas_key>.<n>.pub` in its own
    /// staging dir before linking it into the CAS, and removes that name once
    /// its rows commit, so a marker left in a dead run's dir names exactly the
    /// blobs a crash may have stranded. Each is rechecked under the write lock
    /// and unlinked if no row tracks it; see [`unlink_rowless_cas`]. Every
    /// staging dir under the root belongs to the root's one index, so that
    /// index's rows answer whether the blob is tracked. A dir is removed only
    /// once nothing in it is unsettled, so a crash during settling leaves the
    /// markers for the next pass.
    ///
    /// Settling unlinks only a blob the dead run's own link created.
    fn settle_crashed_staging(&self, conn: &Connection) -> u64 {
        let staging_parent = self.store_dir.join("staging");
        let processes_root = self.state_dir.join("processes");
        let Ok(entries) = fs::read_dir(&staging_parent) else {
            return 0;
        };
        let self_pid = std::process::id() as i64;
        let mut reclaimed = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                // Legacy loose staging file from the pre-instance-scoping layout.
                if file_type.is_file() {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if path == self.staging_root
                || !instance_dir_is_orphan(&path, &processes_root, self_pid)
            {
                continue;
            }
            let markers = publication_markers(&path);
            if !markers.is_empty() {
                let mut settled = true;
                for (cas_key, marker) in markers {
                    match unlink_rowless_cas(conn, &self.store_dir, &cas_key, || {
                        #[cfg(test)]
                        fire_seam(&self.rowless_unlink_seam, cas_key.as_str());
                        self.may_settle(&marker, &cas_key)
                    }) {
                        Ok(true) => reclaimed += 1,
                        Ok(false) => {}
                        Err(error) => {
                            settled = false;
                            tracing::debug!(
                                cas_key,
                                error = %error,
                                "cache could not settle a dead run's publication; \
                                 its marker is kept for a later pass"
                            );
                        }
                    }
                }
                if !settled {
                    continue;
                }
            }
            let _ = fs::remove_dir_all(&path);
        }
        if reclaimed > 0 {
            tracing::info!(
                reclaimed,
                "cache reclaimed blobs a dead run linked and never committed"
            );
        }
        reclaimed
    }

    /// Explicit full sweep: unlink every file under `sha256/` that no row of
    /// this index tracks. Returns how many it unlinked.
    ///
    /// Sweep untracked blobs inside the store, rechecking under the write lock.
    /// A live staging directory without a matching index owner prevents a safe sweep.
    pub fn sweep_rowless_blobs(&self) -> Result<u64> {
        self.settle_queued_releases();
        if let Some(user) = self.older_release_user() {
            return Err(self.older_release_refusal(&user));
        }
        let conn = self.conn()?;
        let tracked: std::collections::HashSet<String> = {
            let mut statement = conn
                .prepare("SELECT cas_key FROM cache_entries UNION SELECT cas_key FROM entries")
                .map_err(map_sql)?;
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(map_sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(map_sql)?
        };
        // The set predates the walk, so a key published since shows up as a
        // candidate; the recheck under the write lock is what decides.
        let candidates: Vec<String> = cas_files(&self.store_dir)
            .into_iter()
            .filter(|cas_key| !tracked.contains(cas_key))
            .collect();
        let mut swept = 0;
        for cas_key in candidates {
            let mut refused = None;
            match unlink_rowless_cas(&conn, &self.store_dir, &cas_key, || {
                #[cfg(test)]
                fire_seam(&self.rowless_unlink_seam, cas_key.as_str());
                refused = self.older_release_user();
                refused.is_none()
            }) {
                Ok(_) if refused.is_some() => {
                    let user = refused.expect("checked above");
                    tracing::warn!(
                        swept,
                        "cache rowless sweep stopped: a process of an older release uses the root"
                    );
                    return Err(self.older_release_refusal(&user));
                }
                Ok(true) => swept += 1,
                Ok(false) => {}
                Err(error) => tracing::debug!(
                    cas_key,
                    error = %error,
                    "cache rowless sweep could not reclaim a blob"
                ),
            }
        }
        if swept > 0 {
            tracing::info!(swept, "cache rowless sweep reclaimed blobs");
        }
        Ok(swept)
    }

    /// A live staging directory can belong to a writer outside this index.
    fn older_release_user(&self) -> Option<OlderReleaseUser> {
        let processes_root = self.state_dir.join("processes");
        let self_pid = std::process::id() as i64;
        let entries = fs::read_dir(self.store_dir.join("staging")).ok()?;
        entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|dir| *dir != self.staging_root && dir.is_dir())
            .filter(|dir| !instance_dir_is_orphan(dir, &processes_root, self_pid))
            .find(|dir| {
                !instance_dir_owner(dir)
                    .is_some_and(|owner| processes_root.join(format!("{owner}.lock")).exists())
            })
            .map(OlderReleaseUser::Staging)
    }

    /// The refusal [`Self::sweep_rowless_blobs`] returns for `user`, naming
    /// what to stop or remove.
    fn older_release_refusal(&self, user: &OlderReleaseUser) -> Error {
        let detail = match user {
            OlderReleaseUser::Staging(dir) => format!(
                "the live staging dir {} belongs to a process that does not use this \
                 root's index, such as a host still on an older release; stop every \
                 process that uses this cache_root, on every release, then sweep",
                dir.display()
            ),
        };
        Error::new(
            ErrorCode::Unsupported,
            format!(
                "refusing to sweep {}: a process of an older release may still use it, and \
                 every blob it tracks would look rowless here ({detail})",
                self.store_dir.display()
            ),
        )
    }

    /// Dry-run variant of [`Self::recover`]; does not mutate.
    ///
    /// It judges the lease owners by the same rules recovery does, and counts
    /// the rows recovery would tear down or rewrite for the dead ones, for
    /// dead v2 processes and for the v2 processes' excess it would clear (see
    /// [`RecoveryOutcome::rows_reaped`]), beside the rows whose blob is gone
    /// and the publications settling would reclaim. Probing a sentinel takes
    /// its lock and releases it at once; nothing is reaped or written.
    pub fn recover_dry_run(&self) -> Result<RecoveryOutcome> {
        let mut outcome = RecoveryOutcome::default();
        let processes_root = self.state_dir.join("processes");
        self.sweep_sentinels(&processes_root, &mut outcome, true)?;
        let conn = self.conn()?;
        outcome.rows_reaped += self
            .survey_leases(&conn, &processes_root, true)?
            .rows_to_settle(&conn)?;
        let mut stmt = conn
            .prepare("SELECT cas_key FROM entries")
            .map_err(map_sql)?;
        let rows: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(map_sql)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sql)?;
        drop(stmt);
        for cas_key in &rows {
            let path = cas_path(&self.store_dir, cas_key)?;
            if !path.exists() {
                outcome.missing_cas_removed += 1;
            }
        }
        outcome.stranded_publications_reclaimed = self.stranded_publications(&conn)?;
        Ok(outcome)
    }
}

/// What [`ByteCache::older_release_user`] found under the root.
enum OlderReleaseUser {
    /// A live staging dir no owner of this index runs.
    Staging(PathBuf),
}

const KEY_LOCK_ATTEMPTS: u32 = 8;

struct CacheKeyLock {
    file: File,
}

impl Drop for CacheKeyLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Publish a staged blob into the CAS: hard-link it into place. The staged
/// name stays; the caller removes it once the publication's rows commit.
/// Returns whether the file now at the CAS path is this call's own, so a
/// publication that fails to commit afterwards knows whether the file is its
/// own to reclaim, and one that commits knows whether it may call the bytes
/// verified. Runs inside the caller's IMMEDIATE publishing transaction, `tx`.
///
/// # When an existing file is adopted, and when it is replaced
///
/// A file already at the CAS path is normally another publication of the same
/// content, and is adopted as it is: the key is the content's hash, so the
/// bytes should be identical, and hashing them to make sure would read the
/// whole blob while holding SQLite's cross-process write lock, on the common
/// dedup path.
///
/// "Should be" fails for a file a read found corrupt and the purge could not
/// remove, because its unlink failed or a lease or pin held it (and `lookup`
/// always holds one, its own). The purge drops the reading target's row, so
/// that caller refetches and republishes the same content; adopting would
/// hand it the corrupt file again, and the quarantine and the refetch would
/// loop for as long as the file survives. So the file is **replaced** instead
/// when either says it is bad:
///
/// - the key is tombstoned: the purge records every corrupt file it leaves in
///   place in `cas_tombstones`, and a damaged file whose length is intact can
///   be told apart no other way without hashing it;
/// - the file's size differs from the staged copy's. One stat, and it also
///   catches a damaged file no purge of this index ever saw, such as one an
///   older release left behind.
///
/// A replace that fails fails the publication: it never falls back to
/// adopting a file it has just judged bad. The caller then serves the object
/// uncached. See [`replace_cas_file`] for how the file is swapped, and why a
/// crash in the middle is settled like a fresh link.
///
/// A file a lease or pin holds is never replaced, bad or not: a leased blob
/// may be a pinned delegate's, whose path a reader may have mapped, and the
/// pinned guarantee is that ovstorage never renames over it while the lease
/// is held. The publication fails without trying the replace and without
/// recording a cooldown, so reads are served uncached from the inner layer
/// until the last lease or pin is released, and the next publish after that
/// replaces the file.
///
/// # Why a failed replace cools the key down
///
/// A replace that fails reports [`CasPublication::ReplaceFailed`], and the
/// caller records the failure on the key's tombstone, tombstoning the key
/// if it was not already (see [`record_failed_replace`]). For
/// [`REPLACE_COOLDOWN`] after that, every publish of the key fails at once,
/// without trying the replace.
///
/// On Windows a publication whose replace meets another process's hold on
/// the old file (or on its own copy) waits for the hold to end, off the write
/// lock, for up to [`HELD_FILE_WAIT`] (see [`ByteCache::put_staged_locked`]).
/// A host that keeps a corrupt blob open without `FILE_SHARE_DELETE` for its
/// whole session outlasts every wait, and the key stays tombstoned, so every
/// read of a target naming it misses and refetches. Were each of those
/// publishes to try the replace, each would wait the whole
/// [`HELD_FILE_WAIT`] before serving its caller, for as long as the host held
/// the file. The cooldown bounds that to one wait per key per
/// [`REPLACE_COOLDOWN`]. It costs a key whose file did become replaceable
/// within the cooldown no more than being served uncached until the cooldown
/// ends.
///
/// # Why the staging file is fsynced and this directory is not
///
/// These look like two halves of one durability decision and are not. The
/// staging `sync_all` before this call protects **content**: without it a
/// crash can leave a CAS file whose bytes are torn while the index row says it
/// is complete, and readers verify size rather than hash by default, so torn
/// bytes would be served as valid. That is a wrong-answer failure.
///
/// Syncing this directory would protect the **name**. Losing it leaves a row
/// pointing at a file that is not there, which `get_entry_inner` treats as a
/// miss, drops via `drop_orphan_entry`, and re-fetches. That is a re-fetch, on
/// a cache, after a power loss.
///
/// So the asymmetry is deliberate: one prevents serving wrong bytes, the other
/// prevents one self-healing miss, and the second would cost an fsync on every
/// fill — including every availability-row write, the hottest path here. Note
/// also that `synchronous = NORMAL` already declines full power-loss
/// durability at the SQLite layer, so the row this name pairs with is not
/// durable either.
fn publish_cas(
    tx: &Connection,
    staged: &Path,
    dest: &Path,
    cas_key: &str,
    size: u64,
    replace_announced: &mut bool,
    last_try: bool,
) -> Result<CasPublication> {
    match fs::hard_link(staged, dest) {
        Ok(()) => return Ok(CasPublication::Own),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            let mapped = map_io(error);
            return Err(Error::new(
                mapped.code(),
                format!(
                    "cache cannot link its staged copy to {}: {}",
                    dest.display(),
                    mapped.message()
                ),
            ));
        }
    }
    let wrong_size = match fs::metadata(dest) {
        Ok(existing) => existing.len() != size,
        // Gone since the link met it, which only something outside this
        // index's write lock can do. The replace then simply puts the file
        // there.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(map_io(error)),
    };
    let tombstone = tombstone(tx, cas_key)?;
    if !wrong_size && tombstone.is_none() {
        return Ok(CasPublication::Adopted);
    }
    // A held lease or pin makes the file a pinned delegate's (see
    // `ovstorage.h`'s `OvStorage_LocalDelegate`): it is never renamed over,
    // however bad it is. The publication fails, so the caller serves this
    // read from the inner layer, and no cooldown is recorded: the first
    // publish after the last release replaces the file.
    if cas_is_pinned(tx, cas_key)? {
        tracing::debug!(
            cas_key,
            wrong_size,
            "cache publication leaves a leased CAS file it must not adopt in place"
        );
        return Err(Error::new(
            ErrorCode::Transient,
            format!(
                "cache cannot publish {cas_key}: the file at its CAS path must be \
                 replaced, and a lease or pin still holds it"
            ),
        ));
    }
    if let Some(failed) = tombstone.and_then(|tombstone| tombstone.replace_failed_unix_ms)
        && within_replace_cooldown(failed, unix_ms())
    {
        return Err(Error::new(
            ErrorCode::Transient,
            format!(
                "cache cannot publish {cas_key}: the file at its CAS path must be \
                 replaced, and a replace of it failed less than {}s ago",
                REPLACE_COOLDOWN.as_secs()
            ),
        ));
    }
    // Once per publication, whichever try first reaches the replace: a try
    // after a hold is the same replace.
    if !std::mem::replace(replace_announced, true) {
        tracing::warn!(
            cas_key,
            wrong_size,
            "cache publication replaces a CAS file it must not adopt"
        );
    }
    Ok(match replace_cas_file(staged, dest, last_try) {
        Ok(()) => CasPublication::Own,
        Err(error) => CasPublication::ReplaceFailed(error),
    })
}

/// What [`publish_cas`] did at the CAS path.
enum CasPublication {
    /// The file there is the publication's own: its link created it, or its
    /// replace put it there.
    Own,
    /// The file there was already the content's, and is adopted as it is.
    Adopted,
    /// The file there had to be replaced, and the replace failed with this
    /// error, leaving the file as it was. The caller tries the publication
    /// again after a pause when the error is another process's hold (see
    /// [`is_held`]); otherwise, and once its held-file wait is over, it fails
    /// the publication and records the failure (see
    /// [`record_failed_replace`]).
    ReplaceFailed(publication_error::CasReplaceError),
}

/// Whether a replace that failed at `failed_unix_ms` still holds back
/// publishes of its key at `now_unix_ms`. A failure stamped later than now,
/// which only a clock set back can produce, does not: the key is then tried
/// again rather than refused until the clock catches up.
fn within_replace_cooldown(failed_unix_ms: i64, now_unix_ms: i64) -> bool {
    let elapsed = now_unix_ms.saturating_sub(failed_unix_ms);
    (0..REPLACE_COOLDOWN.as_millis() as i64).contains(&elapsed)
}

/// How long after a publish failed to replace a key's CAS file every later
/// publish of that key fails without trying the replace again. See
/// [`publish_cas`].
pub(crate) const REPLACE_COOLDOWN: Duration = Duration::from_secs(30);

/// Put `staged` at the CAS path `dest` in place of the file already there:
/// hard-link it to a fresh name beside it in the instance staging dir, then
/// rename that name over `dest`. Every path that replaces a CAS file goes
/// through here, so a test can make it fail (see `refuse_cas_replace`).
///
/// `staged` is the publication marker, and it must keep its own name: until
/// the rows commit it is the record of the publication in flight. After the
/// rename the marker and the CAS path name one file, exactly as after a
/// fresh link, so a crash before COMMIT is settled the same way: the marker
/// is the blob's own file, and settling unlinks it if no row tracks the key
/// (see [`ByteCache::settle_crashed_staging`]). A crash between the link and
/// the rename leaves only the extra name, inside a staging dir that settling
/// removes whole.
///
/// The rename is atomic on Unix, so a reader opening the path gets either
/// the old file or the new one, and one that already has the old file open
/// keeps reading it. On Windows `std::fs::rename` replaces an existing file
/// too, but fails while anyone holds the old file, or the staged copy, open
/// without `FILE_SHARE_DELETE`. The rename runs once, under the write lock;
/// the caller waits such a hold out off the lock and tries again (see
/// [`is_held`] and [`ByteCache::put_staged_locked`]). A test refusal fails
/// before the filesystem is touched.
///
/// Windows also denies the rename while a section of the old file is in use,
/// which no wait is sure to outlast. The replace then moves the old file
/// aside and links `staged` at `dest`, under the same lock and without
/// waiting; see [`replace_aside`].
fn replace_cas_file(
    staged: &Path,
    dest: &Path,
    last_try: bool,
) -> std::result::Result<(), publication_error::CasReplaceError> {
    let failure = |operation, error| {
        publication_error::CasReplaceError::new(operation, error, staged, dest, last_try)
    };
    #[cfg(test)]
    if let Some((held, attempts)) = REFUSED_CAS_REPLACES.lock().ok().and_then(|refused| {
        refused
            .iter()
            .find(|refusal| refusal.path == dest)
            .map(|refusal| (refusal.held, Arc::clone(&refusal.attempts)))
    }) {
        attempts.fetch_add(1, Ordering::SeqCst);
        let error = if held {
            std::io::Error::new(std::io::ErrorKind::ResourceBusy, SeamHold)
        } else {
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        };
        return Err(failure("test refusal", error));
    }
    let replacement = staged.with_extension(CAS_REPLACEMENT_EXTENSION);
    // A try whose cleanup a hold refused can leave the name behind.
    match fs::remove_file(&replacement) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(failure("remove stale replacement", error)),
    }
    fs::hard_link(staged, &replacement)
        .map_err(|error| failure("create replacement hard link", error))?;
    clear_cas_read_only(dest)
        .map_err(|error| failure("clear destination read-only attribute", error))
        .and_then(|()| {
            #[cfg(test)]
            CAS_REPLACE_RENAMES.with(|renames| renames.set(renames.get() + 1));
            replace_aside::rename_over_or_set_aside(staged, &replacement, dest).map_err(|failed| {
                failure(failed.operation, failed.error).with_refused_move(failed.refused_move)
            })
        })
        .inspect_err(|_| {
            let _ = fs::remove_file(&replacement);
            // The old file stays published; put its attribute back.
            let _ = set_cas_read_only(dest);
        })
}

#[cfg(test)]
mod frozen_names;
#[cfg(test)]
mod key_locks;
mod publication_error;
mod replace_aside;
#[cfg(test)]
pub(crate) use replace_aside::{deny_cas_rename_over, deny_cas_rename_over_pausing};

#[cfg(test)]
thread_local! {
    /// How many times [`replace_cas_file`] has tried its rename over a CAS
    /// file on this thread: the evidence that a replace under a real hold
    /// tries exactly once.
    static CAS_REPLACE_RENAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times [`replace_cas_file`] has tried its rename on this thread.
#[cfg(test)]
pub(crate) fn cas_replace_renames() -> usize {
    CAS_REPLACE_RENAMES.with(std::cell::Cell::get)
}

/// The one bound on how long the cache waits for another process to stop
/// holding a file (see [`crate::fs_retry`]): how long a publication, an open
/// or a new lease owner waits out a hold on a file one of its renames needs
/// before it fails, and how long a deferred reclaim is retried. It is the
/// default of the C file backend's `held_name_wait_ms`, its wait for the same
/// holds. Nothing bounded by it holds the write lock: a publication waits
/// with the lock released (see [`ByteCache::put_staged_locked`]), and a
/// deferred reclaim is retried one attempt per later write (see
/// [`ByteCache::defer_reclaim`]), so a publication's wait delays only its own
/// caller.
pub(crate) const HELD_FILE_WAIT: Duration = Duration::from_secs(30);

/// The bound on every test's wait for an event a correct cache delivers
/// promptly: a thread or process starting, a competitor reaching a seam or
/// finishing once it is let go. It only turns a hang into a failure, so it
/// is set past anything a correct run can take on a loaded host: a
/// publication waiting out a scanner's hold for up to [`HELD_FILE_WAIT`], and
/// machine-wide stalls of seconds on top.
#[cfg(test)]
pub(crate) const TEST_EVENT_BOUND: Duration = Duration::from_secs(2 * HELD_FILE_WAIT.as_secs());

/// Wait until `happened` holds, polling, for at most [`TEST_EVENT_BOUND`];
/// panic naming `what` if it never does, so a test whose event never comes
/// fails instead of hanging.
#[cfg(test)]
#[track_caller]
pub(crate) fn wait_for_event(what: &str, mut happened: impl FnMut() -> bool) {
    let deadline = Instant::now() + TEST_EVENT_BOUND;
    while !happened() {
        assert!(
            Instant::now() < deadline,
            "{what} did not happen within {TEST_EVENT_BOUND:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether another open file description holds `file`'s exclusive lock,
/// probed through `file`. A lock the probe takes is released explicitly
/// before this returns, not left to the descriptor's close: a child process
/// another test spawns at that moment can inherit the descriptor until it
/// execs, and would hold the lock past the close.
#[cfg(test)]
pub(crate) fn lock_is_held(file: &File) -> bool {
    if file.try_lock_exclusive().is_ok() {
        let _ = FileExt::unlock(file);
        false
    } else {
        true
    }
}

/// Release a lock a test took on `file` explicitly, then close it, for the
/// reason [`lock_is_held`] gives.
#[cfg(test)]
pub(crate) fn release_lock(file: File) {
    let _ = FileExt::unlock(&file);
    drop(file);
}

/// Join a test's helper thread, and, when it panicked, panic with its message
/// and what the operation under test returned. A helper whose bounded wait
/// for a seam timed out panics because the operation never reached the seam,
/// and only the operation's result says why.
#[cfg(test)]
#[track_caller]
pub(crate) fn join_reporting<T>(
    thread: std::thread::JoinHandle<T>,
    helper: &str,
    operation: &str,
    result: &dyn std::fmt::Debug,
) -> T {
    thread.join().unwrap_or_else(|panic| {
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("a panic with no message");
        panic!("the {helper} thread panicked: {message}; {operation} returned {result:?}")
    })
}

/// What a test seam or hook left when it fired, or, when it did not, a panic
/// naming the seam and what the operation under test returned. A seam that
/// stays silent most often means the operation failed, or took another path,
/// before reaching it, and only its result says which; a race test checks its
/// seam through here before it looks at that result, so the failure names
/// both.
#[cfg(test)]
#[track_caller]
pub(crate) fn seam_fired<E>(
    evidence: Option<E>,
    seam: &str,
    operation: &str,
    result: &dyn std::fmt::Debug,
) -> E {
    evidence.unwrap_or_else(|| {
        panic!("the {seam} seam did not fire for {operation}; {operation} returned {result:?}")
    })
}

/// [`seam_fired`] for a seam that counts its firings: panics unless it fired
/// exactly `expected` times, naming the seam, the count and what the
/// operation under test returned.
#[cfg(test)]
#[track_caller]
pub(crate) fn assert_seam_fired_times(
    fired: usize,
    expected: usize,
    seam: &str,
    operation: &str,
    result: &dyn std::fmt::Debug,
) {
    assert!(
        fired == expected,
        "the {seam} seam fired {fired} times for {operation}, not {expected}; {operation} \
         returned {result:?}"
    );
}

/// Whether a publication's rename failed only because another process holds
/// the file: see [`crate::fs_retry::is_held_rename_failure`]. A test's
/// `hold_cas_replace` or `hold_staged_renames` counts as one on every
/// platform.
fn is_held(error: &std::io::Error) -> bool {
    #[cfg(test)]
    if error.get_ref().is_some_and(|inner| inner.is::<SeamHold>()) {
        return true;
    }
    is_held_rename_failure(error)
}

/// How one try of a publication's transaction ended.
enum PublishAttempt {
    /// It committed (`true`), or its guard refused it (`false`).
    Done(bool),
    /// One of its renames met another process's hold on a file. The
    /// transaction rolled back, so the publication may be tried again.
    Held,
}

/// The error a publication returns when its rename to `path` (described by
/// `action`, as in "cannot {action} {path}") fails with `error`, after
/// waiting `waited` for a hold to end. The message names the path either
/// way. The code follows what the error can mean: a sharing or lock
/// violation is only ever another handle's hold, so it is `Transient`; an
/// `ERROR_ACCESS_DENIED` is a hold or a permanent denial (a DACL), which the
/// error cannot tell apart, so it keeps the `PermissionDenied` [`map_io`]
/// gives it and the message names both.
fn publish_rename_error(
    action: &str,
    path: &Path,
    error: std::io::Error,
    waited: Duration,
) -> Error {
    let held = is_held(&error);
    let mapped = map_io(error);
    if !held {
        return Error::new(
            mapped.code(),
            format!(
                "cache cannot {action} {}: {}",
                path.display(),
                mapped.message()
            ),
        );
    }
    let (code, cause) = if mapped.code() == ErrorCode::PermissionDenied {
        (
            ErrorCode::PermissionDenied,
            "another process held a file the rename needs without delete sharing, \
             or permissions deny the rename,",
        )
    } else {
        (
            ErrorCode::Transient,
            "another process held a file the rename needs without delete sharing",
        )
    };
    Error::new(
        code,
        format!(
            "cache cannot {action} {}: {cause} for the whole {:.1}s the publication \
             waits: {}",
            path.display(),
            waited.as_secs_f64(),
            mapped.message()
        ),
    )
}

/// Extension of the name [`replace_cas_file`] links a marker to before
/// renaming it over the CAS path. It replaces the marker's own `pub`, so the
/// name is unique to the publication and is never mistaken for a marker.
const CAS_REPLACEMENT_EXTENSION: &str = "replace";

/// A CAS path whose replace [`replace_cas_file`] refuses.
#[cfg(test)]
struct CasReplaceRefusal {
    path: PathBuf,
    /// Whether the refusal stands for another process's hold (see
    /// [`hold_cas_replace`]) rather than a permanent denial.
    held: bool,
    /// How many replaces it has refused.
    attempts: Arc<AtomicUsize>,
}

/// CAS paths whose replace [`replace_cas_file`] refuses, keyed as
/// [`REFUSED_CAS_UNLINKS`] is.
#[cfg(test)]
static REFUSED_CAS_REPLACES: Mutex<Vec<CasReplaceRefusal>> = Mutex::new(Vec::new());

/// The error a [`hold_cas_replace`] refusal or a held staged rename (see
/// [`ByteCache::hold_staged_renames`]) carries, which [`is_held`] takes for
/// another process's hold on every platform. Its kind is a sharing
/// violation's, so it reports as one.
#[cfg(test)]
#[derive(Debug)]
struct SeamHold;

#[cfg(test)]
impl std::fmt::Display for SeamHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("held by a test")
    }
}

#[cfg(test)]
impl std::error::Error for SeamHold {}

/// Make every replace of the CAS file at `path` through [`replace_cas_file`]
/// fail with `PermissionDenied`, before it touches the filesystem, until the
/// returned guard drops. The refusal stands for a permanent denial, so the
/// publication fails at once. The guard counts the replaces it refused.
#[cfg(test)]
pub(crate) fn refuse_cas_replace(path: &Path) -> RefusedCasReplace {
    register_cas_replace_refusal(path, false)
}

/// Like [`refuse_cas_replace`], but the refusal stands for another process
/// holding the file, as a scanner does on Windows: the publication waits it
/// out off the write lock and tries again, until its held-file wait ends.
#[cfg(test)]
pub(crate) fn hold_cas_replace(path: &Path) -> RefusedCasReplace {
    register_cas_replace_refusal(path, true)
}

#[cfg(test)]
fn register_cas_replace_refusal(path: &Path, held: bool) -> RefusedCasReplace {
    let attempts = Arc::new(AtomicUsize::new(0));
    REFUSED_CAS_REPLACES
        .lock()
        .expect("refused replaces lock")
        .push(CasReplaceRefusal {
            path: path.to_path_buf(),
            held,
            attempts: Arc::clone(&attempts),
        });
    RefusedCasReplace {
        path: path.to_path_buf(),
        attempts,
    }
}

/// Guard from [`refuse_cas_replace`] and [`hold_cas_replace`]: replaces of
/// its path succeed again once it drops.
#[cfg(test)]
pub(crate) struct RefusedCasReplace {
    path: PathBuf,
    attempts: Arc<AtomicUsize>,
}

#[cfg(test)]
impl RefusedCasReplace {
    /// How many replaces of the path this guard has refused so far: each is
    /// one call that reached [`replace_cas_file`].
    pub(crate) fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
impl Drop for RefusedCasReplace {
    fn drop(&mut self) {
        if let Ok(mut refused) = REFUSED_CAS_REPLACES.lock()
            && let Some(index) = refused.iter().position(|refusal| refusal.path == self.path)
        {
            refused.remove(index);
        }
    }
}

/// Whether `cas_key` is tombstoned: a purge found its file corrupt, or a
/// publish found it the wrong size and could not replace it, and the file
/// was left in place. A tombstoned blob is never leased, so every lookup of
/// a target naming it misses and refetches, and the next publication of the
/// key replaces the file rather than adopting it (see [`publish_cas`]).
fn is_tombstoned(conn: &Connection, cas_key: &str) -> Result<bool> {
    Ok(tombstone(conn, cas_key)?.is_some())
}

/// A key's row in `cas_tombstones`.
struct Tombstone {
    /// When a publish last failed to replace the key's file, if one has
    /// since the key was tombstoned.
    replace_failed_unix_ms: Option<i64>,
}

/// `cas_key`'s tombstone, if it is tombstoned.
fn tombstone(conn: &Connection, cas_key: &str) -> Result<Option<Tombstone>> {
    conn.query_row(
        "SELECT replace_failed_unix_ms FROM cas_tombstones WHERE cas_key = ?1",
        params![cas_key],
        |row| {
            Ok(Tombstone {
                replace_failed_unix_ms: row.get(0)?,
            })
        },
    )
    .optional()
    .map_err(map_sql)
}

/// Tombstone `cas_key`, inside the caller's transaction: its file is corrupt
/// and is being left in place. A key marked again keeps its first mark.
fn mark_tombstone(conn: &Connection, cas_key: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO cas_tombstones (cas_key, marked_unix_ms) VALUES (?1, ?2) \
         ON CONFLICT(cas_key) DO NOTHING",
        params![cas_key, unix_ms()],
    )
    .map_err(map_sql)?;
    Ok(())
}

/// Record, inside the caller's transaction, that a publish has just failed
/// to replace `cas_key`'s file, which starts the key's [`REPLACE_COOLDOWN`]
/// (see [`publish_cas`]). A key with no tombstone gets one: its file is the
/// wrong size, so it is as bad as one a purge left, and it stays in place.
fn record_failed_replace(conn: &Connection, cas_key: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO cas_tombstones (cas_key, marked_unix_ms, replace_failed_unix_ms) \
         VALUES (?1, ?2, ?2) \
         ON CONFLICT(cas_key) DO UPDATE SET \
             replace_failed_unix_ms = excluded.replace_failed_unix_ms",
        params![cas_key, unix_ms()],
    )
    .map_err(map_sql)?;
    Ok(())
}

/// Lift `cas_key`'s tombstone, if it has one, inside the caller's transaction.
/// Every path that unlinks or replaces a CAS file calls this in the
/// transaction that does it, since the file the tombstone marked is gone.
fn clear_tombstone(conn: &Connection, cas_key: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM cas_tombstones WHERE cas_key = ?1",
        params![cas_key],
    )
    .map_err(map_sql)?;
    Ok(())
}

/// Suffix of a publication marker: the staged blob, renamed to
/// `<cas_key>.<n>.pub` in its instance staging dir for the span between linking
/// it into the CAS and committing its rows.
const PUBLICATION_MARKER_SUFFIX: &str = ".pub";

/// A marker name in `staging_root` for a new publication of `cas_key`. The `n`
/// in it is this publication's own, so a later publication of the same content
/// never takes over, or removes, a marker an earlier one kept: each is removed
/// only by the publication that made it, or by settling.
fn new_publication_marker(staging_root: &Path, cas_key: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    staging_root.join(format!("{cas_key}.{n}{PUBLICATION_MARKER_SUFFIX}"))
}

/// The marker `dir` holds for `cas_key`, or a path that does not exist when it
/// holds none, for tests that look for one.
#[cfg(test)]
fn existing_publication_marker(dir: &Path, cas_key: &str) -> PathBuf {
    publication_markers(dir)
        .into_iter()
        .find(|(key, _)| key == cas_key)
        .map(|(_, marker)| marker)
        .unwrap_or_else(|| dir.join(format!("{cas_key}.none{PUBLICATION_MARKER_SUFFIX}")))
}

/// The least string greater than every string starting with `prefix`, under
/// SQLite's BINARY collation. `None` when the prefix has no successor (empty,
/// or every trailing byte already maximal), which leaves the caller an
/// unbounded-above range.
fn prefix_upper_bound(prefix: &str) -> Option<Vec<u8>> {
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.pop() {
        if last < 0xFF {
            bytes.push(last + 1);
            return Some(bytes);
        }
    }
    None
}

/// Width of a SHA-256 digest in lowercase hex -- the only shape a `cas_key`
/// may take.
const CAS_KEY_LEN: usize = 64;

/// Whether `cas_key` is exactly what [`sha256_hex`] produces: 64 lowercase
/// ASCII hex characters.
///
/// This is a **security boundary**, not a tidiness check. Everything below
/// derives a filesystem path from this string and then unlinks, reads or
/// hard-links it, while `cache_entries.cas_key` is TEXT with no constraint the
/// database enforces. Two shapes escape the cache root outright: an absolute
/// `rest` makes `Path::join` discard everything to its left, and `..`
/// components walk upward. The sibling-cache model puts that across a privilege
/// boundary -- a lower-privileged writer over a shared `cache_root` injects the
/// row, and the next higher-privileged process to open the cache performs the
/// deletion.
///
/// Rejecting the whole shape rather than filtering separators is the point:
/// a rule that admits only `[0-9a-f]{64}` cannot express a separator, a `..`,
/// a drive prefix, a NUL, or a non-ASCII byte, so it needs no list of the
/// things it is defending against.
fn is_valid_cas_key(cas_key: &str) -> bool {
    cas_key.len() == CAS_KEY_LEN
        && cas_key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The on-disk path for `cas_key`, or an error if the key is not a digest.
///
/// Validation lives HERE, at the one place every filesystem operation on cached
/// content passes through, so no call site can forget it: the four unlink sites
/// (reclaim, corrupt purge, eviction, the lease self-heal), the path handed to
/// callers by `entry` (which is opened, read and mmapped, so an escape reads as
/// well as deletes), and the existence probes in recovery.
fn cas_path(store_dir: &Path, cas_key: &str) -> Result<PathBuf> {
    if !is_valid_cas_key(cas_key) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "CAS key is not a SHA-256 digest",
        ));
    }
    // Indexing is safe now: the key is 64 ASCII bytes, so byte 2 is a character
    // boundary. It is still done with `get` because this is reachable from
    // `Drop`, where robustness on the abnormal path is the whole reason the
    // call sits there.
    let (shard, rest) = match (cas_key.get(..2), cas_key.get(2..)) {
        (Some(shard), Some(rest)) => (shard, rest),
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "CAS key does not split on a character boundary",
            ));
        }
    };
    Ok(store_dir.join("sha256").join(shard).join(rest))
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

/// The `byte_cache` layer config key that sets
/// [`CacheOptions::allow_network_filesystem`].
pub const ALLOW_NETWORK_FILESYSTEM_KEY: &str = "allow_network_filesystem";

/// The `byte_cache` layer config key that selects [`WhenUnusable`].
pub const WHEN_UNUSABLE_KEY: &str = "when_unusable";

/// Policy for an unusable cache root: any failure while opening the cache
/// at that root. Configuration errors are not covered by this policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WhenUnusable {
    /// Fail construction when the cache cannot be opened.
    #[default]
    Fail,
    /// Forward operations unchanged to the inner layer when the cache cannot be opened.
    PassThrough,
}

impl WhenUnusable {
    /// Accepted configuration values.
    pub const ACCEPTED: [&'static str; 2] = ["fail", "pass_through"];

    /// Parse an exact, case-sensitive configuration value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fail" => Some(Self::Fail),
            "pass_through" => Some(Self::PassThrough),
            _ => None,
        }
    }

    /// The configuration spelling of this policy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::PassThrough => "pass_through",
        }
    }
}

/// Refuse `cache_root` when [`fs_probe::fs_kind`] finds it on a network
/// filesystem, unless `allowed`. The error says why and how to override.
fn refuse_network_root_unless(path: &Path, allowed: bool) -> Result<()> {
    if allowed || fs_probe::fs_kind(path) != FsKind::Network {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::NetworkFilesystemRefused,
        format!(
            "cache_root {} is on a network filesystem, which the byte cache refuses: its \
             SQLite WAL index and the flocks that guard its leases are not reliable across \
             hosts there, so two hosts can corrupt the index or unlink each other's leased \
             blobs. Use a local cache_root per host; to open this one anyway, set \
             `{ALLOW_NETWORK_FILESYSTEM_KEY} = true` on the byte_cache layer \
             (CacheOptions::allow_network_filesystem in Rust), or \
             OVSTORAGE_ALLOW_NETWORK_FS=1 for every cache in the process",
            path.display()
        ),
    ))
}

fn count_files(path: &Path) -> Result<u64> {
    let mut count = 0;
    if !path.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(path).map_err(map_io)? {
        let entry = entry.map_err(map_io)?;
        // The instance owner sentinel is bookkeeping, not a staging file.
        if matches!(
            entry.file_name().to_str(),
            Some(INSTANCE_OWNER_LOCK | INSTANCE_OWNER_LOCK_PENDING)
        ) {
            continue;
        }
        let metadata = entry.metadata().map_err(map_io)?;
        if metadata.is_file() {
            count += 1;
        }
    }
    Ok(count)
}

/// Per-instance staging subdirectory name: `<owner>-<seq>`, with the lease
/// owner of the cache that creates it. The owner's sentinel is held before the
/// dir exists, so until the dir's own `.owner` lock is published,
/// [`instance_dir_is_orphan`] judges the dir by that sentinel. A v2 run named
/// its dirs `<pid>-<unix_ms>-<seq>`; an owner id contains a `_`, which that
/// name never does, so the two cannot be confused.
fn instance_staging_name(owner: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{owner}-{seq}")
}

/// The lease owner a staging dir is named after (`<owner>-<seq>`), or `None`
/// for a dir named any other way, such as a v2 run's `<pid>-<unix_ms>-<seq>`.
fn instance_dir_owner(dir: &Path) -> Option<&str> {
    let (owner, seq) = dir.file_name()?.to_str()?.rsplit_once('-')?;
    (is_owner_id(owner) && !seq.is_empty() && seq.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(owner)
}

/// Filename of the per-instance ownership sentinel inside each staging dir. The
/// live cache holds an exclusive flock on it, and a free one means the owning
/// run is dead and the dir is reclaimable, independent of PID. A dir without it is
/// either one being set up (its [`INSTANCE_OWNER_LOCK_PENDING`] is held), one
/// whose setup died, or a dir from before the owner lock; see
/// [`instance_dir_is_orphan`].
const INSTANCE_OWNER_LOCK: &str = ".owner";

/// Test-only interposition fired with an instance staging dir once its owner
/// lock is held and before it is published as `.owner`, so a test can run a
/// sibling's staging reap then. Process-global because the dir is set up
/// before any `ByteCache` exists; a seam must filter on its own path.
#[cfg(test)]
static STAGING_OWNER_SEAM: Mutex<Option<PathSeam>> = Mutex::new(None);

/// Name the owner lock is created and locked under before it is published as
/// [`INSTANCE_OWNER_LOCK`]. Only consulted for a dir that has no `.owner`.
const INSTANCE_OWNER_LOCK_PENDING: &str = ".owner.pending";

/// Acquire and hold the exclusive owner lock for this instance's staging dir.
///
/// The lock is held before it is visible as `.owner`. A sibling's recovery
/// reaps a dir whose `.owner` it can lock, so creating `.owner` and then locking
/// it would let a reap in between take this live dir. Instead the file is
/// created and locked as `.owner.pending` and renamed into place; the lock goes
/// with the file. Until then a sibling judges the dir by the sentinel of the
/// lease owner it is named after, which this open holds; see
/// [`instance_dir_is_orphan`].
///
fn acquire_staging_owner_lock(staging_root: &Path) -> Result<File> {
    let pending = staging_root.join(INSTANCE_OWNER_LOCK_PENDING);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&pending)
        .map_err(map_io)?;
    file.lock_exclusive().map_err(map_io)?;
    #[cfg(test)]
    fire_seam(&STAGING_OWNER_SEAM, staging_root);
    // A scanner can hold the file just created; the open waits it out.
    rename_waiting_out_holds(
        &pending,
        &staging_root.join(INSTANCE_OWNER_LOCK),
        HELD_FILE_WAIT,
    )
    .map_err(map_io)?;
    Ok(file)
}

/// An instance staging dir is an orphan (safe to reap) when no live cache holds
/// its owner sentinel. The per-instance owner lock (`<dir>/.owner`) is the
/// authority: if it can be exclusively acquired, the instance has no live
/// holder and is reaped, whatever lease owner or pid its name carries, so a
/// fixed-PID container that restarts as the same PID still reclaims a crashed
/// run's staging.
///
/// A dir without `.owner` is still being set up, or its open died first, or it
/// predates the owner lock. A dir named after a lease owner (`<owner>-<seq>`)
/// was created once that owner's sentinel was locked, and the open setting it
/// up holds the owner until it has published `.owner` or removed the dir, so
/// the dir is an orphan as soon as its owner is gone. That needs no grace,
/// since no owner id is ever reused. While the owner lives, the dir's
/// `.owner.pending` decides as below, so a dir whose open failed and could not
/// remove it does not last as long as a long-lived owner does.
///
/// A `.owner.pending` is created and then locked, so a free one is either in
/// that instant or dead; it counts as dead once older than
/// [`STAGING_SETUP_GRACE`], which also reaps a dir whose open died after a
/// fixed-PID restart. A v2 run's dir (`<pid>-<unix_ms>-<seq>`) with neither
/// file is created before either, so it gets the same grace, then falls back
/// to the run's `<pid>.lock` and keeps the conservative same-PID skip, sparing
/// a live same-PID sibling. An owner's dir with neither file is spared while
/// the owner lives.
fn instance_dir_is_orphan(dir: &Path, processes_root: &Path, self_pid: i64) -> bool {
    let open = |name: &str| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(name))
    };
    match open(INSTANCE_OWNER_LOCK) {
        Ok(file) => return file.try_lock_exclusive().is_ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let owner = instance_dir_owner(dir);
    if owner.is_some_and(|owner| owner_is_gone(processes_root, owner)) {
        return true;
    }
    match open(INSTANCE_OWNER_LOCK_PENDING) {
        Ok(file) => {
            return older_than_setup_grace(&dir.join(INSTANCE_OWNER_LOCK_PENDING))
                && file.try_lock_exclusive().is_ok();
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    if owner.is_some() || !older_than_setup_grace(dir) {
        return false;
    }
    match instance_dir_pid(dir) {
        Some(pid) if pid != self_pid => staging_owner_is_dead(processes_root, pid),
        _ => false,
    }
}

/// Whether something started at `started_unix_ms` (by the wall clock) may
/// still be inside its setup: started less than [`STAGING_SETUP_GRACE`] ago, or
/// stamped later than now, which a clock set back makes possible and which is
/// treated as just started.
fn within_setup_grace(started_unix_ms: i64) -> bool {
    unix_ms().saturating_sub(started_unix_ms) < STAGING_SETUP_GRACE.as_millis() as i64
}

/// How old a staging dir without a published `.owner` must be before its owner
/// can be judged dead: far beyond the instant an open spends between creating
/// the dir or its `.owner.pending` and locking it. An owner's pending sentinel
/// gets the same grace before recovery reaps it (see [`lock_owner_sentinel`]).
const STAGING_SETUP_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether `path` was last modified at least [`STAGING_SETUP_GRACE`] ago. False
/// when its age cannot be told, which spares the dir or file.
fn older_than_setup_grace(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age >= STAGING_SETUP_GRACE)
}

/// The publication markers a staging dir holds, each with the CAS key it is
/// for.
fn publication_markers(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let stem = name.strip_suffix(PUBLICATION_MARKER_SUFFIX)?;
            let cas_key = stem.split_once('.').map_or(stem, |(key, _)| key);
            is_valid_cas_key(cas_key).then(|| (cas_key.to_owned(), entry.path()))
        })
        .collect()
}

/// Every CAS key that has a regular file at its path under `sha256/`. Names
/// that are not CAS paths are skipped, and symlinks are never followed.
fn cas_files(store_dir: &Path) -> Vec<String> {
    let Ok(shards) = fs::read_dir(store_dir.join("sha256")) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for shard in shards.flatten() {
        if !shard.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Ok(shard_name) = shard.file_name().into_string() else {
            continue;
        };
        let Ok(files) = fs::read_dir(shard.path()) else {
            continue;
        };
        for file in files.flatten() {
            if !file.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            let Ok(rest) = file.file_name().into_string() else {
                continue;
            };
            let cas_key = format!("{shard_name}{rest}");
            // A name that splits elsewhere is not this blob's file.
            if is_valid_cas_key(&cas_key) && cas_path(store_dir, &cas_key).ok() == Some(file.path())
            {
                keys.push(cas_key);
            }
        }
    }
    keys
}

/// Removes an instance staging dir on drop unless disarmed: covers the span of
/// `open` before the cache, whose own drop removes the dir, exists.
struct StagingDirGuard(Option<PathBuf>);

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Parse the leading PID from a legacy instance-dir name (`<pid>-<ms>-<seq>`).
fn instance_dir_pid(dir: &Path) -> Option<i64> {
    dir.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.split('-').next())
        .and_then(|pid| pid.parse::<i64>().ok())
}

/// A v2 run's staging dir's owner is dead when the run's `<pid>.lock` is absent
/// or can be exclusively acquired (no live holder). Fallback for v2 dirs
/// without a per-instance sentinel.
fn staging_owner_is_dead(processes_root: &Path, pid: i64) -> bool {
    let lock_path = processes_root.join(format!("{pid}.lock"));
    match OpenOptions::new().read(true).write(true).open(&lock_path) {
        Ok(file) => file.try_lock_exclusive().is_ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Whether the lease owner `owner`, a valid owner id, is gone: its sentinel
/// under `processes_root` is missing or free. Only probes; reaping the
/// sentinel is recovery's.
fn owner_is_gone(processes_root: &Path, owner: &str) -> bool {
    match probe_sentinel(&processes_root.join(format!("{owner}.lock")), || {}) {
        SentinelProbe::Missing => true,
        SentinelProbe::Held => false,
        SentinelProbe::Free(file) => {
            let _ = FileExt::unlock(&file);
            true
        }
    }
}

/// What probing a process sentinel's lock found.
enum SentinelProbe {
    /// No file at the path.
    Missing,
    /// Its lock is held, or the path changed hands while it was probed, or it
    /// could not be probed at all: its owner may be live.
    Held,
    /// Its lock was free and the path still names the file it was taken on:
    /// its owner is dead. The lock is still held, so the caller can reap the
    /// file under it.
    Free(File),
}

/// Probe the sentinel at `path` from a fresh descriptor, without waiting for
/// its lock. `opened` runs once the file is open and before its lock is tried.
///
/// flock conflicts across open file descriptions, so a sentinel held by
/// another cache in this very process reads as held; on Windows a held
/// LockFileEx refuses the probe's lock the same way.
fn probe_sentinel(path: &Path, opened: impl FnOnce()) -> SentinelProbe {
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SentinelProbe::Missing;
        }
        Err(_) => return SentinelProbe::Held,
    };
    opened();
    if file.try_lock_exclusive().is_err() {
        return SentinelProbe::Held;
    }
    // The lock speaks for the path only while the path still names the file it
    // was taken on. Another recovery may have reaped this sentinel since it was
    // opened, and a v2 process that took over the dead one's pid may have
    // locked a fresh file in its place: the orphan is free, the process is
    // live. (No file ever takes an owner's reaped sentinel's place: no other
    // owner takes its id.)
    if !path_names_file(path, &file) {
        let _ = FileExt::unlock(&file);
        return SentinelProbe::Held;
    }
    SentinelProbe::Free(file)
}

/// Whether a v2 process may still be running over these roots, holding leases
/// it counted only in `lease_count`: some `<pid>.lock` under `processes_root`
/// is held, or could not be probed. Only probes; reaping a dead one is the
/// sweep's.
fn legacy_sentinel_live(processes_root: &Path) -> bool {
    let entries = match fs::read_dir(processes_root) {
        Ok(entries) => entries,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    entries
        .map(|entry| entry.map(|entry| entry.path()))
        .any(|path| {
            let Ok(path) = path else {
                return true;
            };
            let legacy = path.extension().and_then(|s| s.to_str()) == Some("lock")
                && path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(is_legacy_owner);
            legacy
                && match probe_sentinel(&path, || {}) {
                    SentinelProbe::Missing => false,
                    SentinelProbe::Held => true,
                    SentinelProbe::Free(file) => {
                        let _ = FileExt::unlock(&file);
                        false
                    }
                }
        })
}

/// Canonicalize so two opens with the same logical root (differing
/// in symlinks or `..`) share one sentinel.
fn canonical_state_dir(processes_root: &Path) -> Result<PathBuf> {
    let state_dir = processes_root.parent().unwrap_or(processes_root);
    state_dir.canonicalize().map_err(map_io)
}

/// Process-wide registry keyed by canonical state dir.
fn sentinel_registry() -> &'static Mutex<HashMap<PathBuf, std::sync::Weak<CacheProcess>>> {
    use std::sync::OnceLock;
    static REG: OnceLock<Mutex<HashMap<PathBuf, std::sync::Weak<CacheProcess>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Test-only interposition fired with the path of the file
/// [`lock_owner_sentinel`] has just created for an owner's sentinel, before it
/// locks it: the one moment an owner's sentinel file is not locked, so a test
/// can have a reaper look at `processes/` then. Process-global; a seam must
/// filter on its own path.
#[cfg(test)]
static SENTINEL_OPEN_SEAM: Mutex<Option<PathSeam>> = Mutex::new(None);

/// Suffix of the name an owner's sentinel is created and locked under before
/// it is published as `<owner>.lock`; see [`lock_owner_sentinel`].
const SENTINEL_PENDING_SUFFIX: &str = ".lock.pending";

/// Whether `path` names an owner's sentinel that is not published yet,
/// `<owner>.lock.pending` as [`lock_owner_sentinel`] creates it.
fn is_pending_sentinel(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(SENTINEL_PENDING_SUFFIX))
        .is_some_and(is_owner_id)
}

/// Get-or-create this process's lease owner for `canonical_state_dir`. Every
/// cache this copy of the crate opens over the same canonical root shares the
/// one `Arc<CacheProcess>`; the first open mints a new owner id (see
/// [`new_owner_id`]) and locks the owner's sentinel,
/// `processes/<owner>.lock`, which is unlinked when the last `Arc` drops.
///
/// An owner's sentinel is its own: no other owner, in this process or any
/// other, ever takes its path. Two copies of this crate in one process (the
/// CLI links the crate and also loads the plugin-cache cdylib), each with a
/// registry of its own, therefore lock two sentinels and never wait on each
/// other. When sentinels were named by pid alone they shared one path, and
/// the second copy's open blocked on the first's lock for as long as the
/// first stayed open.
///
/// Nor does an owner cross `fork()`. A forked child inherits the registry,
/// and its entry still upgrades for as long as the child holds a copy of the
/// parent's caches or leases, but that owner is the parent's (see
/// [`CacheProcess::is_inherited`]). Leases the child counted under it would
/// read as dead once the parent's last cache drops and its sentinel goes,
/// and a sibling's recovery would take them back while the child held them.
/// So the child's first open mints an owner of its own and takes the
/// registry's slot; the inherited copies keep their own references.
fn process_sentinel(
    canonical_state_dir: &Path,
    processes_root: &Path,
    pid: u32,
    started_unix_ms: i64,
) -> Result<Arc<CacheProcess>> {
    let mut registry = sentinel_registry()
        .lock()
        .map_err(|_| Error::new(ErrorCode::Internal, "sentinel registry lock poisoned"))?;
    if let Some(weak) = registry.get(canonical_state_dir)
        && let Some(arc) = weak.upgrade()
        && !arc.is_inherited()
    {
        return Ok(arc);
    }
    let process = lock_owner_sentinel(
        processes_root,
        new_owner_id(pid, canonical_state_dir),
        pid,
        started_unix_ms,
        canonical_state_dir.join("index.sqlite"),
    )?;
    registry.insert(canonical_state_dir.to_path_buf(), Arc::downgrade(&process));
    Ok(process)
}

/// Create and lock `owner`'s sentinel under `processes_root`, and return the
/// [`CacheProcess`] that holds it, counting its leases in the index at
/// `index`.
///
/// The sentinel is published already locked, as a staging dir's `.owner` is
/// (see [`acquire_staging_owner_lock`]): the file is created and locked as
/// `<owner>.lock.pending`, and only then renamed to `<owner>.lock`. The lock
/// goes with the file, since a flock belongs to the open file and not to its
/// name, and on Windows std opens the file with delete sharing, so the rename
/// works with the handle, and its lock, held. So whoever finds `<owner>.lock`
/// finds it locked for as long as its owner lives.
///
/// Creating `<owner>.lock` and then locking it would leave a moment in which
/// the file is there and free, and not every reaper unlinks while it holds
/// the lock it took. A released v2 binary (v0.2.x, v0.3.0) recovering the same
/// roots takes any free `*.lock` for a dead process's, deletes its rows,
/// releases the lock and only then unlinks the file. An owner waiting on that
/// lock would wake to a path that still names its file, and then lose the
/// file to the unlink: a live owner with no sentinel, whose leases the next
/// recovery takes back as a dead owner's. Such a binary only looks at names
/// ending in `.lock`, and never at a pending one.
///
/// No other owner ever takes this id, so neither name is anyone else's, and
/// recovery leaves a pending sentinel alone until it is older than
/// [`STAGING_SETUP_GRACE`], far longer than this call spends between creating
/// it and locking it. Only then, and only free, is it an owner that died
/// before publishing, and reaped (see [`ByteCache::sweep_sentinels`]).
fn lock_owner_sentinel(
    processes_root: &Path,
    owner: String,
    pid: u32,
    started_unix_ms: i64,
    index: PathBuf,
) -> Result<Arc<CacheProcess>> {
    let sentinel_path = processes_root.join(format!("{owner}.lock"));
    let pending = processes_root.join(format!("{owner}{SENTINEL_PENDING_SUFFIX}"));
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&pending)
        .map_err(map_io)?;
    #[cfg(test)]
    fire_seam(&SENTINEL_OPEN_SEAM, pending.as_path());
    // A scanner can hold the file just created; the new owner waits it out,
    // holding its lock, so recovery never takes the pending name for a dead
    // owner's.
    let published = file
        .lock_exclusive()
        .and_then(|()| rename_waiting_out_holds(&pending, &sentinel_path, HELD_FILE_WAIT));
    if let Err(error) = published {
        // Removed while this call still holds its lock, if it took it, and
        // released as the file drops.
        let _ = fs::remove_file(&pending);
        return Err(map_io(error));
    }
    Ok(CacheProcess::with_sentinel(
        owner,
        pid,
        started_unix_ms,
        file,
        sentinel_path,
        index,
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_bytes(&digest)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Write `bytes` to `tmp`, removing the partial file if any step fails.
///
/// The cleanup is the point. Both callers hand `tmp` to
/// `publish_staged_locked`, which removes it on every failure of its own — but
/// a `?` before that call never reaches it, and the partial file is then
/// invisible to `SUM(size)` and unreachable by eviction. Under ENOSPC that is
/// every buffered `put` and every availability-row swap leaving one behind.
/// The sibling stager, `copy_path_to_staging_and_hash`, has always had this;
/// the asymmetry was an oversight.
fn write_staging_file(tmp: &Path, bytes: &[u8]) -> Result<()> {
    let result = (|| -> Result<()> {
        let mut file = File::create(tmp).map_err(map_io)?;
        file.write_all(bytes).map_err(map_io)?;
        // Index values also deduplicate with ordinary content in this CAS.
        // An unsynced index blob could be adopted by a content put and its
        // torn, same-size bytes served by a reader that only checks size.
        file.sync_all().map_err(map_io)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Whether the blob `entry` names has the recorded size and, with `verify`,
/// the recorded SHA-256. Reads in bounded chunks, so the cost in memory does
/// not grow with the blob.
fn blob_intact(entry: &ByteCacheEntry, verify: bool) -> std::io::Result<bool> {
    let mut file = File::open(&entry.path)?;
    if file.metadata()?.len() != entry.size {
        return Ok(false);
    }
    if !verify {
        return Ok(true);
    }
    let mut hasher = Sha256::new();
    // `io::copy` streams through a bounded buffer and retries interrupted reads.
    let size = std::io::copy(&mut file, &mut hasher)?;
    Ok(size == entry.size && hex_bytes(&hasher.finalize()) == entry.cas_key)
}

fn copy_path_to_staging_and_hash(
    source: &Path,
    tmp: &Path,
    expected_size: Option<u64>,
) -> Result<(String, u64)> {
    let result = (|| -> Result<(String, u64)> {
        let mut input = File::open(source).map_err(map_io)?;
        let mut output = File::create(tmp).map_err(map_io)?;
        let mut hasher = Sha256::new();
        let mut size = 0_u64;
        let mut buf = [0_u8; 64 * 1024];
        loop {
            let read = input.read(&mut buf).map_err(map_io)?;
            if read == 0 {
                break;
            }
            size = size.saturating_add(read as u64);
            if expected_size.is_some_and(|n| size > n) {
                break;
            }
            output.write_all(&buf[..read]).map_err(map_io)?;
            hasher.update(&buf[..read]);
        }
        if expected_size.is_some_and(|n| size != n) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "delegate length differs from its validator size",
            ));
        }
        output.sync_all().map_err(map_io)?;
        let digest = hasher.finalize();
        Ok((hex_bytes(&digest), size))
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub(crate) fn map_io(error: std::io::Error) -> Error {
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        _ if is_storage_full(&error) => ErrorCode::ResourceExhausted,
        _ => ErrorCode::Transient,
    };
    Error::new(code, error.to_string())
}

/// Whether `error` reports a full disk, so the write that hit it cannot
/// succeed on a retry and maps to `ResourceExhausted` rather than `Transient`.
///
/// Keyed on the error kind, which std sets for a full disk on every platform
/// (`ENOSPC` on unix, `ERROR_DISK_FULL` and `ERROR_HANDLE_DISK_FULL` on
/// Windows) and which an error built from the kind carries without any OS
/// code. The raw `ENOSPC` check stays as well, so the mapping does not depend
/// on how std classifies that code.
fn is_storage_full(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOSPC) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_unusable_round_trips_exact_values() {
        assert_eq!(WhenUnusable::default(), WhenUnusable::Fail);
        assert_eq!(WHEN_UNUSABLE_KEY, "when_unusable");
        assert_eq!(WhenUnusable::ACCEPTED, ["fail", "pass_through"]);
        for (value, policy) in [
            ("fail", WhenUnusable::Fail),
            ("pass_through", WhenUnusable::PassThrough),
        ] {
            assert_eq!(WhenUnusable::parse(value), Some(policy));
            assert_eq!(policy.as_str(), value);
            assert_eq!(WhenUnusable::parse(policy.as_str()), Some(policy));
        }
        for invalid in ["PASS_THROUGH", "maybe", "", " fail", "fail "] {
            assert_eq!(WhenUnusable::parse(invalid), None);
        }
    }

    fn spawn_test_cache<F, T>(f: F) -> std::thread::JoinHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        std::thread::Builder::new()
            .name("ovs-test-cache".into())
            .spawn(f)
            .expect("failed to spawn thread")
    }

    /// Names in an instance staging dir besides its bookkeeping (the owner
    /// lock, under either of its names): what a fill staged and left behind.
    fn staged_names(staging_root: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(staging_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| {
                !matches!(
                    name.as_str(),
                    INSTANCE_OWNER_LOCK | INSTANCE_OWNER_LOCK_PENDING
                )
            })
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn key_locks_and_lookup_markers_preserve_a_symlink_target() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig::new(dir.path().join("cache"))).unwrap();
        let sentinel = dir.path().join("sentinel");
        fs::write(&sentinel, b"untouched").unwrap();
        let path = cache.key_lock_path("key");
        for link in [
            &path,
            &path.with_extension("tracked-lock"),
            &path.with_extension("live"),
        ] {
            std::os::unix::fs::symlink(&sentinel, link).unwrap();
        }
        drop(cache.lock_file_at(&path, true).unwrap());
        assert!(cache.compare_and_put("key", None, Some(b"value")).unwrap());
        assert!(cache.compare_and_put("key", Some(b"value"), None).unwrap());
        assert_eq!(fs::read(sentinel).unwrap(), b"untouched");
    }

    #[test]
    fn a_registered_key_marks_a_publication_before_the_row_is_visible() {
        let dir = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(dir.path().join("cache"));
        let writer = Cache::open(config.clone()).unwrap();
        let reader = Cache::open(config).unwrap();
        let key = "availability";
        let lock_path = reader.key_lock_path(key);
        File::create_new(lock_path.with_extension("tracked-lock")).unwrap();
        let marker = lock_path.with_extension("live");
        assert!(!marker.exists());

        let before_commit = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&before_commit);
        writer.set_compare_and_put_seam(Arc::new(move |target, phase| {
            if target == key && phase == CompareAndPutPhase::Observed {
                assert!(
                    reader
                        .key_lock_path(target)
                        .with_extension("live")
                        .is_file()
                );
                assert!(reader.entry(target).unwrap().is_none());
                observed.fetch_add(1, Ordering::SeqCst);
            }
        }));
        assert!(writer.compare_and_put(key, None, Some(b"live")).unwrap());
        assert_eq!(before_commit.load(Ordering::SeqCst), 1);
        assert!(marker.is_file());
        assert!(!lock_path.exists());
        assert!(writer.compare_and_put(key, Some(b"live"), None).unwrap());
        assert!(!marker.exists());
    }

    #[test]
    fn an_unregistered_swap_leaves_the_historical_key_lock() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig::new(dir.path())).unwrap();
        assert!(
            cache
                .compare_and_put("availability", None, Some(b"live"))
                .unwrap()
        );
        // Historical SHA-256 path for the exact key "availability".
        let lock = CacheConfig::new(dir.path())
            .state_dir()
            .join("locks")
            .join("f95dac581e9b439c58abf51a6c8c091f8e0aac8c0fb06f0cbca10fc8ac361330.lock");
        assert!(lock.is_file());
        assert!(!lock.with_extension("live").exists());
    }

    #[test]
    fn cache_round_trips_and_reopens() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(temp.path().join("cache"));

        let cache = Cache::open(config.clone()).unwrap();
        let entry = cache.put("file:/tmp/object", b"hello cache").unwrap();
        assert!(entry.path.exists());
        assert_eq!(
            cache.get("file:/tmp/object").unwrap(),
            Some(b"hello cache".to_vec())
        );
        drop(cache);

        let reopened = Cache::open(config).unwrap();
        assert_eq!(
            reopened.get("file:/tmp/object").unwrap(),
            Some(b"hello cache".to_vec())
        );
        reopened.remove_index("file:/tmp/object").unwrap();
        assert_eq!(reopened.get("file:/tmp/object").unwrap(), None);
    }

    #[test]
    fn byte_cache_name_opens_same_cache_surface() {
        let temp = tempfile::tempdir().unwrap();
        let cache = ByteCache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        cache.put("file:/tmp/object", b"bytes").unwrap();
        assert_eq!(
            cache.get("file:/tmp/object").unwrap(),
            Some(b"bytes".to_vec())
        );
    }

    #[test]
    fn cache_put_path_and_lease_streams_source_file() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let source = temp.path().join("source.bin");
        fs::write(&source, b"source bytes").unwrap();

        let put = cache
            .put_path_and_lease("file:/tmp/source", &source)
            .unwrap();

        assert_eq!(put.entry.size, b"source bytes".len() as u64);
        assert!(put.lease.is_some());
        assert_eq!(
            cache.get("file:/tmp/source").unwrap(),
            Some(b"source bytes".to_vec())
        );
    }

    #[test]
    fn streaming_put_commits_on_completion() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );

        let mut put = cache.begin_streaming_put("file:/tmp/obj", None).unwrap();
        put.write_chunk(b"hello ").unwrap();
        put.write_chunk(b"world").unwrap();
        let entry = put.commit().unwrap();

        assert_eq!(entry.size, b"hello world".len() as u64);
        assert_eq!(
            cache.get("file:/tmp/obj").unwrap(),
            Some(b"hello world".to_vec())
        );
    }

    #[test]
    fn streaming_put_drop_without_commit_leaves_no_row_or_staging() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );
        let staging_root = cache.staging_root.clone();

        {
            let mut put = cache.begin_streaming_put("file:/tmp/obj", None).unwrap();
            put.write_chunk(b"partial").unwrap();
            // Dropped without commit: models a cancelled/truncated tee.
        }

        assert_eq!(cache.get("file:/tmp/obj").unwrap(), None);
        // The live cache's instance dir is still there, holding only its
        // bookkeeping once the dropped fill has discarded its staging file.
        assert_eq!(
            staged_names(&staging_root),
            Vec::<String>::new(),
            "staging file must be discarded on drop"
        );
    }

    #[test]
    fn streaming_put_cap_breach_aborts_without_row() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );

        let mut put = cache.begin_streaming_put("file:/tmp/obj", Some(8)).unwrap();
        put.write_chunk(b"12345").unwrap();
        let err = put.write_chunk(b"678901").unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);
        drop(put);

        assert_eq!(cache.get("file:/tmp/obj").unwrap(), None);
    }

    #[test]
    fn concurrent_streaming_puts_same_key_do_not_share_staging() {
        // Two in-flight streaming fills of the SAME key, interleaved chunk for
        // chunk. Each fill must spool to its own staging file so the committed
        // CAS blobs are not a corrupt interleave. Path distinctness at a fixed
        // timestamp is covered by `streaming_staging_path_differs_by_seq_at_fixed_timestamp`.
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );

        let a = vec![b'a'; 4096];
        let b = vec![b'b'; 4096];
        let mut p1 = cache.begin_streaming_put("file:/tmp/obj", None).unwrap();
        let mut p2 = cache.begin_streaming_put("file:/tmp/obj", None).unwrap();
        for (chunk_a, chunk_b) in a.chunks(512).zip(b.chunks(512)) {
            p1.write_chunk(chunk_a).unwrap();
            p2.write_chunk(chunk_b).unwrap();
        }

        let entry1 = p1.commit().unwrap();
        assert_eq!(cache.get("file:/tmp/obj").unwrap(), Some(a.clone()));
        let entry2 = p2.commit().unwrap();
        assert_eq!(cache.get("file:/tmp/obj").unwrap(), Some(b.clone()));
        // Distinct bodies hash to distinct CAS rows — neither fill overwrote
        // the other's staging bytes.
        assert_ne!(entry1.cas_key, entry2.cas_key);
    }

    #[test]
    fn streaming_staging_path_differs_by_seq_at_fixed_timestamp() {
        // Regression for the same-millisecond collision: hold the timestamp
        // fixed so the paths can only differ by the `seq` counter component.
        // With a real clock the timestamps could drift and mask a missing seq.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let now = 1_700_000_000_000_i64;
        let first = cache.streaming_staging_path("file:/tmp/obj", now);
        let second = cache.streaming_staging_path("file:/tmp/obj", now);
        assert_ne!(
            first, second,
            "same key + same timestamp must still yield distinct staging paths via the seq counter",
        );
    }

    #[test]
    fn sibling_cache_open_preserves_active_streaming_put() {
        // A second cache opening against the same roots must not wipe a live
        // instance's staging file: the in-flight `StreamingPut` below must
        // still commit after the sibling open (pre-fix: `open` unconditionally
        // `remove_dir_all`'d the shared staging root, unlinking the stage).
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache_a = Arc::new(Cache::open(config.clone()).unwrap());
        let mut put = cache_a.begin_streaming_put("file:/tmp/obj", None).unwrap();
        put.write_chunk(b"hello ").unwrap();
        // Sibling open in the same process while the fill is live.
        let cache_b = Arc::new(Cache::open(config).unwrap());
        put.write_chunk(b"world").unwrap();
        put.commit().expect("live staging survives a sibling open");
        assert_eq!(
            cache_a.get("file:/tmp/obj").unwrap(),
            Some(b"hello world".to_vec())
        );
        drop(cache_b);
    }

    #[test]
    fn streaming_fill_budget_refuses_over_limit_and_releases_on_drop() {
        // The staging budget bounds concurrent fills so N callers
        // can't each pin an unbounded staging file. With a limit of 2, the
        // third concurrent `begin_streaming_put` is refused (tee serves
        // uncached); dropping a live fill frees the slot for a later one.
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open_with_options(
                CacheConfig {
                    cache_root: temp.path().join("cache"),
                },
                CacheOptions {
                    max_streaming_fills: Some(2),
                    ..CacheOptions::default()
                },
            )
            .unwrap(),
        );

        let p1 = cache.begin_streaming_put("file:/tmp/a", None).unwrap();
        let p2 = cache.begin_streaming_put("file:/tmp/b", None).unwrap();
        // `StreamingPut` isn't `Debug`, so inspect the error via `match`.
        match cache.begin_streaming_put("file:/tmp/c", None) {
            Ok(_) => panic!("the (N+1)th concurrent fill must be refused"),
            Err(err) => assert_eq!(err.code(), ErrorCode::ResourceExhausted),
        }

        // Releasing a slot frees budget: a later fill now succeeds.
        drop(p1);
        let p3 = cache
            .begin_streaming_put("file:/tmp/c", None)
            .expect("a freed slot admits a new fill");
        drop(p2);
        drop(p3);
        // Budget fully released: the limit is available again.
        let p4 = cache
            .begin_streaming_put("file:/tmp/d", None)
            .expect("all slots released after drop");
        drop(p4);
    }

    #[test]
    fn streaming_fill_aggregate_staging_byte_budget_enforced() {
        // `write_chunk` charges actual bytes against the shared
        // aggregate staging budget, and a breach fails the fill (rolled back,
        // nothing written) so it is abandoned rather than pinning the bytes.
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open_with_options(
                CacheConfig {
                    cache_root: temp.path().join("cache"),
                },
                CacheOptions {
                    max_streaming_staging_bytes: Some(16),
                    ..CacheOptions::default()
                },
            )
            .unwrap(),
        );

        let mut p1 = cache.begin_streaming_put("file:/tmp/a", None).unwrap();
        let mut p2 = cache.begin_streaming_put("file:/tmp/b", None).unwrap();
        p1.write_chunk(&[0u8; 10]).unwrap(); // 10 of 16 aggregate bytes charged
        let err = p2.write_chunk(&[0u8; 10]).unwrap_err(); // would reach 20 > 16
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);

        // Dropping p1 releases its 10 bytes; p2's charge now fits.
        drop(p1);
        p2.write_chunk(&[0u8; 10]).unwrap();
        drop(p2);
    }

    #[test]
    fn sweep_reaps_free_sentinel_instance_dir_even_same_pid() {
        // A stranded instance dir whose owner sentinel is free must
        // be reaped even when its PID prefix equals this process's PID — the
        // fixed-PID-container restart case, where a PID-equality skip would
        // leak the dir.
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let store_dir = CacheConfig::new(&cache_root).store_dir();
        let staging_parent = store_dir.join("staging");
        fs::create_dir_all(&staging_parent).unwrap();

        let self_pid = std::process::id();
        let stranded = staging_parent.join(format!("{self_pid}-1700000000000-0"));
        fs::create_dir_all(&stranded).unwrap();
        // A sentinel present but unlocked: the crashed owner released its flock.
        fs::write(stranded.join(INSTANCE_OWNER_LOCK), b"").unwrap();
        fs::write(stranded.join("leftover.stream.tmp"), b"orphan").unwrap();

        let cache = Cache::open(CacheConfig { cache_root }).unwrap();
        assert!(
            !stranded.exists(),
            "a same-PID instance dir with a free sentinel must be reaped"
        );
        drop(cache);
    }

    #[test]
    fn sweep_spares_instance_dir_with_held_sentinel() {
        // A live instance's held sentinel keeps its dir even across a same-PID
        // open — the safety the reap must not violate.
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let store_dir = CacheConfig::new(&cache_root).store_dir();
        let staging_parent = store_dir.join("staging");
        fs::create_dir_all(&staging_parent).unwrap();

        let self_pid = std::process::id();
        let live = staging_parent.join(format!("{self_pid}-1700000000001-0"));
        fs::create_dir_all(&live).unwrap();
        // Hold the sentinel exclusively, mimicking a live sibling instance.
        let held = acquire_staging_owner_lock(&live).unwrap();

        let cache = Cache::open(CacheConfig { cache_root }).unwrap();
        assert!(
            live.exists(),
            "a dir whose owner sentinel is held must be spared"
        );
        drop(held);
        drop(cache);
    }

    #[test]
    fn racing_first_opens_of_a_new_index_all_succeed() {
        // Every first open of a new cache root switches its index to WAL,
        // and racing ones can see SQLITE_BUSY from that switch without the
        // busy handler waiting: parallel test binaries, or a broker and a CLI
        // starting together on a fresh account, then fail an open outright.
        // Each round races a handful of opens of one brand-new database.
        const OPENERS: usize = 8;
        const ROUNDS: usize = 40;
        for round in 0..ROUNDS {
            let temp = tempfile::tempdir().unwrap();
            let db = temp.path().join("index.sqlite");
            let start = Arc::new(std::sync::Barrier::new(OPENERS));
            let openers: Vec<_> = (0..OPENERS)
                .map(|_| {
                    let db = db.clone();
                    let start = Arc::clone(&start);
                    std::thread::spawn(move || {
                        start.wait();
                        open_index_connection(&db).map(|_| ())
                    })
                })
                .collect();
            for opener in openers {
                if let Err(error) = opener.join().expect("opener thread") {
                    panic!(
                        "round {round}: a first open of a new index failed: {}",
                        error.message()
                    );
                }
            }
        }
    }

    #[test]
    fn clean_drop_removes_instance_staging_dir() {
        // A clean `ByteCache` drop removes its own instance dir so a
        // fixed-PID container doesn't accrete dirs across restarts.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let staging_root = cache.staging_root.clone();
        assert!(staging_root.exists());
        drop(cache);
        assert!(
            !staging_root.exists(),
            "clean drop must remove the instance staging dir"
        );
    }

    #[test]
    fn cache_removes_prefix_entries() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        cache.put("file\0file:/root/a.txt", b"a").unwrap();
        cache.put("file\0file:/root/dir/b.txt", b"b").unwrap();
        cache.put("file\0file:/root-other/c.txt", b"c").unwrap();

        cache.remove_prefix("file\0file:/root/").unwrap();
        assert_eq!(cache.get("file\0file:/root/a.txt").unwrap(), None);
        assert_eq!(cache.get("file\0file:/root/dir/b.txt").unwrap(), None);
        assert_eq!(
            cache.get("file\0file:/root-other/c.txt").unwrap(),
            Some(b"c".to_vec())
        );
    }

    #[test]
    fn cache_quarantines_corrupt_bytes_and_self_heals_on_next_read() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file:/tmp/object", b"good").unwrap();
        damage_cas_blob(&entry.path, b"bad");
        assert_eq!(cache.get("file:/tmp/object").unwrap(), None);
        assert!(!entry.path.exists());
        assert!(cache.entry("file:/tmp/object").unwrap().is_none());
        let conn = cache.conn().unwrap();
        let cache_entries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cache_entries, 0);
    }

    #[test]
    fn lru_page_resumes_after_a_deleted_row_among_tied_timestamps() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig::new(temp.path().join("cache"))).unwrap();
        for i in 0..=EVICTION_PAGE_ROWS {
            cache.put(&i.to_string(), b"a").unwrap();
        }
        let conn = cache.conn().unwrap();
        conn.execute(
            "UPDATE entries SET last_access_unix_ms = ?1, updated_unix_ms = ?1",
            [i64::MIN],
        )
        .unwrap();

        let end = lru_end(&conn).unwrap().unwrap();
        let first = lru_page(&conn, LRU_START, end).unwrap();
        assert_eq!(first.len() as i64, EVICTION_PAGE_ROWS);
        let last = first.last().unwrap();
        assert_eq!(last.resolved_target, (EVICTION_PAGE_ROWS - 1).to_string());
        conn.execute("DELETE FROM entries WHERE rowid = ?1", [last.cursor.2])
            .unwrap();

        let second = lru_page(&conn, last.cursor, end).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].resolved_target, EVICTION_PAGE_ROWS.to_string());
        assert!(lru_page(&conn, second[0].cursor, end).unwrap().is_empty());
    }

    #[test]
    fn cache_evicts_least_recently_used_entries_to_max_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open_with_options(
            CacheConfig {
                cache_root: temp.path().join("cache"),
            },
            CacheOptions {
                max_bytes: Some(5),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        cache.put("a", b"aaaa").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("b", b"bbbb").unwrap();

        assert_eq!(cache.get("a").unwrap(), None);
        assert_eq!(cache.get("b").unwrap(), Some(b"bbbb".to_vec()));
        let status = cache.status().unwrap();
        assert_eq!(status.entries, 1);
        assert_eq!(status.total_bytes, 4);
    }

    #[test]
    fn cache_cleans_staging_on_open_and_reports_status() {
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let store_dir = CacheConfig::new(&cache_root).store_dir();
        let staging = store_dir.join("staging");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("orphan.tmp"), b"partial").unwrap();

        let cache = Cache::open(CacheConfig {
            cache_root: cache_root.clone(),
        })
        .unwrap();
        let status = cache.status().unwrap();
        assert_eq!(status.staging_files, 0);
        assert_eq!(status.live_process_leases, 1);
        assert_eq!(status.cache_root, cache_root);
        assert_eq!(status.state_dir, CacheConfig::new(&cache_root).state_dir());
    }

    #[test]
    fn a_network_store_under_a_local_root_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(root.path());
        let store = config.store_dir();
        fs::create_dir(&store).unwrap();
        let _network = crate::fs_probe::treat_as_network_filesystem(&store);
        assert_eq!(
            Cache::open(config).err().unwrap().code(),
            ErrorCode::NetworkFilesystemRefused
        );
        assert_eq!(store.read_dir().unwrap().count(), 0);
    }

    /// Every open refuses a `cache_root` on a network filesystem, with no
    /// option set: the refusal is the default, not an opt-in.
    #[test]
    fn every_open_refuses_a_network_root_by_default() {
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let _network = crate::fs_probe::treat_as_network_filesystem(temp.path());

        for (open, result) in [
            ("open", Cache::open(CacheConfig::new(&cache_root)).map(drop)),
            (
                "open_with_options",
                Cache::open_with_options(CacheConfig::new(&cache_root), CacheOptions::default())
                    .map(drop),
            ),
            (
                "open_for_inspection",
                Cache::open_for_inspection(CacheConfig::new(&cache_root), CacheOptions::default())
                    .map(drop),
            ),
        ] {
            let error = result.expect_err(open);
            assert_eq!(error.code(), ErrorCode::NetworkFilesystemRefused, "{open}");
            let message = error.message();
            assert!(
                message.contains(&cache_root.display().to_string())
                    && message.contains(ALLOW_NETWORK_FILESYSTEM_KEY)
                    && message.contains("OVSTORAGE_ALLOW_NETWORK_FS")
                    && message.contains("SQLite"),
                "{open}: the refusal names the root, why, and how to override: {message}"
            );
        }
        assert!(
            !cache_root.exists(),
            "a refused open must create nothing under the root"
        );
    }

    #[test]
    fn allow_network_filesystem_opens_a_network_root() {
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let _network = crate::fs_probe::treat_as_network_filesystem(temp.path());

        let cache = Cache::open_with_options(
            CacheConfig::new(&cache_root),
            CacheOptions {
                allow_network_filesystem: true,
                ..CacheOptions::default()
            },
        )
        .expect("the override opens a network cache_root");
        cache.put("file://a", b"bytes").unwrap();
    }

    #[test]
    fn a_unc_root_is_refused_without_touching_the_filesystem() {
        let unc = PathBuf::from("//server/share/cache");
        assert_eq!(
            refuse_network_root_unless(&unc, false).unwrap_err().code(),
            ErrorCode::NetworkFilesystemRefused
        );
        refuse_network_root_unless(&unc, true).expect("the override lets a UNC root through");
    }

    #[test]
    fn cache_open_renames_legacy_sqlite_path() {
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let state_dir = CacheConfig::new(&cache_root).state_dir();
        std::fs::create_dir_all(&state_dir).unwrap();

        // Seed a legacy `cache.sqlite` mimicking a pre-rename DB.
        let legacy_path = state_dir.join("cache.sqlite");
        {
            let conn = rusqlite::Connection::open(&legacy_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE entries (
                    resolved_target TEXT PRIMARY KEY NOT NULL,
                    cas_key         TEXT NOT NULL,
                    size            INTEGER NOT NULL,
                    updated_unix_ms INTEGER NOT NULL,
                    last_access_unix_ms INTEGER NOT NULL
                );
                CREATE TABLE process_leases (
                    pid             INTEGER NOT NULL,
                    started_unix_ms INTEGER NOT NULL,
                    state_root      TEXT NOT NULL,
                    PRIMARY KEY (pid, started_unix_ms)
                );
                ",
            )
            .unwrap();
        }
        assert!(legacy_path.exists());
        assert!(!state_dir.join("index.sqlite").exists());

        let cache = Cache::open(CacheConfig { cache_root }).unwrap();
        assert!(!legacy_path.exists());
        assert!(state_dir.join("index.sqlite").exists());
        let conn = cache.conn().unwrap();
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cache_entries'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(exists, 1);
    }

    #[test]
    fn cache_lease_blocks_eviction_until_drop() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open_with_options(
            CacheConfig {
                cache_root: temp.path().join("cache"),
            },
            CacheOptions {
                max_bytes: Some(5),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        let entry = cache.put("pinned", b"aaaa").unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap();
        assert!(lease.is_some(), "lease minted on existing CAS key");
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("evictable", b"bbbb").unwrap();
        assert!(
            cache.get("pinned").unwrap().is_some(),
            "pinned survives eviction pressure"
        );
        drop(lease);
        cache.put("trigger", b"cccc").unwrap();
        let count = cache.status().unwrap().entries;
        assert!(count <= 2, "eviction kicks in once leases drop: {count}");
    }

    #[test]
    fn eviction_keeps_a_blob_leased_after_victim_selection() {
        // The eviction seam fires once the look without the write lock has
        // found the victim unpinned and before the victim's transaction
        // begins, so the lease lands where only the pin check under the lock
        // can still see it.
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open_with_options(
            config(),
            CacheOptions {
                max_bytes: Some(5),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        let reader = Cache::open(config()).unwrap();
        let entry = cache.put("victim", b"aaaa").unwrap();
        let held = Arc::new(Mutex::new(None));
        let held_in_seam = Arc::clone(&held);
        let victim_key = entry.cas_key.clone();
        cache
            .eviction_seam
            .lock()
            .unwrap()
            .replace(Arc::new(move |cas_key| {
                let mut held = held_in_seam.lock().unwrap();
                if cas_key != victim_key || held.is_some() {
                    return;
                }
                let lease = reader
                    .lease(cas_key)
                    .unwrap()
                    .expect("victim is still on disk");
                *held = Some(lease);
            }));

        cache
            .conn()
            .unwrap()
            .execute(
                "UPDATE entries SET last_access_unix_ms = 0 WHERE resolved_target = 'victim'",
                [],
            )
            .unwrap();
        // The late lease succeeded.
        let put = cache.put("new", b"bbbb");
        seam_fired(
            held.lock().unwrap().is_some().then_some(()),
            "eviction",
            "put(new)",
            &put,
        );
        put.unwrap();
        assert_eq!(fs::read(&entry.path).unwrap(), b"aaaa");
        assert!(
            cache.entry("victim").unwrap().is_some(),
            "the pin check under the write lock passes the leased victim over, row and all"
        );
        drop(held.lock().unwrap().take());
        cache.eviction_seam.lock().unwrap().take();
        // Unleased now, the victim is again the least recently used row, and
        // the next fill over budget evicts it.
        cache.put("later", b"cccc").unwrap();
        assert!(
            !entry.path.exists(),
            "once its lease drops, the victim is evicted after all"
        );
    }

    #[test]
    fn lease_started_during_reclamation_misses_once_eviction_unlinks() {
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open_with_options(
            config(),
            CacheOptions {
                max_bytes: Some(5),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        let reader = Arc::new(Cache::open(config()).unwrap());
        let entry = cache.put("victim", b"aaaa").unwrap();
        let handoff = Arc::new(Mutex::new(None));
        let handoff_in_seam = Arc::clone(&handoff);
        // Fires after the final reference/pin check, with the writer lock held.
        // The busy-handler handshake proves the sibling's lease reaches BEGIN
        // IMMEDIATE contention against that lock before reclamation unlinks,
        // rather than racing a fixed sleep: on a slow scheduler the old sleep
        // could let eviction finish first and pass even the unsafe lease.
        cache.set_reclaim_seam(Arc::new(move |cas_key| {
            let (blocked_tx, blocked_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let reader = Arc::clone(&reader);
            let cas_key = cas_key.to_owned();
            let handle = std::thread::spawn(move || {
                pause_publisher_on_contention(&mut reader.conn().unwrap(), blocked_tx, resume_rx);
                reader.lease(&cas_key).unwrap()
            });
            // Wait for the lease's BEGIN IMMEDIATE to block on the reclamation
            // write lock, never for the lease call to finish.
            blocked_rx
                .recv_timeout(TEST_EVENT_BOUND)
                .expect("lease must reach the reclamation write lock before unlink");
            *handoff_in_seam.lock().unwrap() = Some((handle, resume_tx));
        }));

        cache
            .conn()
            .unwrap()
            .execute(
                "UPDATE entries SET last_access_unix_ms = 0 WHERE resolved_target = 'victim'",
                [],
            )
            .unwrap();
        let put = cache.put("new", b"bbbb");
        let (handle, resume) =
            seam_fired(handoff.lock().unwrap().take(), "reclaim", "put(new)", &put);
        put.unwrap();
        // Reclamation has committed the unlink and released the lock; let the
        // blocked lease retry and observe the removed row.
        resume
            .send(())
            .expect("lease waits for reclamation to commit");
        assert!(
            handle.join().unwrap().is_none(),
            "lease must miss after eviction unlinks its blob"
        );
        assert!(!entry.path.exists());
    }

    #[test]
    fn eviction_keeps_identical_content_published_after_victim_selection() {
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open_with_options(
            config(),
            CacheOptions {
                max_bytes: Some(5),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        let publisher = Cache::open(config()).unwrap();
        let entry = cache.put("victim", b"aaaa").unwrap();
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seam_fired_flag = Arc::clone(&fired);
        // The eviction seam fires before the victim's transaction begins, so
        // the publication commits first, and the reference check inside that
        // transaction finds its row and keeps the blob. A publication that
        // arrives once the transaction holds the write lock waits for the
        // unlink and links its own copy; see
        // `race_eviction_reporting::a_fill_of_a_victims_content_during_its_transaction_links_its_own_copy`.
        cache
            .eviction_seam
            .lock()
            .unwrap()
            .replace(Arc::new(move |_| {
                publisher.put("same-content", b"aaaa").unwrap();
                seam_fired_flag.store(true, Ordering::SeqCst);
            }));

        cache
            .conn()
            .unwrap()
            .execute(
                "UPDATE entries SET last_access_unix_ms = 0 WHERE resolved_target = 'victim'",
                [],
            )
            .unwrap();
        let put = cache.put("new", b"bbbb");
        seam_fired(
            fired.load(Ordering::SeqCst).then_some(()),
            "eviction",
            "put(new)",
            &put,
        );
        put.unwrap();
        assert_eq!(fs::read(&entry.path).unwrap(), b"aaaa");
        assert!(cache.lease(&entry.cas_key).unwrap().is_some());
    }

    #[test]
    fn cache_lease_returns_none_for_missing_cas_key() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        assert!(cache.lease("does-not-exist").unwrap().is_none());
    }

    #[test]
    fn cache_lookup_returns_cached_object_with_lease() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        cache.put("file://a", b"hello").unwrap();
        let lookup = cache.lookup("file://a").unwrap().unwrap();
        assert_eq!(fs::read(&lookup.entry.path).unwrap(), b"hello");
        assert!(lookup.lease.is_some());
    }

    #[test]
    fn cache_doctor_reports_missing_cas_files() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://a", b"hello").unwrap();
        fs::remove_file(&entry.path).unwrap();
        let outcome = cache.doctor().unwrap();
        assert_eq!(outcome.missing_cas_removed, 1);
        // Doctor is dry-run — the row stays.
        assert!(cache.entry("file://a").unwrap().is_some());
        let outcome = cache.recover().unwrap();
        assert_eq!(outcome.missing_cas_removed, 1);
        assert!(cache.entry("file://a").unwrap().is_none());
    }

    #[test]
    fn ordinary_and_inspection_opens_install_the_lru_index() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(temp.path().join("cache"));
        let mut cache = ByteCache::open(config.clone()).unwrap();
        for open in [ByteCache::open_for_inspection, ByteCache::open_with_options] {
            cache
                .conn()
                .unwrap()
                .execute_batch("DROP INDEX entries_lru")
                .unwrap();
            drop(cache);

            cache = open(config.clone(), CacheOptions::default()).unwrap();
            let conn = cache.conn().unwrap();
            let mut statement = conn.prepare("PRAGMA index_info(entries_lru)").unwrap();
            let columns = statement
                .query_map([], |row| row.get::<_, String>(2))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(columns, ["last_access_unix_ms", "updated_unix_ms"]);
        }
        drop(cache);
        ByteCache::open(config).unwrap();
    }

    #[test]
    fn open_for_inspection_leaves_recovery_and_eviction_pending() {
        // An ordinary open recovers and evicts before it returns, so a dry run
        // on its handle counts what was left after that. The inspection open
        // must do neither: a dead run's sentinel, a row whose blob is gone and
        // a cache over its byte budget all stay for `doctor` to count, and for
        // the next ordinary open to repair.
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        {
            let cache = Cache::open(config.clone()).unwrap();
            let lost = cache
                .put("file://lost", b"deleted behind the cache")
                .unwrap();
            cache
                .put("file://kept", b"kept over the byte budget")
                .unwrap();
            fs::remove_file(&lost.path).unwrap();
        }
        // A sentinel no live process holds, and the process row it pins, as a
        // crashed v2 run leaves. Recovery counts the rows it tears down, so
        // the row is what makes the dead run visible to the dry run.
        let dead_sentinel = config.state_dir().join("processes").join("99996.lock");
        fs::write(&dead_sentinel, b"").unwrap();
        let index = config.state_dir().join("index.sqlite");
        let count_dead_rows = || -> i64 {
            Connection::open(&index)
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM process_leases WHERE pid = 99996",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        };
        Connection::open(&index)
            .unwrap()
            .execute(
                "INSERT INTO process_leases (pid, started_unix_ms, state_root, owner) \
                 VALUES (99996, 0, '?', NULL)",
                [],
            )
            .unwrap();
        let over_budget = CacheOptions {
            max_bytes: Some(1),
            ..CacheOptions::default()
        };

        let inspected = Cache::open_for_inspection(config.clone(), over_budget.clone()).unwrap();
        let pending = inspected.doctor().unwrap();
        assert_eq!(
            pending.missing_cas_removed, 1,
            "the dry run must count the row whose blob is gone: {pending:?}"
        );
        assert!(
            pending.rows_reaped >= 1,
            "the dry run must count the dead run's process row: {pending:?}"
        );
        assert!(
            dead_sentinel.exists(),
            "the inspection open reaped a dead sentinel"
        );
        assert_eq!(
            count_dead_rows(),
            1,
            "the inspection open reaped a dead run's process row"
        );
        assert!(
            inspected.entry("file://lost").unwrap().is_some(),
            "the inspection open removed the row whose blob is gone"
        );
        assert!(
            inspected.entry("file://kept").unwrap().is_some(),
            "the inspection open evicted to the byte budget"
        );
        drop(inspected);

        let opened = Cache::open_with_options(config, over_budget).unwrap();
        assert!(
            !dead_sentinel.exists(),
            "an ordinary open reaps the dead sentinel"
        );
        assert_eq!(
            count_dead_rows(),
            0,
            "an ordinary open reaps the dead run's process row"
        );
        assert!(
            opened.entry("file://lost").unwrap().is_none(),
            "an ordinary open removes the row whose blob is gone"
        );
        assert!(
            opened.entry("file://kept").unwrap().is_none(),
            "an ordinary open evicts to the byte budget"
        );
    }

    #[test]
    fn remove_index_prunes_unreferenced_cas_file_and_row() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://a", b"alpha").unwrap();
        assert!(entry.path.exists());
        cache.remove_index("file://a").unwrap();
        assert!(!entry.path.exists());
        let conn = cache.conn().unwrap();
        let cache_entries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cache_entries, 0);
    }

    #[test]
    fn remove_index_returning_reports_the_exact_object_it_removed() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://a", b"alpha").unwrap();

        let removed = cache
            .remove_index_returning("file://a")
            .unwrap()
            .expect("the stored row is removed");

        assert_eq!(removed.entry, entry);
        assert_eq!(removed.bytes, b"alpha");
        assert!(cache.entry("file://a").unwrap().is_none());
        assert!(!removed.entry.path.exists());
        assert!(
            cache.remove_index_returning("file://a").unwrap().is_none(),
            "an absent row reports no removed object"
        );
    }

    #[test]
    fn remove_index_returning_rejects_same_length_corruption_before_removal() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://a", b"alpha").unwrap();
        damage_cas_blob(&entry.path, b"bravo");

        let error = cache.remove_index_returning("file://a").unwrap_err();

        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            cache.entry("file://a").unwrap(),
            Some(entry),
            "integrity failure must leave the row in place so its value is never \
             used for destructive secondary cleanup"
        );
    }

    #[test]
    fn remove_index_keeps_cas_file_when_other_target_references_it() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let first = cache.put("file://a", b"shared").unwrap();
        let second = cache.put("file://b", b"shared").unwrap();
        assert_eq!(first.cas_key, second.cas_key);
        cache.remove_index("file://a").unwrap();
        assert!(first.path.exists());
        assert_eq!(cache.get("file://b").unwrap(), Some(b"shared".to_vec()));
    }

    #[test]
    fn quarantine_purges_shared_corrupt_blob_and_siblings_self_heal() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let first = cache.put("file://a", b"shared").unwrap();
        let second = cache.put("file://b", b"shared").unwrap();
        assert_eq!(first.cas_key, second.cas_key);

        // Corrupt the shared CAS file on disk.
        damage_cas_blob(&first.path, b"tampered");

        // Reading A detects the hash mismatch and quarantines. Because the file
        // itself is bad, it is purged even though B still references the key.
        assert_eq!(cache.get("file://a").unwrap(), None);
        assert!(
            !first.path.exists(),
            "corrupt CAS file purged despite a sibling reference"
        );

        // B self-heals to a clean miss via the NotFound path, and its dangling
        // row is dropped rather than lingering forever.
        assert_eq!(cache.get("file://b").unwrap(), None);
        let conn = cache.conn().unwrap();
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE cas_key = ?1",
                params![first.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0, "dangling entries rows are cleaned up");
    }

    #[test]
    fn remove_prefix_prunes_unreferenced_cas_files() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let a = cache.put("test://root/a", b"aaa").unwrap();
        let b = cache.put("test://root/b", b"bbb").unwrap();
        let c = cache.put("test://other/c", b"ccc").unwrap();
        cache.remove_prefix("test://root/").unwrap();
        assert!(!a.path.exists());
        assert!(!b.path.exists());
        assert!(c.path.exists());
    }

    #[test]
    fn recover_reaps_orphaned_cache_entries_rows() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        {
            let conn = cache.conn().unwrap();
            // Not a digest, so no path is ever derived from it -- the row is
            // still reaped, by the row-only branch that touches no file.
            conn.execute(
                "INSERT INTO cache_entries (cas_key, size, lease_count) VALUES ('orphaned', 4, 0)",
                [],
            )
            .unwrap();
        }
        cache.recover().unwrap();
        let conn = cache.conn().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = 'orphaned'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn lease_returns_none_when_cas_file_is_missing() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://x", b"hello").unwrap();
        fs::remove_file(&entry.path).unwrap();
        assert!(cache.lease(&entry.cas_key).unwrap().is_none());
    }

    #[test]
    fn recover_preserves_lease_count_when_sibling_cache_holds_lease() {
        // Recovery takes back only what a dead owner held, whoever runs it: a
        // sibling cache of the lease's own owner (another open in this
        // process), or one of another live owner (another process, played by
        // a cache with an owner of its own).
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let lease_count = |cache: &Cache, cas_key: &str| -> i64 {
            cache
                .conn()
                .unwrap()
                .query_row(
                    "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
                    params![cas_key],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let first = Cache::open(config.clone()).unwrap();
        let entry = first.put("file://pinned", b"pinned-bytes").unwrap();
        let lease = first.lease(&entry.cas_key).unwrap().expect("lease minted");
        let second = Cache::open(config.clone()).unwrap();
        assert_eq!(
            lease_count(&second, &entry.cas_key),
            1,
            "an open in the same process must not clear the count of a sibling's live lease",
        );

        let mut other = Cache::open(config.clone()).unwrap();
        other.process = lock_owner_sentinel(
            &config.state_dir().join("processes"),
            new_owner_id(other.process.pid, &config.state_dir()),
            other.process.pid,
            other.process_started_unix_ms,
            config.state_dir().join("index.sqlite"),
        )
        .unwrap();
        assert_ne!(other.process.owner(), first.process.owner());
        other.recover().unwrap();
        assert_eq!(
            lease_count(&other, &entry.cas_key),
            1,
            "another owner's recovery must not clear the count of a live owner's lease",
        );
        drop(lease);
        assert_eq!(lease_count(&first, &entry.cas_key), 0);
        drop(first);
        drop(second);
        drop(other);
    }

    #[test]
    fn overwriting_a_row_reclaims_the_blob_it_stopped_naming() {
        // An `entries` row names exactly one blob. Overwriting it is the only
        // mutation that drops a reference without deleting a row, so nothing
        // else ever revisits the displaced blob: left behind it is invisible to
        // the LRU (which walks `entries`) and uncounted by the size budget.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let key = "idx://overwritten";

        let first = cache.put(key, b"first-body").unwrap();
        assert!(first.path.exists(), "the first blob is published");
        let second = cache.put(key, b"second-body").unwrap();

        assert!(
            !first.path.exists(),
            "the displaced blob must be unlinked, not orphaned outside the LRU"
        );
        assert!(second.path.exists(), "the current blob stays");
        let tracked: i64 = cache
            .conn()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![first.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tracked, 0, "and its tracking row goes with it");
    }

    #[test]
    fn prefix_upper_bound_is_the_successor_of_the_prefix() {
        assert_eq!(prefix_upper_bound("p\u{1}"), Some(b"p\x02".to_vec()));
        assert_eq!(prefix_upper_bound("ab"), Some(b"ac".to_vec()));
        // The bound is a byte successor, not a character one: 0xFF never
        // appears in UTF-8, so the carry loop never runs past the last byte and
        // the empty prefix is the only input without a successor.
        assert_eq!(prefix_upper_bound("a\u{ff}"), Some(vec![b'a', 0xC3, 0xC0]));
        assert_eq!(
            prefix_upper_bound(""),
            None,
            "no successor for an empty prefix"
        );
    }

    #[test]
    fn prefix_range_bound_must_be_compared_as_text() {
        // The bound is bytes, so rusqlite binds it as a BLOB, and SQLite orders
        // every TEXT before every BLOB -- `resolved_target < ?2` is then always
        // true and the range degenerates to [prefix, infinity). `remove_prefix`
        // stays correct either way because `starts_with` is the authoritative
        // filter, so this pins the comparison itself: dropping the CAST from
        // the query silently widens every prefix sweep to a scan of the whole
        // key space from the prefix onward.
        let conn = Connection::open_in_memory().unwrap();
        let bound = prefix_upper_bound("p\u{1}").unwrap();
        let adjacent = "p\u{2}live-row";

        let uncast: bool = conn
            .query_row("SELECT ?1 < ?2", params![adjacent, bound], |row| row.get(0))
            .unwrap();
        assert!(
            uncast,
            "a blob-bound comparison is vacuous: the next namespace sorts inside the range"
        );

        let cast: bool = conn
            .query_row(
                "SELECT ?1 < CAST(?2 AS TEXT)",
                params![adjacent, bound],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !cast,
            "cast to TEXT, the bound excludes the next namespace as intended"
        );
    }

    #[test]
    fn remove_prefix_sweeps_every_other_row_when_one_delete_fails() {
        // A subtree invalidation runs after its backend mutation has already
        // committed, so aborting partway leaves the remaining children naming
        // pre-delete validators with their bodies still cached. One row failing
        // must not cost the rest of the sweep.
        //
        // A BEFORE DELETE trigger fails exactly one row, standing in for the
        // SQLITE_BUSY-past-timeout or SQLITE_IOERR that reach the same arm.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        let keys = ["p\u{2}a", "p\u{2}b", "p\u{2}c", "p\u{2}d"];
        let mut blobs = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            blobs.push(cache.put(key, format!("body-{index}").as_bytes()).unwrap());
        }

        cache
            .conn()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER block_one BEFORE DELETE ON entries \
                 WHEN OLD.resolved_target = 'p' || char(2) || 'b' \
                 BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
            )
            .unwrap();

        let swept = cache.remove_prefix("p\u{2}");
        assert!(swept.is_err(), "the failing row is reported");

        for (index, key) in keys.iter().enumerate() {
            let present = cache.get_entry(key).unwrap().is_some();
            if *key == "p\u{2}b" {
                assert!(present, "the blocked row survives");
            } else {
                assert!(
                    !present,
                    "row {key:?} must be swept even though another row failed"
                );
                assert!(
                    !blobs[index].path.exists(),
                    "and its blob must be reclaimed, not stranded"
                );
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn lease_drop_keeps_the_tracking_row_when_the_unlink_fails() {
        // `cache_entries` is the only record that a blob exists: recovery's
        // orphan sweep reads it, and the size budget is derived from rows. Drop
        // it before the file is actually gone and a failed unlink strands the
        // blob with no row at all -- unreachable and unreclaimable for the life
        // of the cache. Every other reclaim site unlinks first; this one is the
        // last that did not.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        let entry = cache.put("file://leased", b"leased-body").unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        // Invalidate the logical entry; the blob survives because it is leased.
        cache.remove_index("file://leased").unwrap();

        // Make the unlink fail: a directory at the blob path refuses
        // `remove_file`, standing in for a permission or I/O error.
        std::fs::remove_file(&entry.path).unwrap();
        std::fs::create_dir(&entry.path).unwrap();

        drop(lease);

        let tracked: i64 = cache
            .conn()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            tracked, 1,
            "a blob whose unlink failed must keep its tracking row so a later pass can retry"
        );
    }

    #[test]
    fn cas_path_admits_only_a_sha256_digest() {
        // The key is read straight out of SQLite, which constrains it to TEXT,
        // and every filesystem operation on cached content derives its path
        // from it. Two shapes leave the cache root entirely, and both are
        // rejected here rather than at each call site.
        let root = std::path::Path::new("/tmp/cache");
        let digest = "a".repeat(64);
        assert!(cas_path(root, &digest).is_ok(), "a digest maps to a path");

        assert!(
            cas_path(root, &format!("aa{}", "/etc/victim")).is_err(),
            "an absolute rest would make `join` discard the cache root"
        );
        assert!(
            cas_path(root, "aa../../../victim").is_err(),
            "`..` components would walk out of the cache root"
        );
        assert!(
            cas_path(root, "\u{20ac}ab").is_err(),
            "3-byte lead character"
        );
        assert!(cas_path(root, "ab").is_err(), "too short");
        assert!(cas_path(root, "abcd").is_err(), "short of a digest");
        assert!(
            cas_path(root, &"A".repeat(64)).is_err(),
            "uppercase is not what `sha256_hex` emits"
        );
        assert!(
            cas_path(root, &"g".repeat(64)).is_err(),
            "non-hex characters"
        );
        assert!(
            cas_path(root, &format!("{}\0", "a".repeat(63))).is_err(),
            "an interior NUL truncates the path a syscall sees"
        );
    }

    #[test]
    #[cfg(unix)]
    fn recovery_keeps_the_tracking_row_when_the_orphan_unlink_fails() {
        // Recovery is the pass that reclaims blobs no `entries` row names. It
        // is also the last pass that can: `cache_entries` is the only record
        // the blob exists. Dropping that row when the unlink failed strands the
        // file with neither row -- invisible to the next recovery pass, which
        // reads `cache_entries` to find orphans in the first place.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        let entry = cache.put("file://orphaned", b"orphan-body").unwrap();
        // Orphan the blob: drop the naming row directly, leaving `cache_entries`.
        cache
            .conn()
            .unwrap()
            .execute(
                "DELETE FROM entries WHERE resolved_target = ?1",
                params!["file://orphaned"],
            )
            .unwrap();

        // Make the unlink fail: a directory at the blob path refuses
        // `remove_file`, standing in for a permission or I/O error.
        std::fs::remove_file(&entry.path).unwrap();
        std::fs::create_dir(&entry.path).unwrap();

        cache.recover().unwrap();

        let tracked: i64 = cache
            .conn()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            tracked, 1,
            "an orphan whose unlink failed must keep its tracking row for the next pass"
        );
    }

    #[test]
    fn a_missing_blob_self_heal_keeps_the_tracking_row() {
        // An older release over the same roots commits a publication's rows
        // and then links the file, so between those a reader here sees a row
        // whose file is absent (this release links inside the transaction, so
        // it never shows one). Self-healing that read by dropping the
        // `entries` row is right; also dropping `cache_entries` is not -- it
        // treats "file not there yet" as "file already reclaimed", and once the
        // publisher links the blob it has no rows at all: outside the budget,
        // past recovery's orphan sweep, and permanent. Driven by read traffic,
        // so it compounds.
        //
        // Keeping the tracking row is safe either way. If the blob really is
        // gone, recovery reclaims the row at next open; if it is mid-flight,
        // the publisher's own rows take over.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        let entry = cache.put("file://vanishing", b"body").unwrap();
        // Stand in for that window: the row exists, the file does not.
        std::fs::remove_file(&entry.path).unwrap();

        assert!(
            cache.get_entry("file://vanishing").unwrap().is_none(),
            "the read self-heals to a clean miss"
        );

        let tracked: i64 = cache
            .conn()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            tracked, 1,
            "the blob's tracking row must survive a reader's self-heal"
        );
    }

    #[test]
    fn compare_and_put_swaps_only_on_matching_expected() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let key = "idx://addr";

        // Absent row: a swap succeeds only when `expected` is also absent.
        assert!(
            !cache.compare_and_put(key, Some(b"x"), Some(b"a")).unwrap(),
            "a non-absent expected against an absent row must not swap"
        );
        assert!(cache.get_entry(key).unwrap().is_none());
        assert!(
            cache.compare_and_put(key, None, Some(b"a")).unwrap(),
            "expected-absent set must succeed"
        );
        assert_eq!(cache.get_entry(key).unwrap().unwrap().bytes, b"a");

        // Present row: swap only when `expected` equals the current value.
        assert!(
            !cache
                .compare_and_put(key, Some(b"WRONG"), Some(b"b"))
                .unwrap(),
            "a stale expected must not swap"
        );
        assert_eq!(cache.get_entry(key).unwrap().unwrap().bytes, b"a");
        assert!(
            cache.compare_and_put(key, Some(b"a"), Some(b"b")).unwrap(),
            "a matching expected must swap"
        );
        assert_eq!(cache.get_entry(key).unwrap().unwrap().bytes, b"b");

        // Remove via `new = None`, gated the same way.
        assert!(
            !cache.compare_and_put(key, Some(b"a"), None).unwrap(),
            "a stale expected must not remove"
        );
        assert!(
            cache.compare_and_put(key, Some(b"b"), None).unwrap(),
            "a matching expected must remove"
        );
        assert!(cache.get_entry(key).unwrap().is_none());
    }

    #[test]
    fn compare_and_put_survives_real_contention_with_an_unlocked_remover() {
        // A liveness and consistency guard under genuine cross-thread
        // contention with a mutator that takes no per-key lock: no deadlock, no
        // error, and a successful swap never leaves anything but `b` behind.
        //
        // This does NOT discriminate a check-then-act implementation --
        // `compare_and_put_refuses_a_mutation_inside_its_compare_window` is the
        // test that does. Two same-key swaps serialize on the key lock, so
        // "exactly one of two swaps wins" holds either way; and a lost removal
        // is unobservable from outside, because the next round re-seeds `a`
        // and paints over the resurrected row.
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );
        let key = "idx://contested";
        const ROUNDS: usize = 300;

        let gate = Arc::new(std::sync::Barrier::new(2));
        let remover_cache = Arc::clone(&cache);
        let remover_gate = Arc::clone(&gate);
        let remover = std::thread::spawn(move || {
            remover_gate.wait();
            for _ in 0..ROUNDS {
                remover_cache.remove_index(key).unwrap();
            }
        });

        let swapper_cache = Arc::clone(&cache);
        let swapper_gate = Arc::clone(&gate);
        let swapper = std::thread::spawn(move || {
            swapper_gate.wait();
            let mut succeeded = 0usize;
            for _ in 0..ROUNDS {
                // Re-seed so the swap has a value to contend for.
                swapper_cache.put(key, b"a").unwrap();
                if swapper_cache
                    .compare_and_put(key, Some(b"a"), Some(b"b"))
                    .unwrap()
                {
                    succeeded += 1;
                    // A successful swap claims the row held `a` when it wrote.
                    // The remover may drop it immediately afterwards, but it
                    // must never be observable as anything but `b`.
                    if let Some(object) = swapper_cache.get_entry(key).unwrap() {
                        assert_eq!(
                            object.bytes, b"b",
                            "a swap reported success but the row does not hold the swapped-in value"
                        );
                    }
                }
            }
            succeeded
        });

        remover.join().unwrap();
        let succeeded = swapper.join().unwrap();
        assert!(
            succeeded > 0,
            "the contention test never exercised a successful swap"
        );
    }

    #[test]
    fn compare_and_put_refuses_a_mutation_inside_its_compare_window() {
        // The discriminating case for atomicity. A removal lands after the row
        // has been observed and before it is written -- the window a
        // check-then-act implementation leaves open, and the one `remove_index`
        // / `remove_prefix` / size-pressure eviction can enter because none of
        // them take the per-key lock. Acting on the stale observation resurrects
        // the row the remover dropped, silently undoing a subtree invalidation.
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );
        let key = "idx://window";
        cache.put(key, b"a").unwrap();

        let contender = Arc::clone(&cache);
        let fired = Arc::new(AtomicUsize::new(0));
        let fired_seam = Arc::clone(&fired);
        cache.set_compare_and_put_seam(Arc::new(move |target: &str, phase| {
            if phase == CompareAndPutPhase::Observed
                && fired_seam.fetch_add(1, Ordering::SeqCst) == 0
            {
                contender.remove_index(target).unwrap();
            }
        }));

        // The window was contested.
        let swapped = cache.compare_and_put(key, Some(b"a"), Some(b"b"));
        assert_seam_fired_times(
            fired.load(Ordering::SeqCst),
            1,
            "compare_and_put observed",
            "compare_and_put(key)",
            &swapped,
        );
        let swapped = swapped.unwrap();
        assert!(
            !swapped,
            "a swap whose expected value was removed inside its window must refuse"
        );
        assert!(
            cache.get_entry(key).unwrap().is_none(),
            "the contending removal must stand, not be undone by the swap"
        );
    }

    #[test]
    fn compare_and_put_refuses_after_a_removal_it_did_not_observe() {
        // The deterministic half of the invariant above: a removal landing
        // before the swap's compare makes the swap refuse, so the removal is
        // never silently undone.
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let key = "idx://removed";
        cache.put(key, b"a").unwrap();
        cache.remove_index(key).unwrap();

        assert!(
            !cache.compare_and_put(key, Some(b"a"), Some(b"b")).unwrap(),
            "a swap against a removed row must refuse"
        );
        assert!(
            cache.get_entry(key).unwrap().is_none(),
            "the removal must stand"
        );
    }

    #[test]
    fn lease_drop_seam_installed_after_mint_holds_write_lock_and_outlives_cache() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(temp.path().join("cache"));
        let state_dir = config.state_dir();
        let cache = Cache::open(config).unwrap();
        let entry = cache.put("file://leased", b"leased-body").unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        cache.remove_index("file://leased").unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let seam_calls = Arc::clone(&calls);
        cache.set_lease_drop_seam(Arc::new(move |key| {
            assert_eq!(key, entry.cas_key);
            assert!(entry.path.exists(), "the seam fires before unlink");
            let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
            // The count is given back in the same transaction as the reclaim,
            // so from outside it is still there: a decrement committed on its
            // own, ahead of the reclaim, could fail on its own and be lost.
            let committed: i64 = conn
                .query_row(
                    "SELECT lease_count FROM cache_entries WHERE cas_key = ?1",
                    params![key],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(committed, 1, "the release's decrement is not committed yet");
            conn.busy_timeout(std::time::Duration::ZERO).unwrap();
            let error = conn.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            seam_calls.fetch_add(1, Ordering::SeqCst);
        }));
        drop(cache);
        drop(lease);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn pause_publisher_on_contention(
        conn: &mut Connection,
        blocked: std::sync::mpsc::Sender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    ) {
        // The busy handler takes a function pointer, so its channels are thread-local.
        type Handshake = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
        thread_local! {
            static HANDSHAKE: std::cell::RefCell<Option<Handshake>> = const {
                std::cell::RefCell::new(None)
            };
        }
        HANDSHAKE.with(|state| *state.borrow_mut() = Some((blocked, resume)));
        conn.busy_handler(Some(|_| {
            HANDSHAKE.with(|state| {
                let Some((blocked, resume)) = state.borrow_mut().take() else {
                    return false;
                };
                blocked.send(()).is_ok() && resume.recv_timeout(TEST_EVENT_BOUND).is_ok()
            })
        }))
        .unwrap();
    }

    #[test]
    fn lease_drop_allows_a_blocked_sibling_to_republish_and_lease() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open(config.clone()).unwrap();
        let sibling = Arc::new(Cache::open(config).unwrap());
        let body = b"shared bytes";
        let entry = cache.put("file://a", body).unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        cache.remove_index("file://a").unwrap();

        let published: Arc<Mutex<Option<ByteCachePut>>> = Arc::new(Mutex::new(None));
        let handle = Arc::new(Mutex::new(None));
        let seam_published = Arc::clone(&published);
        let seam_handle = Arc::clone(&handle);
        let seam_sibling = Arc::clone(&sibling);
        cache.set_lease_drop_seam(Arc::new(move |_key| {
            let (blocked_tx, blocked_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let sibling = Arc::clone(&seam_sibling);
            let published = Arc::clone(&seam_published);
            let spawned = std::thread::spawn(move || {
                pause_publisher_on_contention(&mut sibling.conn().unwrap(), blocked_tx, resume_rx);
                let put = sibling.put_and_lease("file://b", body).unwrap();
                *published.lock().unwrap() = Some(put);
            });
            // Wait for BEGIN IMMEDIATE contention, never for publication to finish.
            blocked_rx
                .recv_timeout(TEST_EVENT_BOUND)
                .expect("publisher must reach cleanup's write lock before unlink");
            *seam_handle.lock().unwrap() = Some((spawned, resume_tx));
        }));
        drop(lease);
        let (spawned, resume) = handle.lock().unwrap().take().expect("cleanup seam runs");
        resume
            .send(())
            .expect("publisher waits for cleanup to commit");
        spawned.join().expect("sibling thread");
        sibling
            .conn()
            .unwrap()
            .busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let put = published.lock().unwrap().take().expect("sibling publishes");
        assert!(put.lease.is_some(), "the newer lease must be minted");
        assert!(put.entry.path.exists(), "newer leased file survives");
        let conn = cache.conn().unwrap();
        let tracked: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), lease_count FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(tracked, (1, 1), "newer lease stays tracked");
        assert_eq!(
            sibling.get("file://b").unwrap().as_deref(),
            Some(body.as_slice()),
            "the newer leased bytes must remain readable"
        );
    }

    #[test]
    fn lease_drop_retains_a_blob_republished_before_cleanup() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open(config.clone()).unwrap();
        let sibling = Arc::new(Cache::open(config).unwrap());
        let body = b"shared bytes";
        let entry = cache.put("file://a", body).unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        cache.remove_index("file://a").unwrap();
        let put = sibling.put_and_lease("file://b", body).unwrap();
        drop(lease);

        assert!(put.lease.is_some(), "the newer lease must be minted");
        assert!(put.entry.path.exists(), "newer leased file survives");
        let conn = cache.conn().unwrap();
        let tracked: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), lease_count FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(tracked, (1, 1), "newer lease stays counted");
        assert_eq!(
            sibling.get("file://b").unwrap().as_deref(),
            Some(body.as_slice()),
            "publication before cleanup must keep its bytes readable"
        );
    }

    #[test]
    fn lease_drop_on_a_referenced_blob_only_releases_the_count() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://a", b"referenced bytes").unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        drop(lease);

        assert!(entry.path.exists(), "referenced file survives");
        let conn = cache.conn().unwrap();
        let tracked: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), lease_count FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(tracked, (1, 0), "row remains with no leases");
    }

    #[test]
    fn lease_drop_reaps_orphaned_cache_entries_after_invalidation() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let entry = cache.put("file://t", b"orphan-bytes").unwrap();
        let lease = cache.lease(&entry.cas_key).unwrap().expect("lease minted");
        cache.remove_index("file://t").unwrap();
        assert!(
            entry.path.exists(),
            "pinned CAS file must survive invalidation while a lease is held",
        );
        {
            let conn = cache.conn().unwrap();
            let cache_entries: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                    params![entry.cas_key],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(cache_entries, 1, "cache_entries row deferred to lease drop");
        }
        drop(lease);
        let conn = cache.conn().unwrap();
        let cache_entries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1",
                params![entry.cas_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            cache_entries, 0,
            "lease drop must reap the orphaned cache_entries row",
        );
        assert!(
            !entry.path.exists(),
            "lease drop must unlink the orphaned CAS file",
        );
    }

    #[test]
    fn lookup_pins_local_path_against_eviction_pressure() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open_with_options(
            CacheConfig {
                cache_root: temp.path().join("cache"),
            },
            CacheOptions {
                max_bytes: Some(8),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        cache.put("file://a", b"AAAA").unwrap();
        let lookup = cache.lookup("file://a").unwrap().expect("hit");
        assert!(lookup.lease.is_some(), "lookup must pair with a lease");
        let pinned_path = lookup.entry.path.clone();
        assert!(pinned_path.exists());
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("file://b", b"BBBB").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("file://c", b"CCCC").unwrap();
        assert!(
            pinned_path.exists(),
            "lookup-returned path must survive eviction pressure",
        );
        drop(lookup);
        cache.put("file://d", b"DDDD").unwrap();
        let total = cache.status().unwrap().total_bytes;
        assert!(total <= 8, "byte budget enforced after lookup drop");
    }

    #[test]
    fn cas_publish_is_race_idempotent_across_writers() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: temp.path().join("cache"),
            })
            .unwrap(),
        );
        let bytes: &'static [u8] = b"shared-cas-bytes";
        let mut handles = Vec::new();
        for i in 0..4 {
            let cache = cache.clone();
            let target = format!("test://routes/{i}");
            handles.push(spawn_test_cache(move || cache.put(&target, bytes).unwrap()));
        }
        let entries: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let cas_key = entries[0].cas_key.clone();
        for entry in &entries {
            assert_eq!(entry.cas_key, cas_key);
            assert!(entry.path.exists());
        }
        let on_disk = fs::read(&entries[0].path).unwrap();
        assert_eq!(on_disk, bytes);
    }

    #[test]
    fn cache_observer_receives_hit_miss_fill_eviction_events() {
        use std::sync::Mutex;

        struct Recorder {
            events: Mutex<Vec<&'static str>>,
        }
        impl Observer for Recorder {
            fn on_lookup(&self, outcome: LookupOutcome) {
                self.events.lock().unwrap().push(match outcome {
                    LookupOutcome::Hit => "hit",
                    LookupOutcome::Miss => "miss",
                    _ => "other",
                });
            }
            fn on_fill(&self, _o: FillOutcome, _b: u64, _e: std::time::Duration) {
                self.events.lock().unwrap().push("fill");
            }
            fn on_eviction(&self, _r: EvictionReason, _b: u64) {
                self.events.lock().unwrap().push("eviction");
            }
        }
        let recorder = Arc::new(Recorder {
            events: Mutex::new(Vec::new()),
        });
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open_with_options(
            CacheConfig {
                cache_root: temp.path().join("cache"),
            },
            CacheOptions {
                max_bytes: Some(5),
                observer: Some(recorder.clone()),
                ..CacheOptions::default()
            },
        )
        .unwrap();
        let _ = cache.get("missing");
        cache.put("file://a", b"aaaa").unwrap();
        let _ = cache.get("file://a");
        std::thread::sleep(std::time::Duration::from_millis(2));
        cache.put("file://b", b"bbbb").unwrap();
        let events = recorder.events.lock().unwrap();
        assert!(events.contains(&"miss"));
        assert!(events.contains(&"hit"));
        assert!(events.contains(&"fill"));
        assert!(events.contains(&"eviction"));
    }

    /// `lookup` checks a blob without buffering it and `get_entry` reads it
    /// whole; for every state of the blob both must reach the same verdict,
    /// leave the index the same way and report the same observer outcome.
    #[test]
    fn lookup_and_get_entry_agree_on_every_blob_state() {
        use std::sync::Mutex;

        #[derive(Default)]
        struct Outcomes(Mutex<Vec<LookupOutcome>>);
        impl Observer for Outcomes {
            fn on_lookup(&self, outcome: LookupOutcome) {
                self.0.lock().unwrap().push(outcome);
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Blob {
            Intact,
            Truncated,
            Extended,
            SameLengthFlip,
            Missing,
        }
        /// The verdict, the observer outcome and whether the row survives.
        fn probe(
            blob: Blob,
            verify_checksums_on_read: bool,
            via_lookup: bool,
        ) -> (bool, LookupOutcome, bool) {
            let temp = tempfile::tempdir().unwrap();
            let outcomes = Arc::new(Outcomes::default());
            let cache = Cache::open_with_options(
                CacheConfig {
                    cache_root: temp.path().join("cache"),
                },
                CacheOptions {
                    verify_checksums_on_read,
                    observer: Some(outcomes.clone()),
                    ..CacheOptions::default()
                },
            )
            .unwrap();
            let entry = cache.put("file://a", b"good bytes").unwrap();
            match blob {
                Blob::Intact => {}
                Blob::Truncated => damage_cas_blob(&entry.path, b"good"),
                Blob::Extended => damage_cas_blob(&entry.path, b"good bytes and more"),
                Blob::SameLengthFlip => damage_cas_blob(&entry.path, b"evil bytes"),
                Blob::Missing => fs::remove_file(&entry.path).unwrap(),
            }
            let hit = if via_lookup {
                cache.lookup("file://a").unwrap().is_some()
            } else {
                cache.get_entry("file://a").unwrap().is_some()
            };
            let outcome = *outcomes.0.lock().unwrap().last().expect("one outcome");
            let row = cache.entry("file://a").unwrap().is_some();
            (hit, outcome, row)
        }

        for blob in [
            Blob::Intact,
            Blob::Truncated,
            Blob::Extended,
            Blob::SameLengthFlip,
            Blob::Missing,
        ] {
            for verify in [false, true] {
                let buffered = probe(blob, verify, false);
                let checked = probe(blob, verify, true);
                assert_eq!(
                    (checked.0, checked.1),
                    (buffered.0, buffered.1),
                    "{blob:?}, verify_checksums_on_read={verify}: lookup vs get_entry"
                );
                // The row: `lookup` declines to lease a blob that is not on
                // disk (`count_lease`) before any check runs, so its miss on a
                // missing blob leaves the row for recovery to reap, where
                // `get_entry`'s read drops it at once.
                if !matches!(blob, Blob::Missing) {
                    assert_eq!(checked.2, buffered.2, "{blob:?}, verify={verify}: the row");
                }
                let expected_hit = match blob {
                    Blob::Intact => true,
                    Blob::SameLengthFlip => !verify,
                    _ => false,
                };
                assert_eq!(checked.0, expected_hit, "{blob:?}, verify={verify}");
            }
        }
    }

    #[test]
    fn cache_open_creates_index_sqlite_in_the_state_dir_of_a_fresh_root() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();
        let state_dir = CacheConfig::new(temp.path().join("cache")).state_dir();
        assert!(state_dir.join("index.sqlite").exists());
        assert!(!state_dir.join("cache.sqlite").exists());
        assert!(state_dir.join("processes").is_dir());
        assert!(state_dir.join("locks").is_dir());
        let conn = cache.conn().unwrap();
        let version: i64 = conn
            .query_row(
                "SELECT version FROM schema_version WHERE rowid = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, crate::CURRENT_SCHEMA_VERSION);
    }

    /// Publish-before-durable regression: a failed `entries` INSERT
    /// must not leave a CAS file the index has no record of —
    /// eviction walks `entries`, so an orphan file would leak forever.
    #[test]
    fn put_does_not_orphan_cas_file_when_index_insert_fails() {
        let temp = tempfile::tempdir().unwrap();
        let cache_root = temp.path().join("cache");
        let state_dir = CacheConfig::new(&cache_root).state_dir();
        let cache = Cache::open(CacheConfig {
            cache_root: cache_root.clone(),
        })
        .unwrap();

        // Drop the `entries` table from a side connection so the
        // INSERT in `put_staged_locked` fails. Real production failures
        // (disk-full, schema mismatch, locked DB) take the same path.
        let side = rusqlite::Connection::open(state_dir.join("index.sqlite")).unwrap();
        side.execute("DROP TABLE entries", []).unwrap();
        drop(side);

        let bytes: &[u8] = b"orphan-test-bytes";
        let result = cache.put("file:///orphan-key", bytes);
        assert!(
            result.is_err(),
            "put should fail when the INSERT cannot find the entries table"
        );

        let cas_key = sha256_hex(bytes);
        let cas_file = cas_path(&CacheConfig::new(&cache_root).store_dir(), &cas_key).unwrap();
        assert!(
            !cas_file.exists(),
            "publish-before-durable: orphan CAS file at {} (eviction would never see this)",
            cas_file.display()
        );

        // The staging tmp is cleaned up on the failure path. The insert fails
        // before the staged blob is renamed to its publication marker, so
        // nothing but the instance dir's bookkeeping may remain. The dir is
        // the live cache's own, under `cache_root`, so it always exists here.
        assert_eq!(
            staged_names(&cache.staging_root),
            Vec::<String>::new(),
            "staging tmp file leaked after failed put"
        );
    }

    /// A sibling's publication of the same content, started from inside the
    /// reclaim of `cache` and blocked on the reclaim's write lock.
    struct BlockedSiblingPublish {
        thread: std::thread::JoinHandle<Result<ByteCacheEntry>>,
        resume: std::sync::mpsc::Sender<()>,
    }

    /// Install a reclaim seam on `cache` that starts `sibling`'s put of
    /// `body` and returns only once that put is waiting for the write lock
    /// the reclaim holds: the race runs because the put reached the lock, not
    /// because a timer guessed it had. Take the slot after the reclaiming
    /// call returns, and [`BlockedSiblingPublish::finish`] the put.
    ///
    /// The sibling runs on its own thread and its own connection, a stand-in
    /// for the separate process the cross-instance contract allows.
    fn race_reclaim_against_sibling_publish(
        cache: &Cache,
        sibling: Arc<Cache>,
        sibling_target: &'static str,
        body: &'static [u8],
    ) -> Arc<Mutex<Option<BlockedSiblingPublish>>> {
        let slot: Arc<Mutex<Option<BlockedSiblingPublish>>> = Arc::new(Mutex::new(None));
        let seam_slot = Arc::clone(&slot);
        cache.set_reclaim_seam(Arc::new(move |_key| {
            let (blocked_tx, blocked_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let sibling = Arc::clone(&sibling);
            let thread = std::thread::spawn(move || {
                pause_publisher_on_contention(&mut sibling.conn().unwrap(), blocked_tx, resume_rx);
                sibling.put(sibling_target, body)
            });
            blocked_rx
                .recv_timeout(TEST_EVENT_BOUND)
                .expect("the sibling's put must reach the reclaim's write lock");
            *seam_slot.lock().expect("seam slot") = Some(BlockedSiblingPublish {
                thread,
                resume: resume_tx,
            });
        }));
        slot
    }

    impl BlockedSiblingPublish {
        /// Let the blocked put have the lock, and return what it returned.
        fn finish(self) -> Result<ByteCacheEntry> {
            let _ = self.resume.send(());
            self.thread.join().expect("sibling thread")
        }
    }

    #[test]
    fn reclaim_does_not_unlink_a_blob_a_sibling_re_referenced() {
        // The reference check and the unlink must be one step against every
        // writer, including a sibling cache on another connection. Checked
        // outside a transaction, the sibling commits its `entries` row in the
        // window and `publish_cas` accepts the file that is already there --
        // so the unlink that follows deletes a live entry's only copy.
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open(config()).unwrap();
        let sibling = Arc::new(Cache::open(config()).unwrap());

        let entry = cache.put("file://a", b"shared bytes").unwrap();
        assert!(entry.path.exists());

        let handle = race_reclaim_against_sibling_publish(
            &cache,
            Arc::clone(&sibling),
            "file://b",
            b"shared bytes",
        );
        // Drops the only reference, so the reclaim runs -- into the seam.
        let removed = cache.remove_index("file://a");
        let blocked = handle.lock().unwrap().take();
        let blocked = seam_fired(blocked, "reclaim", "remove_index", &removed);
        removed.unwrap();
        blocked.finish().expect("sibling publish");

        assert_eq!(
            sibling.get("file://b").unwrap().as_deref(),
            Some(&b"shared bytes"[..]),
            "a blob re-referenced during the reclaim must survive it"
        );
    }

    #[test]
    fn recovery_does_not_unlink_a_blob_a_sibling_re_referenced() {
        // Recovery's orphan list is a snapshot, and it holds no exclusion the
        // pruning paths lack: the same race, reached through the pass that
        // sweeps blobs no `entries` row names.
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let cache = Cache::open(config()).unwrap();
        let sibling = Arc::new(Cache::open(config()).unwrap());

        // An orphan: tracked by `cache_entries`, named by no `entries` row.
        let entry = cache.put("file://a", b"orphan bytes").unwrap();
        {
            let conn = cache.conn().unwrap();
            conn.execute(
                "DELETE FROM entries WHERE resolved_target = ?1",
                params!["file://a"],
            )
            .unwrap();
        }
        assert!(entry.path.exists());

        let handle = race_reclaim_against_sibling_publish(
            &cache,
            Arc::clone(&sibling),
            "file://b",
            b"orphan bytes",
        );
        let recovered = cache.recover();
        let blocked = handle.lock().unwrap().take();
        let blocked = seam_fired(blocked, "reclaim", "recover", &recovered);
        recovered.unwrap();
        blocked.finish().expect("sibling publish");

        assert_eq!(
            sibling.get("file://b").unwrap().as_deref(),
            Some(&b"orphan bytes"[..]),
            "a blob re-referenced during recovery must survive it"
        );
    }

    /// Insert an orphaned `cache_entries` row: tracked, named by no `entries`
    /// row, unleased -- exactly what recovery's orphan sweep reclaims.
    fn track_orphan(cache: &Cache, cas_key: &str) {
        let conn = cache.conn().unwrap();
        conn.execute(
            "INSERT INTO cache_entries (cas_key, size, verified_at) VALUES (?1, 0, 0)",
            params![cas_key],
        )
        .unwrap();
    }

    #[test]
    fn recovery_never_unlinks_outside_the_cache_root() {
        // `cache_entries.cas_key` is TEXT with no hash constraint, and recovery
        // unlinks a path derived from it. `Path::join` with an absolute
        // component DISCARDS everything to its left, and `..` components walk
        // out of the root, so a crafted key names any file the process can
        // delete. The sibling-cache model makes that reachable across a
        // privilege boundary: a lower-privileged writer over the shared
        // `cache_root` injects the row, and the next higher-privileged open
        // performs the deletion.
        let temp = tempfile::tempdir().unwrap();
        let outside_absolute = temp.path().join("sentinel-absolute.txt");
        let outside_relative = temp.path().join("sentinel-relative.txt");
        fs::write(&outside_absolute, b"must survive").unwrap();
        fs::write(&outside_relative, b"must survive").unwrap();

        let cache = Cache::open(CacheConfig {
            cache_root: temp.path().join("cache"),
        })
        .unwrap();

        // `rest` is absolute, so the cache root is discarded outright.
        track_orphan(&cache, &format!("aa{}", outside_absolute.to_string_lossy()));
        // The shard must exist for the relative path to reach the sentinel.
        fs::create_dir_all(cache.store_dir.join("sha256/aa")).unwrap();
        track_orphan(&cache, "aa../../../../sentinel-relative.txt");

        cache.recover().unwrap();

        assert!(
            outside_absolute.exists(),
            "an absolute CAS key must not delete a file outside the cache root"
        );
        assert!(
            outside_relative.exists(),
            "a traversing CAS key must not delete a file outside the cache root"
        );
    }
}

// Deterministic race tests for the lease, sentinel, publication and
// recovery paths, one module per failure class.
#[cfg(all(test, windows))]
mod cas_unlink_sharing;
#[cfg(test)]
mod crash_cleanup;
#[cfg(test)]
mod entry_validators;
#[cfg(test)]
mod indexed_total;
#[cfg(test)]
mod lease_owners;
#[cfg(test)]
mod lru_eviction;
#[cfg(test)]
mod pinned_blob;
#[cfg(test)]
mod race_corrupt_adopt;
#[cfg(test)]
mod race_corrupt_purge;
#[cfg(test)]
mod race_eviction_reporting;
#[cfg(test)]
mod race_lease_release;
#[cfg(test)]
mod race_lookup_lease;
#[cfg(test)]
mod race_publish_window;
#[cfg(test)]
mod race_recovery_reset;
#[cfg(test)]
mod race_sentinel_drop;
#[cfg(test)]
mod race_sentinel_probe;
#[cfg(test)]
mod race_sentinel_reap;
#[cfg(test)]
mod race_staging_owner;
#[cfg(test)]
mod race_stale_row_guards;
#[cfg(test)]
mod test_seams;

#[cfg(test)]
mod lease_release_tests {
    //! Lease releases run on the thread that drops the lease, one per layer
    //! for a stage open, so their lookup and commit must stay cheap.

    use super::*;

    fn cas_key_query_plan(index: &Path) -> Vec<String> {
        let conn = rusqlite::Connection::open(index).unwrap();
        let mut statement = conn
            .prepare("EXPLAIN QUERY PLAN SELECT EXISTS(SELECT 1 FROM entries WHERE cas_key = ?1)")
            .unwrap();
        statement
            .query_map(rusqlite::params!["blob"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn opening_a_cache_installs_the_cas_key_index_on_an_existing_database() {
        let temp = tempfile::tempdir().unwrap();
        let config = || CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let index = config().state_dir().join("index.sqlite");
        drop(ByteCache::open(config()).unwrap());
        // A current-version database that a release without the index wrote.
        rusqlite::Connection::open(&index)
            .unwrap()
            .execute_batch("DROP INDEX entries_cas_key;")
            .unwrap();
        assert!(
            cas_key_query_plan(&index)
                .iter()
                .any(|step| step.starts_with("SCAN entries")),
            "the setup should leave the reclaim query scanning entries"
        );

        drop(ByteCache::open(config()).unwrap());
        drop(ByteCache::open(config()).unwrap());

        let plan = cas_key_query_plan(&index);
        assert!(
            plan.iter()
                .any(|step| step.contains("INDEX entries_cas_key")),
            "the reclaim query should search entries_cas_key: {plan:?}"
        );
        assert!(
            !plan.iter().any(|step| step.starts_with("SCAN entries")),
            "the reclaim query should not scan entries: {plan:?}"
        );
    }

    #[test]
    fn a_release_connection_syncs_at_normal() {
        let temp = tempfile::tempdir().unwrap();
        let config = CacheConfig {
            cache_root: temp.path().join("cache"),
        };
        let index = config.state_dir().join("index.sqlite");
        drop(ByteCache::open(config).unwrap());
        let conn = release_connection(&index).unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL is 1 and FULL is 2");
    }
}
