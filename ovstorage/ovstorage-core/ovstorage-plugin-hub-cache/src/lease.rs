// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Keeping a held delegate's hub lease across a reconnect.
//!
//! A delegate this layer serves is pinned: its guard holds a hub read lease,
//! and the hub never evicts an entry a client holds. The hub drops every lease
//! a connection held when that connection ends, though, so after a reconnect a
//! held delegate would be silently unpinned and its file evictable while a
//! consumer still has it open or mapped.
//!
//! So every served lease is registered with the wrapper's [`LeaseKeeper`],
//! which watches the client's connection losses. After each one it reconnects
//! at once, without waiting out the client's cooldown, opens every stale
//! lease's key again, and keeps the new handle if the hub hands back the same
//! path holding the same file: same identity (device and inode on POSIX,
//! volume serial number and file index on Windows), size and modification
//! time, and for a digest key the same digest. If that fails (the hub is
//! gone, the entry was evicted in the window, it now names another file, or
//! the file's identity cannot be read), the lease is lost: logged at `warn`
//! and counted in `ovstorage_hub_cache_lease_lost_total`. An answer that may
//! change (the hub unreachable, the entry mid-write by another client, or the
//! hub not answering that one request) is not a loss: the lease stays stale
//! and is tried again, after a short backoff, or after the client's reconnect
//! cooldown while the hub cannot be reached, and is lost only once those
//! attempts run out. A lost
//! lease is the one case the pinned-delegate contract names in which a pinned
//! delegate's guarantee lapses: the hub may evict the file while the
//! delegate is held. The delegate keeps reporting pinned, and its path stays
//! valid for as long as the file is there.
//!
//! A repair's removal of an entry is ordered against every delegate of it
//! in the process, so it never deletes a file a stale lease leaves unpinned
//! at the hub (see `crate::removal`).
//!
//! Only a digest key's bytes are read again. For any other key the check is
//! by identity, size and modification time: it catches a replaced or
//! resized file, not a same-length rewrite in place within one mtime tick.
//! The hub writes an entry once and never rewrites it in place, so that
//! case needs a writer outside the hub, which the contract does not cover.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::SystemTime;

use ovstorage_hub_client::{HubCacheClient, HubKey, ReadHandle, ReadOpen};
use tokio::sync::{Notify, watch};

use crate::metrics;
use crate::read::{DigestProofs, FsHealth, file_md5, scaled_deadline};
use crate::removal::DelegatePin;

/// How many stale leases one re-acquisition works on at once: far below the
/// cache filesystem's slot table and the hub client's pending-request limit,
/// so a reconnect with many held delegates neither starves serves of slots
/// nor makes the hub look wedged.
const REACQUIRE_CONCURRENCY: usize = 32;

/// How many times a lease whose re-open met a transient answer (the hub
/// unreachable, the entry mid-write, a request the hub did not answer) is
/// tried before it is given up as lost.
const REACQUIRE_ATTEMPTS: u32 = 5;

/// The wait before the first retry of a transient re-open, doubling with
/// each attempt: 0.2 s, 0.4 s, 0.8 s, 1.6 s. A pass that could not reach the
/// hub at all waits the client's reconnect cooldown instead (5 s by
/// default), so an outage of about four cooldowns loses nothing.
const REACQUIRE_RETRY_BASE: std::time::Duration = std::time::Duration::from_millis(200);

/// The leases of every delegate a wrapper has served that is still held.
pub(crate) struct LeaseKeeper {
    client: HubCacheClient,
    /// The wrapper's stall latch and digest-proof memo: re-acquisition proves
    /// an entry under the same deadlines, and with the same memo, as a serve.
    fs: Arc<FsHealth>,
    proven: Arc<DigestProofs>,
    leases: Mutex<Vec<Weak<DelegateLease>>>,
    /// Set once the task that watches the client's connection losses runs.
    watching: Mutex<bool>,
    /// Wakes that task for a lease that was already stale when it was
    /// pinned, whose loss it may have seen before the lease was registered
    /// (or before it subscribed at all), and when the keeper drops.
    recheck: Arc<Notify>,
    /// When the one pending retry wake-up fires, if one is pending.
    wake: Arc<Mutex<Option<tokio::time::Instant>>>,
}

impl LeaseKeeper {
    pub(crate) fn new(
        client: HubCacheClient,
        fs: Arc<FsHealth>,
        proven: Arc<DigestProofs>,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            fs,
            proven,
            leases: Mutex::new(Vec::new()),
            watching: Mutex::new(false),
            recheck: Arc::new(Notify::new()),
            wake: Arc::new(Mutex::new(None)),
        })
    }

    /// Wraps `handle`, the lease on `key`'s entry at `path` whose metadata
    /// was `meta` when it was served, as a delegate's guard, and keeps it
    /// across reconnects for as long as the guard lives.
    ///
    /// The serve between the open and this call (a stat, and for a digest
    /// key a hash of the whole file) can outlast the connection that opened
    /// `handle`. A loss the watcher handled before the lease was registered
    /// would then never reach it, so a lease that is already stale once
    /// registered wakes the watcher itself. A loss after that check reaches
    /// the watcher as usual, since it subscribed before the registration.
    ///
    /// `fingerprint` is the file's, taken with [`Fingerprint::collect`] when
    /// it was served, and `claim` keeps removals of the file in this process
    /// from beginning while the delegate lives (see `crate::removal`).
    pub(crate) fn pin(
        self: &Arc<Self>,
        handle: ReadHandle,
        claim: DelegatePin,
        key: &HubKey,
        fingerprint: Fingerprint,
    ) -> Arc<DelegateLease> {
        self.watch();
        let lease = Arc::new(DelegateLease {
            _keeper: Arc::clone(self),
            path: handle.path().to_path_buf(),
            key: key.key.clone(),
            provider: key.provider.clone(),
            extension: key.extension.clone(),
            digest: key.digest.clone(),
            fingerprint,
            attempts: AtomicU32::new(0),
            next_attempt: Mutex::new(None),
            handle: Mutex::new(Some(handle)),
            _claim: claim,
        });
        {
            let mut leases = lock(&self.leases);
            leases.retain(|lease| lease.strong_count() > 0);
            leases.push(Arc::downgrade(&lease));
        }
        if lease.is_stale() {
            self.recheck.notify_one();
        }
        lease
    }

    /// Starts the task that re-acquires leases after each connection loss,
    /// the first time a lease is pinned. It needs a runtime, which the
    /// factory that builds the wrapper may not have, and the pin always does.
    fn watch(self: &Arc<Self>) {
        let mut watching = lock(&self.watching);
        if *watching {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        *watching = true;
        runtime.spawn(watch_losses(
            Arc::downgrade(self),
            self.client.connection_losses(),
            Arc::clone(&self.recheck),
        ));
    }

    /// Opens every lease a lost connection dropped again whose next attempt
    /// is due, or reports it lost.
    ///
    /// A pass can run for reasons that are not a lease's own retry (another
    /// lease pinned stale, a connection loss, an earlier timer), so each lease
    /// keeps the instant its next attempt is due and a pass works only on the
    /// due ones: a retry delay is a floor, not just a wake-up, and no pass
    /// charges a lease an attempt before its time.
    async fn reacquire(&self) {
        let now = tokio::time::Instant::now();
        let stale: Vec<Arc<DelegateLease>> = lock(&self.leases)
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|lease| lease.is_stale())
            .collect();
        let due: Vec<Arc<DelegateLease>> = stale
            .iter()
            .filter(|lease| lease.due(now))
            .cloned()
            .collect();
        if !due.is_empty() {
            // A hub that cannot be reached settles nothing: every due lease
            // is tried again later, as for any other answer that may change,
            // after the client's reconnect cooldown.
            let connected = self.client.reconnect().await;
            let outage = connected.is_err();
            // Concurrently, since every lease still waiting is one the hub
            // may evict, but bounded: a burst of opens past the client's
            // pending limit would read as a wedged hub, and the proofs share
            // the cache filesystem's slots with every serve.
            //
            // A transient answer leaves the lease stale for a later attempt,
            // up to REACQUIRE_ATTEMPTS; only an answer that settles it (the
            // entry gone, or no longer the delegate's file) loses it at once.
            futures::StreamExt::for_each_concurrent(
                futures::stream::iter(due),
                REACQUIRE_CONCURRENCY,
                |lease| {
                    let connected = &connected;
                    async move {
                        let reopened = match connected {
                            Ok(()) => lease.reopen(self).await,
                            Err(error) => Err(Reopen::Retry(error.to_string())),
                        };
                        match reopened {
                            Ok(()) => lease.settle_attempts(),
                            Err(Reopen::Lost(why)) => lease.lose(&why),
                            Err(Reopen::Retry(why)) => {
                                let attempt = lease.attempts.fetch_add(1, Ordering::Relaxed) + 1;
                                if attempt >= REACQUIRE_ATTEMPTS {
                                    lease.lose(&why);
                                } else {
                                    let delay = if outage {
                                        self.client.config().cooldown
                                    } else {
                                        REACQUIRE_RETRY_BASE * 2u32.pow(attempt - 1)
                                    };
                                    lease.retry_at(tokio::time::Instant::now() + delay);
                                }
                            }
                        }
                    }
                },
            )
            .await;
        }
        // No connection loss may come to wake the watcher again, so it wakes
        // itself when the earliest lease still waiting falls due.
        let next = stale
            .iter()
            .filter(|lease| lease.is_stale())
            .filter_map(|lease| *lock(&lease.next_attempt))
            .min();
        if let Some(at) = next {
            self.wake_at(at);
        }
    }

    /// Wakes the watcher at `at`, unless a wake-up at or before it is already
    /// pending: one timer for the earliest deadline, not one per pass.
    fn wake_at(&self, at: tokio::time::Instant) {
        {
            let mut pending = lock(&self.wake);
            if pending.is_some_and(|pending| pending <= at) {
                return;
            }
            *pending = Some(at);
        }
        let wake = Arc::clone(&self.wake);
        let recheck = Arc::clone(&self.recheck);
        tokio::spawn(async move {
            tokio::time::sleep_until(at).await;
            {
                let mut pending = lock(&wake);
                // A later wake-up an earlier one replaced still fires; the
                // pass it starts finds nothing due before its time.
                if *pending == Some(at) {
                    *pending = None;
                }
            }
            recheck.notify_one();
        });
    }
}

impl Drop for LeaseKeeper {
    /// Wakes the watcher, which finds the keeper gone and ends, rather than
    /// staying parked until the client's shared state goes.
    fn drop(&mut self) {
        self.recheck.notify_one();
    }
}

/// Re-acquires `keeper`'s stale leases after each connection loss, and when
/// [`LeaseKeeper::pin`] registers a lease that is stale already. Ends once the
/// keeper is gone, or the client's shared state is, which closes `losses`.
async fn watch_losses(
    keeper: Weak<LeaseKeeper>,
    mut losses: watch::Receiver<u64>,
    recheck: Arc<Notify>,
) {
    loop {
        tokio::select! {
            changed = losses.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = recheck.notified() => {}
        }
        let Some(keeper) = keeper.upgrade() else {
            return;
        };
        keeper.reacquire().await;
    }
}

/// Why [`DelegateLease::reopen`] did not keep a lease.
enum Reopen {
    /// The answer settles it: the lease is lost.
    Lost(String),
    /// The answer may change: the lease stays stale and is tried again.
    Retry(String),
}

/// A served delegate's guard: the hub lease pinning its entry, kept across
/// reconnects by the [`LeaseKeeper`] it holds, so a delegate that outlives
/// its stack keeps its pin. Dropping the last clone of the delegate drops
/// this, releasing the lease; [`LeaseKeeper::pin`] prunes the registration.
pub(crate) struct DelegateLease {
    _keeper: Arc<LeaseKeeper>,
    path: PathBuf,
    key: String,
    provider: String,
    extension: String,
    digest: Option<Vec<u8>>,
    fingerprint: Fingerprint,
    /// Consecutive transient re-open answers, since the last re-acquisition.
    attempts: AtomicU32,
    /// When the next attempt is due after a transient answer; `None` when
    /// the lease is due at once (it has not been tried since it went stale).
    next_attempt: Mutex<Option<tokio::time::Instant>>,
    /// `None` once the lease is lost.
    handle: Mutex<Option<ReadHandle>>,
    /// Held for its Drop: no removal of the file begins in this process
    /// while the delegate lives.
    _claim: DelegatePin,
}

impl DelegateLease {
    /// Whether the hub dropped this lease with its connection, and it is not
    /// yet known to be lost.
    fn is_stale(&self) -> bool {
        lock(&self.handle)
            .as_ref()
            .is_some_and(|handle| !handle.is_live())
    }

    /// Whether this lease's next attempt is due at `now`.
    fn due(&self, now: tokio::time::Instant) -> bool {
        lock(&self.next_attempt).is_none_or(|at| at <= now)
    }

    /// Defers this lease's next attempt to `at`.
    fn retry_at(&self, at: tokio::time::Instant) {
        *lock(&self.next_attempt) = Some(at);
    }

    /// Clears the retry state once the lease is re-acquired, so a later loss
    /// tries it at once and with every attempt.
    fn settle_attempts(&self) {
        self.attempts.store(0, Ordering::Relaxed);
        *lock(&self.next_attempt) = None;
    }

    /// Opens the key again and keeps the new lease if it pins the very file
    /// the delegate was handed; otherwise releases it and says why not.
    async fn reopen(&self, keeper: &LeaseKeeper) -> Result<(), Reopen> {
        let handle = match keeper
            .client
            .open_for_read(&self.key, &self.provider, &self.extension)
            .await
        {
            Ok(ReadOpen::Opened(handle)) => handle,
            Ok(ReadOpen::NotCached) => {
                return Err(Reopen::Lost("the entry is no longer cached".to_string()));
            }
            // Another client is writing the key: it may finish, so try again.
            Ok(ReadOpen::PendingWrite) => {
                return Err(Reopen::Retry(
                    "the entry is being written again".to_string(),
                ));
            }
            // The connection dropped or the request timed out: the next
            // attempt may find the hub answering.
            Err(error) if error.is_unavailable() => return Err(Reopen::Retry(error.to_string())),
            Err(error) => return Err(Reopen::Lost(error.to_string())),
        };
        if let Err(why) = self.same_file(keeper, handle.path()).await {
            let _ = handle.close().await;
            return Err(Reopen::Lost(why));
        }
        // The handle it replaces belongs to the lost connection, so dropping
        // it releases nothing.
        *lock(&self.handle) = Some(handle);
        tracing::debug!("hub_cache re-acquired a held delegate's lease after a hub reconnect");
        Ok(())
    }

    /// Whether `path`, where the reopened entry lives, is still the file the
    /// delegate was handed, with the same bytes. The stat and the digest
    /// proof run under the deadlines a serve uses, so a stalled mount loses
    /// the lease rather than holding up the keeper, and a digest already
    /// proven for this very file state is not hashed again.
    async fn same_file(&self, keeper: &LeaseKeeper, path: &Path) -> Result<(), String> {
        if path != self.path {
            return Err("the entry now lives at another path".to_string());
        }
        let deadline = keeper.client.config().timeout;
        let meta = keeper
            .fs
            .run_waiting(deadline, tokio::fs::metadata(path.to_path_buf()))
            .await
            .map_err(|error| format!("the entry's file cannot be read: {error}"))?;
        let now = Fingerprint::collect(&keeper.fs, deadline, SlotWait::Queue, path, &meta).await;
        if now.identity.is_none() || self.fingerprint.identity.is_none() {
            return Err("the entry's file identity cannot be read".to_string());
        }
        if now != self.fingerprint {
            return Err("the entry's file was replaced or rewritten".to_string());
        }
        if let Some(expected) = &self.digest
            && !keeper.proven.contains(path, &meta, expected)
        {
            let hash = keeper
                .fs
                .run_unlatched_waiting(
                    scaled_deadline(deadline, meta.len()),
                    file_md5(path.to_path_buf()),
                )
                .await
                .map_err(|error| format!("the entry's file cannot be hashed: {error}"))?;
            if hash[..] != expected[..] {
                return Err("the entry's file no longer carries its digest".to_string());
            }
            keeper.proven.record(path, &meta, expected);
        }
        Ok(())
    }

    /// Records that the lease is lost for good: the hub may now evict the
    /// file while the delegate is held. Once per lease.
    fn lose(&self, why: &str) {
        if lock(&self.handle).take().is_none() {
            return;
        }
        // No URL or key: the same policy as every other hub_cache log line.
        tracing::warn!(
            reason = why,
            "hub_cache could not re-acquire a held delegate's lease after a hub \
             reconnect; the hub may now evict its file while the delegate is held"
        );
        metrics::record_lease_lost();
    }
}

/// What tells two versions of an entry's file apart without reading it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    len: u64,
    modified: Option<SystemTime>,
    /// `None` where the identity cannot be read, which refuses any
    /// re-acquisition: length and mtime alone cannot tell a replacement apart.
    identity: Option<(u64, u64)>,
}

/// How a fingerprint's filesystem work meets a full slot table.
#[derive(Clone, Copy)]
pub(crate) enum SlotWait<'a> {
    /// A serve: fail at once, as every serve-path operation does, and stop
    /// waiting when the caller's token fires.
    // Read only where the identity takes I/O of its own (Windows).
    FailFast(
        #[cfg_attr(not(windows), allow(dead_code))] Option<&'a ovstorage_plugin::CancellationToken>,
    ),
    /// Re-acquisition in the background: wait up to the deadline for a slot.
    Queue,
}

impl Fingerprint {
    /// The fingerprint of the file at `path`, whose metadata is `meta`.
    ///
    /// Where reading the identity needs I/O of its own (Windows opens the
    /// file), that runs on a blocking worker through `fs`, under `deadline`
    /// and as `wait` says, as every other hub-cache filesystem operation
    /// does; one that stalls or fails leaves the identity unknown, which
    /// refuses any later re-acquisition of the lease.
    pub(crate) async fn collect(
        fs: &FsHealth,
        deadline: std::time::Duration,
        wait: SlotWait<'_>,
        path: &Path,
        meta: &std::fs::Metadata,
    ) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            identity: file_identity(fs, deadline, wait, path, meta).await,
        }
    }
}

/// The device and inode of the file `meta` describes: no I/O needed.
#[cfg(unix)]
async fn file_identity(
    _fs: &FsHealth,
    _deadline: std::time::Duration,
    _wait: SlotWait<'_>,
    _path: &Path,
    meta: &std::fs::Metadata,
) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    Some((meta.dev(), meta.ino()))
}

/// The volume serial number and file index of the file at `path`, read on a
/// blocking worker through `fs`.
#[cfg(windows)]
async fn file_identity(
    fs: &FsHealth,
    deadline: std::time::Duration,
    wait: SlotWait<'_>,
    path: &Path,
    _meta: &std::fs::Metadata,
) -> Option<(u64, u64)> {
    let path = path.to_path_buf();
    let op = async move {
        tokio::task::spawn_blocking(move || Ok(windows_file_identity(&path)))
            .await
            .map_err(std::io::Error::other)?
    };
    match wait {
        SlotWait::FailFast(cancel) => fs.run(deadline, cancel, op).await,
        SlotWait::Queue => fs.run_waiting(deadline, op).await,
    }
    .ok()
    .flatten()
}

/// The volume serial number and file index of the file at `path`. `std`
/// does not expose them on stable, so this opens the file and asks Windows.
/// Blocking: [`file_identity`] runs it off the async workers.
#[cfg(windows)]
fn windows_file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let file = std::fs::File::open(path).ok()?;
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of a
    // plain-data struct, which the call below overwrites.
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` stays open for the call, so its handle is valid, and
    // `information` is a live, writable struct of the type the call fills.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
    (ok != 0).then(|| {
        (
            u64::from(information.dwVolumeSerialNumber),
            (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
        )
    })
}

/// No portable identity elsewhere: re-acquisition is refused there.
#[cfg(not(any(unix, windows)))]
async fn file_identity(
    _fs: &FsHealth,
    _deadline: std::time::Duration,
    _wait: SlotWait<'_>,
    _path: &Path,
    _meta: &std::fs::Metadata,
) -> Option<(u64, u64)> {
    None
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file put in an entry's place with the same length and modification
    /// time is still told apart, by its identity, on every platform that has
    /// one: re-acquiring on length and mtime alone could pin different bytes.
    #[tokio::test]
    async fn a_replacement_with_the_same_length_and_mtime_is_told_apart() {
        let fs = FsHealth::new();
        let deadline = std::time::Duration::from_secs(5);
        let fingerprint = |path: PathBuf| {
            let fs = &fs;
            async move {
                let meta = std::fs::metadata(&path).unwrap();
                Fingerprint::collect(fs, deadline, SlotWait::FailFast(None), &path, &meta).await
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry.usd");
        std::fs::write(&entry, b"the served bytes").unwrap();
        let served = fingerprint(entry.clone()).await;
        assert!(
            served.identity.is_some(),
            "this platform has a file identity"
        );

        let other = dir.path().join("other.usd");
        std::fs::write(&other, b"other bytes, too").unwrap();
        let file = std::fs::File::options().write(true).open(&other).unwrap();
        file.set_modified(served.modified.unwrap()).unwrap();
        drop(file);
        std::fs::rename(&other, &entry).unwrap();

        let replaced = fingerprint(entry.clone()).await;
        assert_eq!(
            (replaced.len, replaced.modified),
            (served.len, served.modified),
            "setup: length and mtime match"
        );
        assert_ne!(replaced, served);
        assert_eq!(
            fingerprint(entry.clone()).await,
            replaced,
            "the same file fingerprints the same"
        );
    }

    /// On Windows the identity takes an open of its own, which runs through
    /// the stall latch like any hub-cache filesystem operation: a stalled
    /// mount leaves it unknown rather than blocking the serve that asked.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_stalled_filesystem_leaves_the_identity_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let entry = dir.path().join("entry.usd");
        std::fs::write(&entry, b"the served bytes").unwrap();
        let meta = std::fs::metadata(&entry).unwrap();
        let fs = FsHealth::new();
        let deadline = std::time::Duration::from_secs(5);
        let healthy =
            Fingerprint::collect(&fs, deadline, SlotWait::FailFast(None), &entry, &meta).await;
        assert!(healthy.identity.is_some());

        fs.note_stall();
        let stalled =
            Fingerprint::collect(&fs, deadline, SlotWait::FailFast(None), &entry, &meta).await;
        assert_eq!(stalled.identity, None);
    }

    /// The watcher ends once its keeper is gone, though the client lives on
    /// and no connection is lost.
    #[tokio::test]
    async fn the_watcher_ends_when_its_keeper_drops() {
        let client = HubCacheClient::new(ovstorage_hub_client::HubClientConfig {
            endpoint: "127.0.0.1:9".to_string(),
            ..ovstorage_hub_client::HubClientConfig::default()
        });
        let keeper = LeaseKeeper::new(
            client.clone(),
            Arc::new(FsHealth::new()),
            Arc::new(DigestProofs::default()),
        );
        let recheck = Arc::clone(&keeper.recheck);
        keeper.watch();
        assert_eq!(Arc::strong_count(&recheck), 3, "the watcher holds one");

        drop(keeper);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while Arc::strong_count(&recheck) > 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the watcher outlived its keeper"
            );
            tokio::task::yield_now().await;
        }
        drop(client);
    }
}
