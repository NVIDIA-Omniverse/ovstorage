// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A sibling's staging sweep while an open sets up its instance staging dir.
//!
//! Open creates `<cache_root>/ovcache-1/staging/<owner>-<seq>/` and then its `.owner`
//! sentinel, whose flock marks the dir live. A sibling's sweep reaps an
//! instance dir whose `.owner` it can lock, or, for a dir without one, whose
//! lease owner's sentinel it finds missing or can lock. If `.owner` is visible
//! before it is locked, or the dir exists before the owner's sentinel is held,
//! a sweep in that window reaps a live instance's staging dir out from under
//! it. The owner lock must be held before it is visible, and the lease
//! owner's sentinel must be held before the dir exists.
//!
//! The seam fires once the owner lock is held and before it is published, so
//! besides the sweep's verdict the test records what a fresh descriptor finds
//! at both of the lock's names there. `.owner` must be absent and
//! `.owner.pending` held: open takes the lock under the name a sweep only
//! consults for a dir with no `.owner`, and renames it into place afterwards.
//! The verdict alone would accept an open that creates and locks `.owner` in
//! place with the seam after the lock, which reopens the window between the
//! create and the lock.

use super::*;

/// A pid other than this process's, so the sweep takes the cross-process path.
/// Only a v2 run's dir is judged by pid; the dir here is named after its lease
/// owner, so both verdicts must come from that owner's sentinel.
const SIBLING_PID: i64 = 99_996;

/// What a fresh descriptor finds at one name of the owner lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerLockProbe {
    Absent,
    /// Present, and a fresh descriptor took its lock: nothing holds it.
    Free,
    /// Present, and another open file description holds its lock.
    Held,
    /// Present but not openable for the probe.
    Unreadable(std::io::ErrorKind),
}

/// Probe `path` from a fresh descriptor, as a sweep does. flock conflicts
/// across open file descriptions even within one process, so the lock the
/// opening cache holds reads as [`OwnerLockProbe::Held`]. A lock the probe
/// takes is released before it returns (see [`lock_is_held`]).
fn probe_owner_lock(path: &Path) -> OwnerLockProbe {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) if !lock_is_held(&file) => OwnerLockProbe::Free,
        Ok(_) => OwnerLockProbe::Held,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => OwnerLockProbe::Absent,
        Err(error) => OwnerLockProbe::Unreadable(error.kind()),
    }
}

/// Records what a sibling's sweep found and concluded about the dir under
/// construction.
#[derive(Debug)]
struct SweepVerdict {
    dir: PathBuf,
    owner: OwnerLockProbe,
    owner_pending: OwnerLockProbe,
    orphan_to_this_process: bool,
    orphan_to_another_process: bool,
}

#[test]
fn a_sibling_sweep_during_open_spares_the_new_instance_staging_dir() {
    assert_ne!(
        SIBLING_PID,
        i64::from(std::process::id()),
        "setup: SIBLING_PID is this process's pid, so the cross-process verdict \
         would take the same-pid skip; pick another"
    );
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let staging_parent = config.store_dir().join("staging");
    let processes_root = config.state_dir().join("processes");

    let verdict: Arc<Mutex<Option<SweepVerdict>>> = Arc::default();
    let seam_verdict = Arc::clone(&verdict);
    let seam_parent = staging_parent;
    let seam_processes = processes_root;
    *STAGING_OWNER_SEAM.lock().unwrap() = Some(Arc::new(move |dir| {
        let Ok(mut slot) = seam_verdict.lock() else {
            return;
        };
        if !dir.starts_with(&seam_parent) || slot.is_some() {
            return;
        }
        // Where the lock is when the seam fires, probed before anything below
        // can reap the dir.
        let owner = probe_owner_lock(&dir.join(INSTANCE_OWNER_LOCK));
        let owner_pending = probe_owner_lock(&dir.join(INSTANCE_OWNER_LOCK_PENDING));
        // What `settle_crashed_staging` decides, as a sibling cache in this
        // process and as one in another process; then act on it as it would.
        let this_pid = i64::from(std::process::id());
        let orphan_to_this_process = instance_dir_is_orphan(dir, &seam_processes, this_pid);
        let orphan_to_another_process = instance_dir_is_orphan(dir, &seam_processes, SIBLING_PID);
        if orphan_to_this_process || orphan_to_another_process {
            let _ = fs::remove_dir_all(dir);
        }
        *slot = Some(SweepVerdict {
            dir: dir.to_path_buf(),
            owner,
            owner_pending,
            orphan_to_this_process,
            orphan_to_another_process,
        });
    }));
    let opened = Cache::open(config);
    *STAGING_OWNER_SEAM.lock().unwrap() = None;
    // The verdict is checked before the open's result: a reap in the window
    // makes the open fail on its rename, with an error that says nothing about
    // why the dir is gone.
    let verdict = seam_fired(
        verdict.lock().unwrap().take(),
        "staging owner",
        "Cache::open",
        &opened.as_ref().err(),
    );

    assert_eq!(
        verdict.owner,
        OwnerLockProbe::Absent,
        "the new instance dir {}'s `.owner` was already visible once its owner \
         lock was held ({verdict:?}); open must lock the file under \
         `.owner.pending` and only then rename it to `.owner`, or a sweep \
         between the create and the lock reaps the live dir",
        verdict.dir.display()
    );
    assert_eq!(
        verdict.owner_pending,
        OwnerLockProbe::Held,
        "the new instance dir {}'s `.owner.pending` was not held when the seam \
         fired ({verdict:?}); open must hold the owner lock before it publishes \
         the file as `.owner`",
        verdict.dir.display()
    );
    assert!(
        !verdict.orphan_to_this_process,
        "a sibling cache's staging sweep in this process judged the new instance \
         dir {} an orphan: its `.owner` was visible before it was locked",
        verdict.dir.display()
    );
    assert!(
        !verdict.orphan_to_another_process,
        "a sibling process's staging sweep judged the new instance dir {} an \
         orphan: neither a locked `.owner` nor its lease owner's held sentinel marked it live",
        verdict.dir.display()
    );
    assert!(
        verdict.dir.exists(),
        "the live instance's staging dir was reaped during open"
    );
    let cache = opened.unwrap_or_else(|error| {
        panic!(
            "open failed after the sweep spared its staging dir {}: {error:?}",
            verdict.dir.display()
        )
    });
    let owner = OpenOptions::new()
        .read(true)
        .write(true)
        .open(verdict.dir.join(INSTANCE_OWNER_LOCK))
        .unwrap_or_else(|error| {
            panic!(
                "the open cache's staging dir {} has no `.owner` ({error}); open \
                 must publish its owner lock by renaming `.owner.pending` into place",
                verdict.dir.display()
            )
        });
    assert!(
        owner.try_lock_exclusive().is_err(),
        "the open cache must hold its staging dir's `.owner`"
    );
    drop(owner);
    assert!(
        !verdict.dir.join(INSTANCE_OWNER_LOCK_PENDING).exists(),
        "`.owner.pending` must be gone once open has renamed it to `.owner`"
    );
    cache
        .put("file://t", b"staged after open")
        .expect("a put stages through the instance dir");
}
