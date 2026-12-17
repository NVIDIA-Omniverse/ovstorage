// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recovery's dead-sentinel probe against a path that changed hands.
//!
//! Recovery opens a sentinel under `processes/` and then probes its lock.
//! Between the two, another recovery can reap the same sentinel (unlink it),
//! and a process can create and lock a fresh file at the path. No owner ever
//! does that: an owner's id is its own, and it publishes its sentinel already
//! locked. A v2 process does, though: one that took over a dead process's pid
//! creates `<pid>.lock` afresh. The probe then wins the lock on the orphaned
//! file it opened, judges the process dead, and unlinks the path: the live
//! process's sentinel. A lock on a sentinel only speaks for the path while the
//! path still names the file that was locked.

use super::*;

/// The pid of the v2 process whose sentinel changes hands.
const V2_PID: u32 = 99_997;

#[test]
fn recovery_does_not_reap_a_sentinel_a_v2_process_took_over_after_another_reap() {
    let temp = tempfile::tempdir().unwrap();
    let state_dir = CacheConfig::new(temp.path().join("cache")).state_dir();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.path().join("cache"),
    })
    .unwrap();
    let sentinel = state_dir.join("processes").join(format!("{V2_PID}.lock"));
    // What a crashed v2 process left: on disk, free.
    fs::write(&sentinel, b"").unwrap();

    let taken_over: Arc<Mutex<Option<File>>> = Arc::default();
    let seam_slot = Arc::clone(&taken_over);
    let seam_sentinel = sentinel.clone();
    cache.set_recovery_probe_seam(Arc::new(move |path| {
        let Ok(mut slot) = seam_slot.lock() else {
            return;
        };
        if path != seam_sentinel || slot.is_some() {
            return;
        }
        // Another recovery reaps the free sentinel first, in protocol order:
        // lock, unlink, unlock.
        if let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
            && file.lock_exclusive().is_ok()
        {
            let _ = fs::remove_file(path);
            let _ = FileExt::unlock(&file);
        }
        // Then a v2 process that took over the pid creates and locks a fresh
        // file at the path. Nothing holds a lock it needs, so this does not
        // block.
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            && file.lock_exclusive().is_ok()
        {
            *slot = Some(file);
        }
    }));

    // Precondition: the probe seam must fire and the v2 process must take the
    // path over; the slot holds the v2 process's lock only once both happen.
    let recovered = cache.recover();
    let v2_lock = seam_fired(
        taken_over.lock().unwrap().take(),
        "sentinel probe",
        "recover",
        &recovered,
    );
    recovered.unwrap();

    assert!(
        sentinel.exists(),
        "#776: recovery unlinked {} after another recovery reaped it and a v2 \
         process locked a fresh file there; the probe locked the orphaned file it \
         had opened and took that for the path",
        sentinel.display()
    );
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sentinel)
        .unwrap();
    assert!(
        probe.try_lock_exclusive().is_err(),
        "the v2 process must still hold the file the sentinel path names"
    );
    drop(probe);
    drop(v2_lock);
}
