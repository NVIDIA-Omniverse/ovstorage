// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The test seams themselves: each fires where its doc says, and is inert
//! once uninstalled, so a race test that relies on one fails for its own
//! reason rather than because the seam never ran.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

fn open(root: &Path) -> Cache {
    Cache::open(CacheConfig {
        cache_root: root.join("cache"),
    })
    .unwrap()
}

#[test]
fn compare_faults_preserve_rows_and_report_exact_remove_outcomes() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let key = "availability";
    cache.put(key, b"v1").unwrap();
    let stages = Arc::new(AtomicUsize::new(0));
    let observed_stages = Arc::clone(&stages);
    cache.set_compare_and_put_seam(Arc::new(move |target, phase| {
        if target == key && phase == CompareAndPutPhase::Observed {
            observed_stages.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let faults = Arc::new(Mutex::new(Vec::new()));
    let consulted_faults = Arc::clone(&faults);
    cache.set_compare_and_put_fault(Arc::new(move |target, point| {
        consulted_faults
            .lock()
            .unwrap()
            .push((target.to_string(), point));
        if target != key {
            return Ok(());
        }
        match point {
            CompareAndPutFaultPoint::Stage => {
                assert_eq!(stages.load(Ordering::SeqCst), 1, "Observed runs first");
                Err(Error::new(ErrorCode::ResourceExhausted, "staging fault"))
            }
            CompareAndPutFaultPoint::Remove => {
                Err(Error::new(ErrorCode::PermissionDenied, "removal fault"))
            }
        }
    }));
    let removals = Arc::new(Mutex::new(Vec::new()));
    let observed_removals = Arc::clone(&removals);
    cache.set_compare_and_remove_seam(Arc::new(move |target, result| {
        observed_removals.lock().unwrap().push((
            target.to_string(),
            result.as_ref().copied().map_err(|error| error.code()),
        ));
    }));

    // An advisory refusal does not stage and must not consult the fault.
    assert!(
        !cache
            .compare_and_put(key, Some(b"other"), Some(b"v2"))
            .unwrap()
    );
    assert!(faults.lock().unwrap().is_empty());
    assert_eq!(
        cache
            .compare_and_put(key, Some(b"v1"), Some(b"v2"))
            .unwrap_err()
            .code(),
        ErrorCode::ResourceExhausted
    );
    assert_eq!(cache.get(key).unwrap(), Some(b"v1".to_vec()));
    assert_eq!(cache.status().unwrap().staging_files, 0);
    assert_eq!(
        cache
            .compare_and_put(key, Some(b"v1"), None)
            .unwrap_err()
            .code(),
        ErrorCode::PermissionDenied
    );
    assert_eq!(cache.get(key).unwrap(), Some(b"v1".to_vec()));
    assert_eq!(
        *faults.lock().unwrap(),
        vec![
            (key.to_string(), CompareAndPutFaultPoint::Stage),
            (key.to_string(), CompareAndPutFaultPoint::Remove),
        ]
    );

    // Fault storage belongs to one handle, even over the same root.
    let sibling = open(temp.path());
    assert!(
        sibling
            .compare_and_put(key, Some(b"v1"), Some(b"v2"))
            .unwrap()
    );
    drop(sibling);
    cache.set_compare_and_put_fault(Arc::new(|_, _| Ok(())));
    assert!(!cache.compare_and_put(key, Some(b"v1"), None).unwrap());
    assert!(cache.compare_and_put(key, Some(b"v2"), None).unwrap());
    assert_eq!(cache.get(key).unwrap(), None);
    assert_eq!(
        *removals.lock().unwrap(),
        vec![
            (key.to_string(), Err(ErrorCode::PermissionDenied)),
            (key.to_string(), Ok(false)),
            (key.to_string(), Ok(true)),
        ]
    );
    cache.set_compare_and_remove_seam(Arc::new(|_, _| {}));
    assert!(cache.compare_and_put(key, None, Some(b"v3")).unwrap());
    assert!(cache.compare_and_put(key, Some(b"v3"), None).unwrap());
    assert_eq!(removals.lock().unwrap().len(), 3, "observer is disabled");
}

#[test]
fn a_refused_cas_unlink_fails_until_its_guard_drops() {
    let temp = tempfile::tempdir().unwrap();
    let blob = temp.path().join("blob");
    fs::write(&blob, b"bytes").unwrap();

    let refused = refuse_cas_unlink(&blob);
    let error = remove_cas_file(&blob, crate::fs_retry::SHARING_RETRY_BUDGET)
        .expect_err("a refused unlink must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(blob.exists(), "a refused unlink must leave the file");

    drop(refused);
    remove_cas_file(&blob, crate::fs_retry::SHARING_RETRY_BUDGET)
        .expect("the unlink must succeed once the guard drops");
    assert!(!blob.exists());
}

#[test]
fn a_refused_cas_replace_fails_until_its_guard_drops() {
    let temp = tempfile::tempdir().unwrap();
    let staged = temp.path().join("blob.0.pub");
    let blob = temp.path().join("blob");
    fs::write(&staged, b"new bytes").unwrap();
    fs::write(&blob, b"old").unwrap();

    let refused = refuse_cas_replace(&blob);
    let error = replace_cas_file(&staged, &blob, true).expect_err("a refused replace must fail");
    assert_eq!(error.error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read(&blob).unwrap(),
        b"old",
        "a refused replace must leave the file"
    );

    drop(refused);
    let renames = cas_replace_renames();
    replace_cas_file(&staged, &blob, true).expect("the replace must succeed once the guard drops");
    assert_eq!(
        cas_replace_renames() - renames,
        1,
        "a replace renames once, and the counter the Windows hold test relies on sees it"
    );
    assert_eq!(fs::read(&blob).unwrap(), b"new bytes");
    assert!(staged.exists(), "the replace keeps the staged name");
    assert!(
        same_file::is_same_file(&staged, &blob).unwrap(),
        "the staged name and the CAS path name one file, as after a fresh link"
    );
}

#[test]
fn the_recovery_decision_seam_fires_once_per_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let fired = Arc::new(AtomicUsize::new(0));
    let seam_fired = Arc::clone(&fired);
    cache.set_recovery_decision_seam(Arc::new(move |_| {
        seam_fired.fetch_add(1, Ordering::SeqCst);
    }));

    let recovered = cache.recover_as_first_open();
    assert_seam_fired_times(
        fired.load(Ordering::SeqCst),
        1,
        "recovery decision",
        "recover_as_first_open",
        &recovered,
    );
    recovered.unwrap();
    let recovered = cache.recover();
    assert_seam_fired_times(
        fired.load(Ordering::SeqCst),
        2,
        "recovery decision",
        "recover",
        &recovered,
    );
    recovered.unwrap();
}

#[test]
fn the_lease_release_fault_is_consulted_with_the_released_key() {
    let temp = tempfile::tempdir().unwrap();
    let cache = open(temp.path());
    let entry = cache.put("file://a", b"leased bytes").unwrap();
    let lease = cache.lease(&entry.cas_key).unwrap().expect("lease");
    let consulted: Arc<Mutex<Vec<String>>> = Arc::default();
    let seam_consulted = Arc::clone(&consulted);
    // Installed after the mint: leases already out must see it too.
    cache.set_lease_release_fault(Arc::new(move |key| {
        seam_consulted.lock().unwrap().push(key.to_string());
        false
    }));

    drop(lease);
    assert_eq!(*consulted.lock().unwrap(), vec![entry.cas_key]);
}

#[test]
fn the_migration_seam_fires_with_the_old_version_for_its_database_only() {
    let temp = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let db = CacheConfig::new(temp.path().join("cache"))
        .state_dir()
        .join("index.sqlite");
    let seen: Arc<Mutex<Vec<i64>>> = Arc::default();
    let seam_seen = Arc::clone(&seen);
    let guard = crate::migrations::on_migration(&db, move |version| {
        seam_seen.lock().unwrap().push(version);
    });

    drop(open(temp.path()));
    drop(open(other.path()));
    drop(open(temp.path()));
    drop(guard);

    // A fresh database starts at version 0 and is migrated once; the reopen
    // finds it current, and the other database is not this seam's.
    assert_eq!(*seen.lock().unwrap(), vec![0]);
}
