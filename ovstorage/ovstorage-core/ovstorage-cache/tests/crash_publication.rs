// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A real crash between a publication's link and its COMMIT, and recovery
//! settling what it leaves.
//!
//! A publication links its blob into the CAS inside the transaction that
//! writes its rows, so the one way left to strand a blob with no row is a crash
//! between that link and the COMMIT. For that span the staged blob is named
//! `<cas_key>.<n>.pub` in the run's instance staging dir, so the dead run's dir
//! records the blob. Here a child process publishes and is killed at the
//! pre-commit seam, and recovery, in a live sibling and in the open after a
//! restart, rechecks the marked blob under the write lock and unlinks it.
//! Two more children die after replacing a wrong-size file at the CAS path
//! rather than linking a fresh one: the replace leaves the marker naming the
//! file there, as a link does, so the open after the crash keeps it while
//! rows track the key and unlinks it while none do.
//!
//! These tests spawn this test binary as the crash child. A fork briefly holds
//! copies of every descriptor the parent has open, including other tests'
//! flocked files, so they live in a binary of their own rather than among the
//! unit tests, whose lock assertions a concurrent fork could upset. They need
//! the `test-seams` feature for the pre-commit hook; `cargo test --workspace`
//! enables it, and `cargo test -p ovstorage-cache --features test-seams` runs
//! them alone.

#![cfg(feature = "test-seams")]

mod crash_child;

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fs2::FileExt;
use ovstorage_cache::{Cache, CacheConfig, CacheOptions};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

/// Bound on the crash child exiting. It starts this test binary afresh and
/// opens a cache before it publishes, which a loaded machine can make slow.
const CHILD_WAIT: Duration = Duration::from_secs(60);

/// Bound on the OS releasing a dead child's locks. Unix drops a flock as the
/// process dies; Windows releases LockFileEx locks "in a timely manner", not
/// necessarily before a wait on the process returns.
const LOCK_RELEASE_WAIT: Duration = Duration::from_secs(5);

/// Environment variable that turns [`crash_child_publishes_and_waits_before_commit`]
/// from a no-op into the crash child, and the role it must name.
const CHILD_ROLE: &str = "OVSTORAGE_CACHE_TEST_CRASH_CHILD";
const CHILD_PUBLISH_THEN_WAIT: &str = "publish-then-wait";
/// The root and body the crash child publishes with.
const CHILD_CACHE_ROOT: &str = "OVSTORAGE_CACHE_TEST_CRASH_CACHE_ROOT";
const CHILD_BODY: &str = "OVSTORAGE_CACHE_TEST_CRASH_BODY";
/// The target the crash child publishes under.
const CHILD_TARGET: &str = "file://published-by-a-crashed-run";

fn config(temp: &tempfile::TempDir) -> CacheConfig {
    CacheConfig {
        cache_root: temp.path().join("cache"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Where the cache keeps `cas_key`'s blob: `sha256/<first two>/<rest>`.
fn cas_path(store_dir: &Path, cas_key: &str) -> PathBuf {
    store_dir
        .join("sha256")
        .join(&cas_key[..2])
        .join(&cas_key[2..])
}

/// Every instance staging dir under `cache_root`, sorted.
fn staging_dirs(cache_root: &Path) -> Vec<PathBuf> {
    let store_dir = CacheConfig::new(cache_root).store_dir();
    let mut dirs: Vec<PathBuf> = fs::read_dir(store_dir.join("staging"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.path())
        .collect();
    dirs.sort();
    dirs
}

/// Whether an `entries` row and a `cache_entries` row name `cas_key`.
fn rows_naming(state_dir: &Path, cas_key: &str) -> (bool, bool) {
    let conn = Connection::open(state_dir.join("index.sqlite")).unwrap();
    let named = |table: &str| -> bool {
        conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE cas_key = ?1)"),
            params![cas_key],
            |row| row.get(0),
        )
        .unwrap()
    };
    (named("entries"), named("cache_entries"))
}

/// Every lock file a cache over `config` holds while it is open: the process
/// sentinels under `processes/` and each instance staging dir's `.owner`.
/// Either directory may not exist yet.
fn lock_files(config: &CacheConfig) -> Vec<PathBuf> {
    let entries = |dir: PathBuf| {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().path())
    };
    entries(config.state_dir().join("processes"))
        .filter(|path| path.extension().is_some_and(|ext| ext == "lock"))
        .chain(
            entries(config.store_dir().join("staging"))
                .map(|dir| dir.join(".owner"))
                .filter(|owner| owner.is_file()),
        )
        .collect()
}

/// The lock files of [`lock_files`] that a live holder has locked. Each probe
/// that takes a lock releases it explicitly before its handle closes: on
/// Windows the close alone may leave the lock in place for a while, long
/// enough for the recovery under test to judge the file held.
fn held_locks(config: &CacheConfig) -> Vec<PathBuf> {
    lock_files(config)
        .into_iter()
        .filter(|path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .is_ok_and(|probe| match probe.try_lock_exclusive() {
                    Ok(()) => {
                        let _ = FileExt::unlock(&probe);
                        false
                    }
                    Err(_) => true,
                })
        })
        .collect()
}

/// Wait until the only locks still held are the ones in `live`: a dead
/// child's are gone once the OS has released them.
fn await_dead_locks_released(config: &CacheConfig, live: &[PathBuf]) {
    let deadline = Instant::now() + LOCK_RELEASE_WAIT;
    loop {
        let held = held_locks(config);
        if held.iter().all(|path| live.contains(path)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "precondition: the crash child's locks are still held \
             {LOCK_RELEASE_WAIT:?} after it died: {held:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The crash child's half of the tests here; a no-op unless
/// [`crash_publisher_between_link_and_commit`] started this binary for it.
///
/// It opens a cache over the roots it is given and publishes the body under
/// [`CHILD_TARGET`], waiting for the parent to kill it at the pre-commit seam:
/// the blob is linked into the CAS, its marker is in place, and its rows are
/// written but not committed. The termination is a real crash. No drop runs,
/// the kernel releases the process's flocks, and SQLite discards the open
/// transaction.
#[test]
fn crash_child_publishes_and_waits_before_commit() {
    let Some(role) = std::env::var_os(CHILD_ROLE) else {
        return;
    };
    assert_eq!(role, CHILD_PUBLISH_THEN_WAIT, "unknown crash child role");
    let path = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| panic!("crash child: {name} is not set"))
    };
    let config = CacheConfig {
        cache_root: path(CHILD_CACHE_ROOT),
    };
    let body = std::env::var(CHILD_BODY).expect("crash child: body");
    crash_child::init();
    let cache = Cache::open(config).expect("crash child: open");
    crash_child::stage("cache open");
    let cas_key = sha256_hex(body.as_bytes());
    cache.set_publish_commit_seam(Arc::new(move |key| {
        if key == cas_key {
            crash_child::crash_at(PRE_COMMIT_SEAM);
        }
    }));
    crash_child::stage("publishing");
    let returned = cache.put(CHILD_TARGET, body.as_bytes());
    panic!("crash child: the pre-commit publish seam never fired; put returned {returned:?}");
}

/// The point [`crash_child_publishes_and_waits_before_commit`] dies at.
const PRE_COMMIT_SEAM: &str = "the pre-commit publish seam";

/// What a crashed child left: its lease owner's id and its instance staging
/// dir, which is named `<owner>-<seq>`.
struct Crashed {
    owner: String,
    staging_dir: PathBuf,
}

/// Run this test binary as the crash child over `config`, publishing `body`,
/// and return once it has died at its pre-commit seam and the OS has released
/// its locks.
fn crash_publisher_between_link_and_commit(config: &CacheConfig, body: &str) -> Crashed {
    let live = held_locks(config);
    let mut child = Command::new(std::env::current_exe().expect("this test binary's path"));
    child
        .args([
            "crash_child_publishes_and_waits_before_commit",
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_ROLE, CHILD_PUBLISH_THEN_WAIT)
        .env(CHILD_CACHE_ROOT, &config.cache_root)
        .env(CHILD_BODY, body);
    let exited = crash_child::run(child, CHILD_WAIT, PRE_COMMIT_SEAM);
    exited.assert_crashed_at(PRE_COMMIT_SEAM, || {
        let blob = cas_path(&config.store_dir(), &sha256_hex(body.as_bytes()));
        format!(
            "the blob {} at {}\n{}",
            if blob.exists() { "is" } else { "is not" },
            blob.display(),
            crash_child::listing(&config.cache_root)
        )
    });
    let pid = exited.pid;
    let report = format!(
        "--- child stdout\n{}\n--- child stderr\n{}",
        exited.stdout, exited.stderr
    );
    await_dead_locks_released(config, &live);
    // The child's dir is named after its lease owner, whose id leads with the
    // child's pid and an `_`.
    let prefix = format!("{pid}_");
    let mut dirs: Vec<PathBuf> = staging_dirs(&config.cache_root)
        .into_iter()
        .filter(|dir| {
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .collect();
    assert_eq!(
        dirs.len(),
        1,
        "the crash child must leave exactly its one staging dir: {dirs:?}\n{report}"
    );
    let staging_dir = dirs.pop().unwrap();
    let owner = staging_dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.rsplit_once('-'))
        .map(|(owner, _seq)| owner.to_owned())
        .unwrap_or_else(|| panic!("the crash child's staging dir {staging_dir:?} names its owner"));
    Crashed { owner, staging_dir }
}

/// Check that `crashed` left what a publication of `cas_key` leaves when it
/// dies between its link and its COMMIT.
fn assert_crash_residue(config: &CacheConfig, crashed: &Crashed, cas_key: &str) {
    let blob = cas_path(&config.store_dir(), cas_key);
    assert!(
        blob.exists(),
        "precondition: the crash child linked the blob before it died"
    );
    assert_eq!(
        rows_naming(&config.state_dir(), cas_key),
        (false, false),
        "precondition: the crash child's rows died with its uncommitted transaction"
    );
    let marker = fs::read_dir(&crashed.staging_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(&format!("{cas_key}.")) && name.ends_with(".pub")
                })
        })
        .unwrap_or_else(|| panic!("precondition: the dead dir holds a marker for {cas_key}"));
    assert!(
        same_file::is_same_file(&marker, &blob).unwrap_or(false),
        "precondition: the dead dir's marker {} is the very file the child linked \
         into the CAS",
        marker.display()
    );
    let owner = crashed.staging_dir.join(".owner");
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&owner)
        .unwrap();
    assert!(
        probe.try_lock_exclusive().is_ok(),
        "precondition: the kernel released the dead child's `.owner` flock"
    );
    // Released explicitly, as in `held_locks`: on Windows the close alone may
    // leave the lock in place when recovery probes it.
    let _ = FileExt::unlock(&probe);
}

#[test]
fn a_live_siblings_recovery_settles_a_publication_killed_before_commit() {
    // The one crash the in-transaction link leaves room for, made real: a
    // child process publishes and is killed at the pre-commit seam, with the
    // blob linked and its rows uncommitted. The blob then has no row, so no
    // row-walking pass (recovery's repairs, eviction, `status`) would ever
    // reach it; only the marker in the child's dead staging dir says it is
    // there. A cache that stays open in this process across the crash plays
    // a live sibling. Its `recover()` finds the child's dir dead, rechecks the
    // marked blob under the write lock and unlinks it, and then reaps the dir.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let sibling = Cache::open(config.clone()).unwrap();
    let own_dirs = staging_dirs(&config.cache_root);
    let body = "linked by a process that died before its commit";
    let cas_key = sha256_hex(body.as_bytes());

    let crashed = crash_publisher_between_link_and_commit(&config, body);
    assert_crash_residue(&config, &crashed, &cas_key);
    let outcome = sibling.recover().unwrap();

    assert_eq!(
        outcome.stranded_publications_reclaimed, 1,
        "recovery must settle the one publication the dead child had in flight"
    );
    assert!(
        !cas_path(&config.store_dir(), &cas_key).exists(),
        "the blob the dead child linked and never committed must be unlinked"
    );
    assert!(
        !crashed.staging_dir.exists(),
        "the dead child's staging dir must be reaped once its marker is settled"
    );
    let sentinel = config
        .state_dir()
        .join("processes")
        .join(format!("{}.lock", crashed.owner));
    assert!(
        !sentinel.exists(),
        "recovery must also reap the dead child's process sentinel {}",
        sentinel.display()
    );
    assert_eq!(
        staging_dirs(&config.cache_root),
        own_dirs,
        "recovery must leave the live cache's own staging dir alone"
    );
    assert_eq!(sibling.status().unwrap().entries, 0);
    assert_eq!(sibling.get(CHILD_TARGET).unwrap(), None);
}

/// Another target, published before the crash, that names the same content
/// as [`CHILD_TARGET`].
const SHARED_TARGET: &str = "file://published-before-the-crash";

/// Leave a truncated copy of `body` at its CAS path: a file the crash child's
/// publication must replace rather than adopt, since its size differs from
/// the staged copy's. With `tracked`, a cache first publishes `body` under
/// [`SHARED_TARGET`], so rows name the key, and is closed before the file is
/// truncated; otherwise no row names the file. Returns the CAS path.
fn plant_truncated_blob(config: &CacheConfig, body: &str, tracked: bool) -> PathBuf {
    let blob = cas_path(&config.store_dir(), &sha256_hex(body.as_bytes()));
    if tracked {
        let cache = Cache::open(config.clone()).unwrap();
        assert_eq!(
            cache.put(SHARED_TARGET, body.as_bytes()).unwrap().path,
            blob
        );
    } else {
        fs::create_dir_all(blob.parent().unwrap()).unwrap();
    }
    // A published blob is read-only, so a damaged file takes its place.
    // Windows refuses to remove a read-only file, so clear that first.
    if tracked {
        let mut permissions = fs::metadata(&blob).unwrap().permissions();
        #[cfg(unix)]
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
        #[cfg(not(unix))]
        permissions.set_readonly(false);
        fs::set_permissions(&blob, permissions).unwrap();
        fs::remove_file(&blob).unwrap();
    }
    fs::write(&blob, &body.as_bytes()[..body.len() / 2]).unwrap();
    blob
}

/// Check that the crash child replaced `blob`, the truncated file
/// [`plant_truncated_blob`] left, with its own staged copy of `body` before it
/// died: the file at the CAS path now holds `body` and is the very file the
/// child's marker names, exactly as a fresh link leaves it.
fn assert_replaced_before_the_crash(crashed: &Crashed, blob: &Path, body: &str) {
    assert_eq!(
        fs::read(blob).unwrap(),
        body.as_bytes(),
        "precondition: the crash child replaced the truncated file before it died"
    );
    let cas_key = sha256_hex(body.as_bytes());
    let marker = fs::read_dir(&crashed.staging_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(&format!("{cas_key}.")) && name.ends_with(".pub")
                })
        })
        .unwrap_or_else(|| panic!("precondition: the dead dir holds a marker for {cas_key}"));
    assert!(
        same_file::is_same_file(&marker, blob).unwrap_or(false),
        "precondition: the replace left the dead dir's marker {} naming the file at \
         the CAS path, as a fresh link does",
        marker.display()
    );
}

#[test]
fn reopening_after_a_crash_between_a_replace_and_its_commit_keeps_a_blob_rows_track() {
    // The child's publication meets a truncated file that another target's
    // rows name, replaces it with its own staged copy, and dies before its
    // COMMIT. Its marker is then the very file at the CAS path, as after a
    // fresh link, so settling judges it by the rows alone: they track the
    // key, so the file stays. It is the good copy, and the other target
    // resolves to it.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let body = "replaced by a run that died before its commit, and tracked";
    let cas_key = sha256_hex(body.as_bytes());
    let blob = plant_truncated_blob(&config, body, true);

    let crashed = crash_publisher_between_link_and_commit(&config, body);
    assert_replaced_before_the_crash(&crashed, &blob, body);
    assert_eq!(
        rows_naming(&config.state_dir(), &cas_key),
        (true, true),
        "precondition: the other target's rows still name the key"
    );
    let reopened = Cache::open(config.clone()).unwrap();

    assert_eq!(
        fs::read(&blob).ok().as_deref(),
        Some(body.as_bytes()),
        "the open after the crash must keep a replaced blob that rows track"
    );
    assert_eq!(
        reopened.get(SHARED_TARGET).unwrap().as_deref(),
        Some(body.as_bytes()),
        "the other target must resolve to the replacement"
    );
    assert!(
        !crashed.staging_dir.exists(),
        "the open after the crash must reap the dead run's staging dir"
    );
    assert_eq!(
        reopened.recover().unwrap().stranded_publications_reclaimed,
        0,
        "nothing is left for a later pass"
    );
    assert_eq!(reopened.get(CHILD_TARGET).unwrap(), None);
    assert_eq!(
        staging_dirs(&config.cache_root).len(),
        1,
        "only the reopened cache's own staging dir remains"
    );
}

#[test]
fn reopening_after_a_crash_between_a_replace_and_its_commit_unlinks_a_file_no_row_tracks() {
    // The same crash over a truncated file that no row names. The replace
    // made the file the child's own, and the crash left no row, so settling
    // unlinks it like any blob a dead run linked and never committed.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let body = "replaced by a run that died before its commit, untracked";
    let cas_key = sha256_hex(body.as_bytes());
    let blob = plant_truncated_blob(&config, body, false);

    let crashed = crash_publisher_between_link_and_commit(&config, body);
    assert_crash_residue(&config, &crashed, &cas_key);
    assert_replaced_before_the_crash(&crashed, &blob, body);
    let reopened = Cache::open(config.clone()).unwrap();

    assert!(
        !blob.exists(),
        "the open after the crash must unlink a replacement no row tracks"
    );
    assert!(
        !crashed.staging_dir.exists(),
        "the open after the crash must reap the dead run's staging dir"
    );
    assert_eq!(
        reopened.recover().unwrap().stranded_publications_reclaimed,
        0,
        "nothing is left for a later pass"
    );
    assert_eq!(reopened.get(CHILD_TARGET).unwrap(), None);
    assert_eq!(
        staging_dirs(&config.cache_root).len(),
        1,
        "only the reopened cache's own staging dir remains"
    );
}

#[test]
fn reopening_after_a_crash_before_commit_settles_the_publication() {
    // The restart: nothing over these roots outlives the crash, so the next
    // open's recovery is what must settle the dead run's publication, before
    // the cache is handed out. It leaves nothing for a later pass.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let body = "linked by a run that died before its commit, then restarted";
    let cas_key = sha256_hex(body.as_bytes());

    let crashed = crash_publisher_between_link_and_commit(&config, body);
    assert_crash_residue(&config, &crashed, &cas_key);
    let reopened = Cache::open(config.clone()).unwrap();

    assert!(
        !cas_path(&config.store_dir(), &cas_key).exists(),
        "the open after the crash must unlink the blob the dead run never committed"
    );
    assert!(
        !crashed.staging_dir.exists(),
        "the open after the crash must reap the dead run's staging dir"
    );
    assert_eq!(
        reopened.recover().unwrap().stranded_publications_reclaimed,
        0,
        "open already settled the dead run's publication; nothing is left for a \
         later pass"
    );
    assert_eq!(reopened.get(CHILD_TARGET).unwrap(), None);
    assert_eq!(
        staging_dirs(&config.cache_root).len(),
        1,
        "only the reopened cache's own staging dir remains"
    );
}

#[test]
fn recovery_settles_a_crashed_publisher_while_sibling_caches_stay_open() {
    // Every process that opens a cache root shares its one index, so a crash
    // in one is settled with the others still open: an inspection handle's
    // dry run counts the stranded publication and its recovery unlinks it,
    // and the siblings' own staging dirs are left alone.
    let temp = tempfile::tempdir().unwrap();
    let config = config(&temp);
    let siblings: Vec<_> = (0..2)
        .map(|_| Cache::open(config.clone()).unwrap())
        .collect();
    let sibling_dirs = staging_dirs(&config.cache_root);
    let body = "crashed publisher beside open siblings";
    let cas_key = sha256_hex(body.as_bytes());
    let crashed = crash_publisher_between_link_and_commit(&config, body);
    assert_crash_residue(&config, &crashed, &cas_key);

    let recovered = Cache::open_for_inspection(config.clone(), CacheOptions::default()).unwrap();
    assert_eq!(
        recovered
            .recover_dry_run()
            .unwrap()
            .stranded_publications_reclaimed,
        1
    );
    assert_eq!(
        recovered.recover().unwrap().stranded_publications_reclaimed,
        1
    );
    assert!(!cas_path(&config.store_dir(), &cas_key).exists());
    assert!(!crashed.staging_dir.exists());
    assert!(sibling_dirs.iter().all(|dir| dir.exists()));
    assert!(
        siblings
            .iter()
            .all(|sibling| sibling.status().unwrap().entries == 0)
    );
}
