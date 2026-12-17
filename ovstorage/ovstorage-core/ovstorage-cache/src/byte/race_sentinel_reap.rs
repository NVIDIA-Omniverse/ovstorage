// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recovery's sentinel reap, and an owner's sentinel against every reaper.
//!
//! Recovery judges a sentinel under `processes/` dead by taking its flock,
//! and reaps it: it unlinks the file while it still holds that lock, and only
//! then releases it, so whoever was waiting on the lock wakes to a path that
//! no longer names the file it locked.
//!
//! An owner never waits there. It publishes its sentinel already locked: the
//! file is created and locked as `<owner>.lock.pending` and only then renamed
//! to `<owner>.lock` (see [`lock_owner_sentinel`]). That keeps a live owner's
//! sentinel from every reaper, a released v2 binary's recovery (v0.2.x,
//! v0.3.0) included, which takes any free `*.lock` for a dead process's and
//! releases its lock before it unlinks the file. An owner that created
//! `<owner>.lock` and then locked it could be found free in between, wake on
//! that release with the path still naming its file, and lose the file to the
//! unlink: a live owner with no sentinel, whose leases the next recovery takes
//! back as a dead owner's. A pending sentinel whose owner died before
//! publishing it is reaped once it is free and past the setup grace.
//!
//! A v2 process still creates its `<pid>.lock` and then locks it, and one that
//! took over a dead process's pid can be doing so while recovery reaps the
//! dead one's file. No released v2 binary (v0.2.x, v0.3.0) looks at the path
//! again once it holds the lock, so such a process loses its sentinel
//! whichever order the reap takes (see `ByteCache::legacy_process_is_dead`).
//! The test of that interleaving drives a v2 process that does check the path
//! after it locks, the only kind the unlink-before-unlock order can help:
//! released before the unlink, the lock would let even that one wake with
//! the path still naming the file the unlink then removes.
//!
//! The tests here pin each of those, plus the two orderings of an owner's
//! open and a reap of its path that do not overlap.

use std::sync::PoisonError;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// How long the reap seam lets the v2 process run. It blocks on the lock
/// recovery still holds, so the seam gives up after this and lets recovery
/// finish; a recovery that released the lock early would let the process take
/// it well inside this window.
const V2_WINDOW: Duration = Duration::from_millis(300);

/// Bound on waits the cache can never block: a thread starting, and the v2
/// process or the owner finishing once recovery has returned and released
/// everything.
const BOUNDED: Duration = TEST_EVENT_BOUND;

type Owner = Result<Arc<CacheProcess>>;

/// The pid in the planted owner's id. Recovery judges an owner by its
/// sentinel, never by pid, so any pid would do, this process's own included.
const FAKE_PID: u32 = 99_998;

/// The pid of the v2 process whose sentinel is reaped and taken over.
const V2_PID: u32 = 99_990;

/// Open a cache over fresh roots under `temp`, returning it with its
/// `processes/` dir.
fn open_cache(temp: &Path) -> (Cache, PathBuf) {
    let state_dir = CacheConfig::new(temp.join("cache")).state_dir();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.join("cache"),
    })
    .unwrap();
    (cache, state_dir.join("processes"))
}

/// Leave an owner's sentinel under `processes_root` as a crashed owner leaves
/// it: present, unlocked. Returns the owner's id and the sentinel's path.
/// Planted after `open`, whose own recovery would otherwise reap it before a
/// test could install its seam.
fn plant_free_sentinel(processes_root: &Path) -> (String, PathBuf) {
    let owner = new_owner_id(FAKE_PID, processes_root);
    let path = processes_root.join(format!("{owner}.lock"));
    fs::write(&path, b"").unwrap();
    (owner, path)
}

/// `owner` taking its sentinel under `processes_root`, as its open would.
fn take_sentinel(processes_root: &Path, owner: &str) -> Owner {
    let index = processes_root
        .parent()
        .unwrap_or(processes_root)
        .join("index.sqlite");
    lock_owner_sentinel(processes_root, owner.to_owned(), FAKE_PID, unix_ms(), index)
}

/// A v2 process taking its sentinel at `path` as one that checks the path
/// after it locks would: create the file, lock it, and start over on a fresh
/// one while the path no longer names the file it locked. No released v2
/// binary makes that check; one that does is the most the reap can spare.
///
/// The retries last as long as the cache waits out any hold, since a
/// scanner holding the reaped file keeps its name for as long as it holds it.
fn take_v2_sentinel(path: &Path) -> std::io::Result<File> {
    let mut wait = crate::fs_retry::HeldWait::new(HELD_FILE_WAIT);
    while !wait.expired() {
        let file = match OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
        {
            Ok(file) => file,
            // Windows keeps a deleted file's name until its last handle
            // closes, so the create can be refused while the reaped file's
            // last holder lets go.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                wait.pause();
                continue;
            }
            Err(error) => return Err(error),
        };
        file.lock_exclusive()?;
        if path_names_file(path, &file) {
            return Ok(file);
        }
        let _ = FileExt::unlock(&file);
        wait.pause();
    }
    Err(std::io::Error::other(
        "the v2 sentinel kept changing, or its name stayed refused, while it was being locked",
    ))
}

/// Whether some open file description holds `path`'s flock, probed from a
/// fresh one (flock conflicts across descriptions even within a process).
fn is_held(path: &Path) -> bool {
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open sentinel probe");
    if probe.try_lock_exclusive().is_ok() {
        let _ = FileExt::unlock(&probe);
        false
    } else {
        true
    }
}

/// Make `path` look older than [`STAGING_SETUP_GRACE`].
fn backdate_past_setup_grace(path: &Path) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - STAGING_SETUP_GRACE * 2)
        .unwrap();
}

/// Arms [`SENTINEL_OPEN_SEAM`] for one test and disarms it on drop, panics
/// included, so a failed test cannot leave the process-global seam armed.
/// It disarms only the seam it armed, never one another test armed since.
struct ArmedOpenSeam(PathSeam);

impl ArmedOpenSeam {
    fn arm(seam: PathSeam) -> Self {
        *SENTINEL_OPEN_SEAM
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&seam));
        Self(seam)
    }
}

impl Drop for ArmedOpenSeam {
    fn drop(&mut self) {
        let mut slot = SENTINEL_OPEN_SEAM
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot
            .as_ref()
            .is_some_and(|armed| Arc::ptr_eq(armed, &self.0))
        {
            *slot = None;
        }
    }
}

#[test]
fn recovery_reap_does_not_unlink_a_sentinel_a_v2_process_locked() {
    // A v2 process that took over a crashed one's pid opens the crashed
    // process's `<pid>.lock` while recovery reaps it. The window is just
    // before recovery's `remove_file`, once it has judged the sentinel dead;
    // the seam starts the v2 process there on another thread. Were the lock
    // already released, the process would lock the existing file, find the
    // path still naming it and return, and the unlink would then delete the
    // file it holds. Recovery unlinks while still holding the lock, so the
    // process either blocks until then, wakes on the unlinked file and
    // re-creates the path, or arrives late and creates it fresh; either way
    // it ends up holding the file the path names.
    //
    // The final state alone would also accept a recovery that only narrows the
    // window (unlock, re-probe the lock just before `remove_file`), so the
    // seam also records whether recovery still holds the lock there. That
    // probe needs no timing: a recovery that releases before unlinking fails
    // it even if the process is too slow to hit the window.
    let temp = tempfile::tempdir().unwrap();
    let (cache, processes_root) = open_cache(temp.path());
    // What the crashed v2 process left, present and free. Planted after
    // `open`, whose own recovery would otherwise reap it before the seam is
    // installed.
    let sentinel = processes_root.join(format!("{V2_PID}.lock"));
    fs::write(&sentinel, b"").unwrap();

    let (taken_tx, taken_rx) = mpsc::channel::<std::io::Result<File>>();
    let taken_rx = Arc::new(Mutex::new(taken_rx));
    let taken_slot: Arc<Mutex<Option<std::io::Result<File>>>> = Arc::default();
    let reaped = Arc::new(AtomicBool::new(false));
    let held_at_seam = Arc::new(AtomicBool::new(false));
    {
        let target = sentinel.clone();
        let taken_rx = Arc::clone(&taken_rx);
        let taken_slot = Arc::clone(&taken_slot);
        let reaped = Arc::clone(&reaped);
        let held_at_seam = Arc::clone(&held_at_seam);
        cache.set_recovery_reap_seam(Arc::new(move |path| {
            if path != target {
                return;
            }
            reaped.store(true, Ordering::SeqCst);
            // Probe before the v2 process starts, so the probe's own brief
            // lock can never be what the process sees.
            held_at_seam.store(is_held(path), Ordering::SeqCst);
            let (started_tx, started_rx) = mpsc::channel();
            let taken_tx = taken_tx.clone();
            let path = path.to_path_buf();
            std::thread::spawn(move || {
                let _ = started_tx.send(());
                let _ = taken_tx.send(take_v2_sentinel(&path));
            });
            started_rx
                .recv_timeout(BOUNDED)
                .expect("v2 process thread start");
            if let Ok(taken) = taken_rx.lock().unwrap().recv_timeout(V2_WINDOW) {
                *taken_slot.lock().unwrap() = Some(taken);
            }
        }));
    }

    // Recovery must judge the planted sentinel dead, or the race is not run.
    let recovered = cache.recover();
    seam_fired(
        reaped.load(Ordering::SeqCst).then_some(()),
        "recovery reap",
        "recover",
        &recovered,
    );
    recovered.unwrap();
    let taken = taken_slot.lock().unwrap().take();
    let taken = taken.unwrap_or_else(|| {
        taken_rx
            .lock()
            .unwrap()
            .recv_timeout(BOUNDED)
            .expect("the v2 process never finished taking its sentinel")
    });
    let v2_lock = taken.expect("the v2 process's sentinel");

    assert!(
        sentinel.exists(),
        "#776 (b): recovery unlinked {} after a v2 process locked it; the process \
         is live but has no sentinel on disk",
        sentinel.display()
    );
    // After the symptom check, so a recovery that releases early reports the
    // symptom when the process did hit the window, and this when it was too
    // slow to.
    assert!(
        held_at_seam.load(Ordering::SeqCst),
        "#776 (b): recovery released the sentinel's lock before unlinking it"
    );
    assert!(
        is_held(&sentinel),
        "#776 (b): {} names a file nobody holds; the v2 process's lock is on an \
         unlinked file",
        sentinel.display()
    );

    // The consequence the sentinel exists to prevent: a later recovery must
    // see the process as live, not reap it as dead.
    *cache.recovery_reap_seam.lock().unwrap() = None;
    cache.recover().unwrap();
    assert!(
        sentinel.exists() && is_held(&sentinel),
        "a later recovery reaped the sentinel of a live v2 process"
    );
    drop(v2_lock);
}

/// What a released v2 binary's recovery (v0.2.x, v0.3.0) does first to every
/// `*.lock` under `processes_root`, owners' sentinels included: take its lock,
/// and release it again once the dead process's rows are deleted. Returns the
/// paths it found free, which that recovery unlinks only after the release.
fn released_v2_recovery_probe(processes_root: &Path) -> Vec<PathBuf> {
    fs::read_dir(processes_root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("lock"))
        .filter(|path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .is_ok_and(|file| match file.try_lock_exclusive() {
                    Ok(()) => {
                        let _ = FileExt::unlock(&file);
                        true
                    }
                    Err(_) => false,
                })
        })
        .collect()
}

#[test]
fn a_released_v2_recovery_never_finds_a_starting_owners_sentinel_free() {
    // A released v2 binary recovering the same roots takes any free `*.lock`
    // for a dead process's: it deletes the rows, releases the lock and only
    // then unlinks the file. An owner that created `<owner>.lock` and then
    // locked it could be found free in between, wake on that release with the
    // path still naming its file, and lose the file to the unlink a moment
    // later: a live owner with no sentinel, whose leases the next recovery of
    // this release takes back as a dead owner's.
    //
    // The seam fires once the owner has opened the file it is about to lock,
    // the one moment that file is not yet locked, and runs the v2 recovery's
    // probe there. The unlinks the v2 recovery would make after its release
    // are made only once the owner has finished taking its sentinel, so the
    // owner cannot win by locking after them by chance. The owner must still
    // hold the file its sentinel path names.
    let temp = tempfile::tempdir().unwrap();
    let processes_root = temp.path().join("processes");
    fs::create_dir_all(&processes_root).unwrap();
    let owner = new_owner_id(FAKE_PID, &processes_root);
    let sentinel = processes_root.join(format!("{owner}.lock"));

    let (found_tx, found_rx) = mpsc::channel::<Vec<PathBuf>>();
    let _armed = {
        let processes_root = processes_root.clone();
        let found_tx = Mutex::new(found_tx);
        ArmedOpenSeam::arm(Arc::new(move |path| {
            if path.parent() != Some(processes_root.as_path()) {
                return;
            }
            if let Ok(found_tx) = found_tx.lock() {
                let _ = found_tx.send(released_v2_recovery_probe(&processes_root));
            }
        }))
    };
    let process = take_sentinel(&processes_root, &owner);
    // The v2 recovery probes only from the seam, while the owner's file is
    // unlocked.
    let found_free = seam_fired(
        found_rx.recv_timeout(BOUNDED).ok(),
        "sentinel open",
        "lock_owner_sentinel",
        &process,
    );
    let process = process.expect("the owner's lock_owner_sentinel");
    for path in &found_free {
        let _ = fs::remove_file(path);
    }

    assert!(
        sentinel.exists() && is_held(&sentinel),
        "the owner must hold the file its sentinel path names once a released v2 \
         recovery is done with it; {} is {}",
        sentinel.display(),
        if sentinel.exists() {
            "on disk but not held"
        } else {
            "gone"
        }
    );
    // After the symptom check, so it is the symptom that is reported when the
    // probe found the owner's file free.
    assert!(
        found_free.is_empty(),
        "a released v2 recovery found the starting owner's file free: {found_free:?}"
    );
    // A v2 recovery that comes later finds the sentinel held.
    assert!(released_v2_recovery_probe(&processes_root).is_empty());
    drop(process);
    assert!(
        !sentinel.exists(),
        "the owner's last drop unlinks its sentinel"
    );
    assert_eq!(
        fs::read_dir(&processes_root).unwrap().count(),
        0,
        "the owner left nothing under processes/, a pending sentinel included"
    );
}

#[test]
fn recovery_reaps_a_pending_sentinel_only_once_it_is_free_and_past_the_setup_grace() {
    // An owner that died between creating its pending sentinel and publishing
    // it leaves the file behind, free, and nothing else would ever remove it.
    // Recovery reaps it, but not while it is younger than the setup grace,
    // which spares an owner in the moment between its create and its lock,
    // and never while it is held. It is not a sentinel recovery counts: its
    // owner wrote no row.
    let temp = tempfile::tempdir().unwrap();
    let (cache, processes_root) = open_cache(temp.path());
    let pending = |owner: &str| processes_root.join(format!("{owner}{SENTINEL_PENDING_SUFFIX}"));
    let died = pending(&new_owner_id(FAKE_PID, &processes_root));
    fs::write(&died, b"").unwrap();
    // Held, as no owner's stays for long; aged past the grace below all the
    // same, so only the lock spares it.
    let held = pending(&new_owner_id(FAKE_PID, &processes_root));
    let holder = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&held)
        .unwrap();
    holder.lock_exclusive().unwrap();

    let outcome = cache.recover().unwrap();
    assert!(
        died.exists(),
        "recovery must spare a pending sentinel younger than the setup grace"
    );
    assert_eq!(
        outcome.rows_examined, 1,
        "only the cache's own published sentinel counts ({outcome:?})"
    );

    backdate_past_setup_grace(&died);
    backdate_past_setup_grace(&held);
    cache.doctor().unwrap();
    assert!(died.exists(), "the dry run reaps nothing");
    cache.recover().unwrap();
    assert!(
        !died.exists(),
        "recovery must reap a free pending sentinel past the setup grace"
    );
    assert!(
        held.exists() && is_held(&held),
        "recovery must spare a held pending sentinel, however old"
    );
    drop(holder);
}

#[test]
fn owner_after_the_reap_holds_a_fresh_sentinel() {
    // Control, the ordering with no overlap: recovery reaps the free sentinel
    // completely, and then an owner taking the same path publishes a held
    // sentinel there. (No owner takes a dead one's id in practice; this pins
    // what an owner's open leaves at its path, and what its drop removes.)
    let temp = tempfile::tempdir().unwrap();
    let (cache, processes_root) = open_cache(temp.path());
    let (owner, sentinel) = plant_free_sentinel(&processes_root);

    cache.recover().unwrap();
    assert!(!sentinel.exists(), "recovery must reap a free sentinel");

    let process = take_sentinel(&processes_root, &owner).unwrap();
    assert_eq!(process.owner(), owner);
    assert!(sentinel.exists() && is_held(&sentinel));
    drop(process);
    assert!(
        !sentinel.exists(),
        "the owner's last drop unlinks its sentinel"
    );
}

#[test]
fn recovery_spares_a_sentinel_its_owner_already_holds() {
    // Control, the other ordering: the owner publishes its held sentinel at
    // the path before recovery looks, so recovery's probe finds it held and
    // leaves it alone without ever reaching the reap.
    let temp = tempfile::tempdir().unwrap();
    let (cache, processes_root) = open_cache(temp.path());
    let (owner, sentinel) = plant_free_sentinel(&processes_root);

    let process = take_sentinel(&processes_root, &owner).unwrap();
    let reaped = Arc::new(AtomicBool::new(false));
    {
        let reaped = Arc::clone(&reaped);
        cache.set_recovery_reap_seam(Arc::new(move |_path| {
            reaped.store(true, Ordering::SeqCst);
        }));
    }

    cache.recover().unwrap();
    assert!(
        !reaped.load(Ordering::SeqCst),
        "recovery judged a held sentinel dead"
    );
    assert!(sentinel.exists() && is_held(&sentinel));
    drop(process);
}
