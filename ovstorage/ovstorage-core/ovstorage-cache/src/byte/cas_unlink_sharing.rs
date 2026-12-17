// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A CAS unlink, and a CAS replace, against a real Windows sharing violation.
//!
//! An antivirus scanner, the search indexer, or a reader that did not grant
//! `FILE_SHARE_DELETE` holds a blob for a moment, and for that moment its
//! unlink fails with `ERROR_SHARING_VIOLATION`. `remove_cas_file` retries
//! that failure under the write lock for at most `SHARING_RETRY_BUDGET`, and
//! a hold that outlasts it defers the reclaim, which a later write retries
//! (see `crate::fs_retry`). The hold here is a real handle opened without
//! delete sharing, which is exactly what those holders open, and each test
//! releases it on an event it observes, never on a timer racing the cache's
//! own, so a stalled machine cannot fail it.
//!
//! `replace_cas_file` renames a publication's copy over a corrupt CAS file,
//! and the same hold on the old file makes that rename fail. It makes the
//! rename once, under the write lock, and the publication waits out whatever
//! `is_held_rename_failure` accepts off the lock and tries again. That is
//! worth something only if the rename std really performs reports a held
//! destination as one of those codes; the predicate's own unit tests feed it
//! synthetic ones. So each replace test first renames a probe over the held
//! file, and fails its setup, printing the raw code, if that rename succeeds
//! or reports anything the predicate does not accept.
//!
//! A section of the old file that is in use makes the same rename fail too,
//! with no handle open and for as long as the section lives, so a replace
//! that waited it out would fail. The section here is a real one: the old
//! file is an image, mapped, with its handle closed. The test first checks
//! that the file then opens with `DELETE` access while a rename over it is
//! denied, and then that the put sets the file aside and publishes (see
//! `byte/replace_aside.rs`).

use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::{Duration, Instant};

use super::*;
use crate::fs_retry::{
    HeldWait, SHARING_RETRY_BUDGET, hold_without_delete_sharing, is_denied_rename_over,
    is_held_rename_failure, is_sharing_violation, retry_transient,
};

fn blob(root: &Path) -> PathBuf {
    let path = root.join("blob");
    fs::write(&path, b"bytes").unwrap();
    path
}

#[test]
fn an_eviction_unlink_a_real_hold_refuses_is_reclaimed_once_the_hold_ends() {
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
    let victim = cache.put("file://victim", b"vvv").unwrap();
    cache
        .conn()
        .unwrap()
        .execute(
            "UPDATE entries SET last_access_unix_ms = 0 WHERE resolved_target = 'file://victim'",
            [],
        )
        .unwrap();
    // Held throughout the eviction, so the unlink's retry under the lock is
    // spent whatever the machine's speed.
    let held = hold_without_delete_sharing(&victim.path);

    let put = cache.put("file://new", b"nnnn");
    if let Err(error) = &put {
        panic!("a refused eviction unlink must not fail the put: {error:?}");
    }
    assert!(
        victim.path.exists(),
        "setup: the hold must refuse the eviction's unlink"
    );
    assert_eq!(
        cache.deferred_reclaim_keys(),
        vec![victim.cas_key.clone()],
        "the held blob's reclaim must be deferred"
    );

    drop(held);
    let still_deferred = cache.write_until_deferred_reclaims_land();
    assert!(
        !victim.path.exists(),
        "the deferred reclaim must unlink the blob once the hold ends; still deferred: \
         {still_deferred:?}"
    );
}

#[test]
fn a_cas_unlink_fails_once_a_hold_outlasts_the_retry_budget() {
    let temp = tempfile::tempdir().unwrap();
    let path = blob(temp.path());
    // Published, so read-only: the unlink clears that to try, and must put it
    // back when it gives up, since the blob stays published.
    set_cas_read_only(&path).unwrap();
    let held = hold_without_delete_sharing(&path);

    let started = Instant::now();
    let error = remove_cas_file(&path, SHARING_RETRY_BUDGET)
        .expect_err("a hold held throughout must fail the unlink");
    let elapsed = started.elapsed();

    assert!(
        is_sharing_violation(&error),
        "the failure must be the sharing violation itself, got {error:?}"
    );
    assert!(
        elapsed >= SHARING_RETRY_BUDGET,
        "the unlink must retry for its whole budget before failing: {elapsed:?}"
    );
    assert!(path.exists(), "a failed unlink must leave the blob");
    assert!(
        fs::metadata(&path).unwrap().permissions().readonly(),
        "a failed unlink must leave the blob read-only"
    );
    drop(held);
    remove_cas_file(&path, SHARING_RETRY_BUDGET)
        .expect("the unlink must succeed once the hold is gone");
}

/// The bytes a corrupt CAS file holds before a replace.
const OLD_BYTES: &[u8] = b"old, corrupt bytes";

/// The bytes the publication's staged copy holds.
const NEW_BYTES: &[u8] = b"the publication's own staged copy";

/// A CAS file holding [`OLD_BYTES`] and, beside it, a publication marker
/// holding [`NEW_BYTES`], as `replace_cas_file` finds them. Returns the
/// marker and the CAS file.
fn replace_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let dest = root.join("blob");
    fs::write(&dest, OLD_BYTES).unwrap();
    let staged = root.join("blob.0.pub");
    fs::write(&staged, NEW_BYTES).unwrap();
    (staged, dest)
}

/// Check that a plain rename over `dest`, held without delete sharing, fails
/// with an error the replace's retry accepts. A probe linked to `staged` is
/// renamed, not `staged` itself, so the fixture is left as it was.
fn assert_a_held_destination_refuses_a_rename_retryably(staged: &Path, dest: &Path) {
    let probe = staged.with_extension("probe");
    fs::hard_link(staged, &probe).unwrap();
    let refused = fs::rename(&probe, dest).expect_err(
        "setup: a rename over a destination another handle holds without \
         FILE_SHARE_DELETE must fail; if std's rename now replaces it anyway, the \
         replace's retry and the docs describing it are obsolete",
    );
    assert!(
        is_held_rename_failure(&refused),
        "setup: the hold must refuse the rename with an error the replace retries, \
         got {refused:?} (raw OS error {:?}); is_held_rename_failure must accept it",
        refused.raw_os_error()
    );
    fs::remove_file(&probe).unwrap();
}

#[test]
fn a_cas_replace_meets_a_hold_in_one_attempt() {
    let temp = tempfile::tempdir().unwrap();
    let (staged, dest) = replace_fixture(temp.path());
    let held = hold_without_delete_sharing(&dest);
    assert_a_held_destination_refuses_a_rename_retryably(&staged, &dest);

    let renames = cas_replace_renames();
    let replaced = replace_cas_file(&staged, &dest, true);
    let renamed = cas_replace_renames() - renames;

    // The replace runs under the write lock, so it tries its rename once and
    // leaves the wait to its caller, off the lock.
    assert_eq!(
        renamed, 1,
        "a replace under a hold must try its rename exactly once, tried {renamed}; it \
         returned {replaced:?}"
    );
    let error = replaced.expect_err("a hold on the destination must fail the replace");
    assert!(
        is_held_rename_failure(&error.error),
        "the failure must be the held destination's own, got {error:?}"
    );
    // Only this code sends the replace on to the move aside; a hold reported
    // as a sharing or lock violation is waited out without one.
    let tried_move_aside = is_denied_rename_over(&error.error);
    let diagnostic = error.into_publication_error(&dest, Duration::ZERO);
    let destination = diagnostic
        .message()
        .split("destination [")
        .nth(1)
        .expect("the diagnostic records the destination before cleanup");
    assert!(
        diagnostic
            .message()
            .contains("rename replacement over destination")
            && destination.contains("DELETE-access probe=Err")
            && diagnostic
                .message()
                .contains("marker/replacement same file: Ok(true)"),
        "{diagnostic:?}"
    );
    assert_eq!(
        fs::read(&dest).unwrap(),
        OLD_BYTES,
        "a failed replace must leave the old file"
    );
    assert!(
        !staged.with_extension(CAS_REPLACEMENT_EXTENSION).exists(),
        "a failed replace must remove its temporary name"
    );
    assert!(
        !staged
            .with_extension(replace_aside::CAS_SET_ASIDE_EXTENSION)
            .exists(),
        "a hold without delete sharing refuses the move aside too"
    );
    assert!(
        !tried_move_aside || diagnostic.message().contains("moved aside"),
        "a replace that tried the move aside must report its refusal: {diagnostic:?}"
    );
    drop(held);
    replace_cas_file(&staged, &dest, true).expect("the replace must succeed once the hold is gone");
    assert_eq!(fs::read(&dest).unwrap(), NEW_BYTES);
    assert!(
        same_file::is_same_file(&staged, &dest).unwrap(),
        "the marker and the CAS path name one file, as after a fresh link"
    );
}

/// Longer than [`SHARING_RETRY_BUDGET`], the most a retry under the write
/// lock is allowed, as a busy scanner's hold can be.
const LONG_HOLD: Duration = Duration::from_millis(1500);

#[test]
fn a_put_outlives_a_real_hold_on_the_corrupt_file_longer_than_the_lock_could_wait() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.path().join("cache"),
    })
    .unwrap();
    let body: &[u8] = b"the bytes every fetch of the object returns";
    let old = cache.put("file://held/target", body).unwrap();
    damage_cas_blob(&old.path, &body[..body.len() / 2]);
    let hold = Arc::new(Mutex::new(Some(hold_without_delete_sharing(&old.path))));
    let held_since = Instant::now();
    // Every try of the publication passes the link seam, off nothing but the
    // write lock it is about to need. The hold is released at the first try
    // after a refused one that starts at least LONG_HOLD after it began: so
    // the put has met it, and it has lasted longer than any in-lock retry,
    // however the machine stalls.
    let tries = Arc::new(AtomicUsize::new(0));
    let released_at_try = Arc::new(AtomicUsize::new(0));
    {
        let (hold, tries, released_at_try) = (
            Arc::clone(&hold),
            Arc::clone(&tries),
            Arc::clone(&released_at_try),
        );
        cache.set_publish_link_seam(Arc::new(move |_cas_key: &str| {
            let try_number = tries.fetch_add(1, Ordering::SeqCst) + 1;
            if try_number >= 2
                && held_since.elapsed() >= LONG_HOLD
                && hold.lock().unwrap().take().is_some()
            {
                released_at_try.store(try_number, Ordering::SeqCst);
            }
        }));
    }

    let refetched = cache.put("file://held/target", body);

    let (tries, released_at_try) = (
        tries.load(Ordering::SeqCst),
        released_at_try.load(Ordering::SeqCst),
    );
    let refetched = refetched.unwrap_or_else(|error| {
        panic!(
            "the put must succeed once the hold is released: {error:?}; {tries} tries, hold \
             released at try {released_at_try}"
        )
    });
    assert!(
        released_at_try >= 2,
        "setup: the put must have met the hold and outlived it: {tries} tries, hold released \
         at try {released_at_try}"
    );
    assert_eq!(fs::read(&refetched.path).unwrap(), body);
}

/// The staged copy a publication of `cache` has written and not yet renamed.
fn staged_copy(cache: &Cache) -> PathBuf {
    fs::read_dir(&cache.staging_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "tmp"))
        .expect("setup: the publication staged a copy")
}

/// A cache whose publications have their staged copy opened without delete
/// sharing, by a real handle, just before its rename to the marker, the
/// first time only. The handle goes to `hold` for the test to release.
fn cache_holding_its_first_staged_copy(
    root: &Path,
    hold: Arc<Mutex<Option<fs::File>>>,
) -> Arc<Cache> {
    let cache = Arc::new(
        Cache::open(CacheConfig {
            cache_root: root.join("cache"),
        })
        .unwrap(),
    );
    let staging_root = cache.staging_root.clone();
    let taken = Arc::new(AtomicBool::new(false));
    cache.set_publish_link_seam(Arc::new(move |_cas_key: &str| {
        if taken.swap(true, Ordering::SeqCst) {
            return;
        }
        let staged = fs::read_dir(&staging_root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "tmp"))
            .expect("setup: the publication staged a copy");
        *hold.lock().unwrap() = Some(hold_without_delete_sharing(&staged));
    }));
    cache
}

#[test]
fn a_put_outlives_a_real_hold_on_its_staged_copy() {
    let temp = tempfile::tempdir().unwrap();
    let hold = Arc::new(Mutex::new(None));
    let cache = cache_holding_its_first_staged_copy(temp.path(), Arc::clone(&hold));
    let body: &[u8] = b"the bytes every fetch of the object returns";

    let releaser = {
        let hold = Arc::clone(&hold);
        std::thread::spawn(move || {
            wait_for_event("the publication's hold on its staged copy", || {
                hold.lock().unwrap().is_some()
            });
            std::thread::sleep(LONG_HOLD);
            hold.lock().unwrap().take();
        })
    };
    let started = Instant::now();
    let put = cache.put("file://held/staged", body);
    let elapsed = started.elapsed();
    join_reporting(releaser, "releaser", "put(file://held/staged)", &put);

    let entry = put.expect("the put must succeed once the hold on its staged copy ends");
    assert!(
        elapsed >= LONG_HOLD / 2,
        "setup: the put must have met the hold, took {elapsed:?}"
    );
    assert_eq!(fs::read(&entry.path).unwrap(), body);
}

#[test]
fn a_put_whose_staged_copy_stays_held_fails_naming_the_marker() {
    let temp = tempfile::tempdir().unwrap();
    let hold = Arc::new(Mutex::new(None));
    let cache = cache_holding_its_first_staged_copy(temp.path(), Arc::clone(&hold));
    cache.set_held_file_wait(Duration::from_millis(300));

    let error = cache
        .put("file://held/staged", b"the bytes")
        .expect_err("a hold that outlasts the wait must fail the put");

    // A held source comes back as a sharing violation (Transient) or as
    // ERROR_ACCESS_DENIED (PermissionDenied); either names the marker.
    assert!(
        matches!(
            error.code(),
            ErrorCode::Transient | ErrorCode::PermissionDenied
        ),
        "{error:?}"
    );
    assert!(
        error.message().contains("move its staged copy to")
            && error.message().contains(PUBLICATION_MARKER_SUFFIX),
        "the error must name the operation and the marker: {error:?}"
    );
    // The staged copy cannot be removed while the hold lasts; the cache's
    // drop removes its staging dir once it is released.
    assert!(
        staged_copy(&cache).exists(),
        "setup: the hold kept the staged copy"
    );
    hold.lock().unwrap().take();
    // The put after the hold runs under the cache's own wait, so a scanner
    // holding its fresh files cannot fail it against the test's short one.
    cache.set_held_file_wait(HELD_FILE_WAIT);
    cache
        .put("file://held/staged", b"the bytes")
        .expect("a put after the hold ends succeeds");
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileMappingW(
        file: *mut std::ffi::c_void,
        attributes: *mut std::ffi::c_void,
        protect: u32,
        maximum_size_high: u32,
        maximum_size_low: u32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn MapViewOfFile(
        mapping: *mut std::ffi::c_void,
        desired_access: u32,
        offset_high: u32,
        offset_low: u32,
        bytes: usize,
    ) -> *mut std::ffi::c_void;
    fn UnmapViewOfFile(base: *const std::ffi::c_void) -> i32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

/// The bytes of a system DLL: a file Windows maps as an image.
fn image_bytes() -> Vec<u8> {
    let system_root = std::env::var_os("SystemRoot").expect("setup: SystemRoot is set");
    let image = Path::new(&system_root)
        .join("System32")
        .join("kernel32.dll");
    fs::read(&image).unwrap_or_else(|error| panic!("setup: read {}: {error}", image.display()))
}

/// A view of a file mapped as an image, with no handle to the file left
/// open: a section in use, which Windows deletes no file under. Dropping it
/// unmaps the view and closes the section.
struct MappedImage {
    mapping: *mut std::ffi::c_void,
    view: *mut std::ffi::c_void,
}

impl MappedImage {
    fn of(path: &Path) -> Self {
        use std::os::windows::io::AsRawHandle as _;
        const PAGE_READONLY: u32 = 0x02;
        // An image that is only read: mapping it runs no integrity check and
        // notifies no driver of an image load.
        const SEC_IMAGE_NO_EXECUTE: u32 = 0x1100_0000;
        const FILE_MAP_READ: u32 = 0x4;
        let file = retry_transient(
            || fs::File::open(path),
            is_sharing_violation,
            HELD_FILE_WAIT,
        )
        .expect("setup: open the image to map it");
        // SAFETY: `file` is open for read, and the null arguments ask for an
        // unnamed section of the whole file with default security.
        let mapping = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                std::ptr::null_mut(),
                PAGE_READONLY | SEC_IMAGE_NO_EXECUTE,
                0,
                0,
                std::ptr::null(),
            )
        };
        assert!(
            !mapping.is_null(),
            "setup: create an image section of {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        // SAFETY: `mapping` is the section created above; zero bytes maps it whole.
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) };
        assert!(
            !view.is_null(),
            "setup: map a view of the image section of {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        Self { mapping, view }
    }
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        // SAFETY: the view and the section are this guard's own, released once.
        unsafe {
            UnmapViewOfFile(self.view);
            CloseHandle(self.mapping);
        }
    }
}

/// Check that `dest`, mapped as an image, is refused the way the replace's
/// set-aside answers: a rename over it fails with the code
/// `is_denied_rename_over` accepts while the file opens with `DELETE`
/// access, so no handle's hold explains the failure. A scanner's hold on the
/// freshly written file is waited out first.
fn assert_a_mapped_destination_is_denied_only_the_rename_over(root: &Path, dest: &Path) {
    use std::os::windows::fs::OpenOptionsExt as _;
    const DELETE: u32 = 0x0001_0000;
    const SHARE_ALL: u32 = 0x7;
    let probe = root.join("probe");
    fs::write(&probe, b"probe").unwrap();
    let mut wait = HeldWait::new(HELD_FILE_WAIT);
    loop {
        let refused = fs::rename(&probe, dest).expect_err(
            "setup: a rename over a file mapped as an image must fail; if Windows now \
             replaces it anyway, the replace's set-aside and the docs describing it are \
             obsolete",
        );
        let opened = fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(SHARE_ALL)
            .open(dest);
        let held =
            is_sharing_violation(&refused) || opened.as_ref().is_err_and(is_sharing_violation);
        match opened {
            Ok(_) if is_denied_rename_over(&refused) => break,
            _ if held && !wait.expired() => wait.pause(),
            opened => panic!(
                "setup: a file mapped as an image must open with DELETE access and refuse \
                 a rename over it with an error the replace sets it aside for, got \
                 {refused:?} (raw OS error {:?}) and the open {opened:?}",
                refused.raw_os_error()
            ),
        }
    }
    // Best-effort: a scanner can hold the probe, and the temp dir goes anyway.
    let _ = fs::remove_file(&probe);
}

#[test]
fn a_put_sets_aside_a_corrupt_file_a_mapped_section_keeps_windows_from_deleting() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(CacheConfig {
        cache_root: temp.path().join("cache"),
    })
    .unwrap();
    let body: &[u8] = b"the bytes every fetch of the object returns";
    let old = cache.put("file://mapped/target", body).unwrap();
    // The wrong size, so the publication must replace it.
    damage_cas_blob(&old.path, &image_bytes());
    let mapped = MappedImage::of(&old.path);
    assert_a_mapped_destination_is_denied_only_the_rename_over(temp.path(), &old.path);

    // The section outlives the put, so only setting the file aside publishes;
    // a scanner's hold on the file is waited out as for any replace.
    let before = fs::metadata(&old.path).map(|metadata| metadata.len());
    let renames = cas_replace_renames();
    let _ = replace_aside::take_last_outcome();
    let refetched = cache
        .put("file://mapped/target", body)
        .expect("a put must replace a corrupt file whose section is in use");
    let renamed = cas_replace_renames() - renames;
    let outcome = replace_aside::take_last_outcome();

    assert_eq!(fs::read(&refetched.path).unwrap(), body);
    assert_eq!(
        cache.get("file://mapped/target").unwrap().as_deref(),
        Some(body)
    );
    let staged: Vec<_> = fs::read_dir(&cache.staging_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let set_aside = staged.iter().any(|name| {
        Path::new(name)
            .extension()
            .is_some_and(|ext| ext == replace_aside::CAS_SET_ASIDE_EXTENSION)
    });
    // A CI run once found no file set aside after a put that succeeded, and
    // it did not reproduce: say what the put did, so a recurrence names its
    // path.
    assert!(
        set_aside,
        "the old file stays in the staging dir while its section is in use; before the \
         put the CAS file's metadata was {before:?}, the put tried {renamed} rename(s) \
         over it, its replace ended as {outcome:?}, and the staging dir holds {staged:?}"
    );
    drop(mapped);
}
