// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! How the byte cache treats a file another process holds, and the waits that
//! carry it out.
//!
//! On Windows an antivirus scanner, the search indexer, or any reader that
//! opened a file without `FILE_SHARE_DELETE` holds a freshly written or
//! about-to-be-removed file for a while. For that while `DeleteFileW` reports
//! `ERROR_SHARING_VIOLATION` (or `ERROR_LOCK_VIOLATION` when a byte-range lock
//! is in the way), and a rename of the file, or over it, reports the same or
//! `ERROR_ACCESS_DENIED`; the same call succeeds once the holder lets go. On a
//! loaded host with Defender real-time protection on, the holder, or the
//! whole machine, can stall for seconds, so no wait shorter than the one
//! documented bound, the cache's held-file wait (`crate::byte::HELD_FILE_WAIT`,
//! as long as the C file backend's `held_name_wait_ms` default), is assumed
//! to outlast a hold.
//!
//! # The model
//!
//! 1. **Nothing waits out a hold under SQLite's write lock.** The lock is
//!    cross-process, and a sibling queued behind a wait would wait with it.
//!    A rename the cache makes inside an IMMEDIATE transaction is a single
//!    attempt; a CAS unlink there retries a sharing violation for at most
//!    [`SHARING_RETRY_BUDGET`], a scanner's usual hold, which keeps a queued
//!    sibling well inside its own `busy_timeout`. Neither bound is what makes
//!    the mutation correct under a longer hold; points 2 and 3 are.
//! 2. **A mutation the caller's result depends on waits, off the lock, for up
//!    to the held-file wait, and then fails naming the operation and the
//!    path.** A publication's renames (its staged copy to its marker, and the
//!    replace of a corrupt CAS file) meet a hold, roll their transaction back,
//!    which releases the lock, pause with [`HeldWait`], and try the whole
//!    publication again (see `ByteCache::put_staged_locked`). The renames an
//!    open or a new lease owner makes, of files it has just created, run
//!    under no SQLite lock and wait in place ([`rename_waiting_out_holds`]).
//! 3. **A mutation that only reclaims space is deferred, and the deferral is
//!    retried and reported.** A CAS unlink (a reclaim, an eviction, a lease
//!    release's reclaim, a corrupt blob's purge) that fails keeps the blob
//!    tracked, and the cache queues it (`ByteCache::defer_reclaim`). The
//!    start of each later write of that cache retries it, one attempt per
//!    write, until the held-file wait has passed since it was deferred; a
//!    deferred eviction's bytes are reported as evicted once they leave the
//!    disk. A reclaim still refused after that is logged and left tracked,
//!    and recovery, which every open and `Cache::recover` runs, reclaims every
//!    tracked blob no row names. The rowless blob of a publication whose
//!    COMMIT failed keeps its marker instead, which recovery settles once the
//!    run is gone.
//! 4. **Cleanup that a later pass owns is a single best-effort attempt.**
//!    Staging files of a failed fill, a committed publication's marker, a
//!    CAS file a replace set aside, and a lease owner's sentinel each have an
//!    owner that retries them: the cache's drop removes its staging dir, and
//!    recovery removes a dead run's staging dir and reaps a dead owner's
//!    sentinel.
//!
//! # Why `ERROR_ACCESS_DENIED` counts as a hold for a rename and not an unlink
//!
//! `DeleteFileW` answers `ERROR_ACCESS_DENIED` for three things: a name whose
//! deletion is already pending behind another handle, a read-only file, and a
//! DACL that denies the delete. None of them is a hold that ends: the first
//! means another deleter already won, and the next attempt finds the name
//! gone, and the other two never clear. [`is_sharing_violation`] therefore
//! does not accept it; a deferred unlink still retries it, as it retries
//! every failure, for as long as the deferral lasts.
//!
//! A rename over a destination someone holds is different. `std::fs::rename`
//! calls `MoveFileExW` and, when that reports `ERROR_ACCESS_DENIED`,
//! `SetFileInformationByHandle` with `FileRenameInfoEx` and POSIX semantics,
//! which replaces a destination held by handles that granted
//! `FILE_SHARE_DELETE`. A source or destination another handle holds without
//! `FILE_SHARE_DELETE` comes back from the first as `ERROR_ACCESS_DENIED` (or
//! a sharing violation) and from the second as one of the same:
//! [`is_held_rename_failure`] accepts all three codes. The real-handle tests
//! in `byte/cas_unlink_sharing.rs`, which run on Windows CI, check that the
//! rename std performs reports a held destination as one of them. A
//! permanent denial then costs the rename the whole held-file wait; for a
//! corrupt CAS file's replace the key's `REPLACE_COOLDOWN` bounds that to one
//! wait per key per cooldown (see `publish_cas`).
//!
//! `ERROR_ACCESS_DENIED` is also what a rename over a file reports when
//! Windows cannot delete that file because a section of it is in use, which
//! no handle shows and no wait is sure to outlast. A CAS replace therefore
//! answers the code ([`is_denied_rename_over`]) by moving the old file aside,
//! which a hold without `FILE_SHARE_DELETE` refuses and a section does not,
//! and waits only when that move is refused too (see `byte/replace_aside.rs`).
//! The move and the link that follows it are single attempts under the write
//! lock, like the rename they stand in for.
//!
//! Elsewhere no error is a sharing violation, and the call runs once.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// The longest a call retries a sharing violation in place: a scanner's usual
/// hold. A CAS unlink retries for this long under the write lock. A longer
/// hold is not waited out here but handled by the caller (see the module
/// docs).
pub(crate) const SHARING_RETRY_BUDGET: Duration = Duration::from_secs(1);

/// The first backoff step; each later one doubles, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_millis(1);

/// The longest single wait between attempts.
const MAX_BACKOFF: Duration = Duration::from_millis(50);

/// Run `op`, and run it again while it fails with an error `is_transient`
/// accepts and `budget` has not passed since the first attempt, waiting
/// between attempts as [`HeldWait::pause`] does. One more attempt always runs
/// at the deadline.
pub(crate) fn retry_transient<T>(
    mut op: impl FnMut() -> io::Result<T>,
    is_transient: impl Fn(&io::Error) -> bool,
    budget: Duration,
) -> io::Result<T> {
    let mut wait = HeldWait::new(budget);
    loop {
        let error = match op() {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if !is_transient(&error) || wait.expired() {
            return Err(error);
        }
        wait.pause();
    }
}

/// Rename `from` to `to`, waiting out another process's hold on either for up
/// to `wait`: the rename of a file the caller has just created, made under no
/// SQLite lock, whose failure fails the caller. A failure the wait does not
/// end names both paths and, for a hold, how long it was waited out; its kind
/// is the last attempt's.
pub(crate) fn rename_waiting_out_holds(from: &Path, to: &Path, wait: Duration) -> io::Result<()> {
    waiting_out_held_renames(from, to, wait, || std::fs::rename(from, to))
}

/// [`rename_waiting_out_holds`] with the rename itself handed in, so a test
/// can release a real hold on the refusal it observes.
fn waiting_out_held_renames(
    from: &Path,
    to: &Path,
    wait: Duration,
    rename: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    retry_transient(rename, is_held_rename_failure, wait).map_err(|error| {
        let detail = if is_held_rename_failure(&error) {
            format!(
                "another process held one of them without delete sharing, or permissions \
                 deny the rename, for the whole {:.1}s waited: {error}",
                wait.as_secs_f64()
            )
        } else {
            error.to_string()
        };
        io::Error::new(
            error.kind(),
            format!(
                "cannot rename {} to {}: {detail}",
                from.display(),
                to.display()
            ),
        )
    })
}

/// The wait between attempts at a call another process's hold refuses: 1 ms
/// doubling to 50 ms, until a deadline. The last pause is cut short at the
/// deadline, so the attempt after it runs there.
pub(crate) struct HeldWait {
    deadline: Instant,
    backoff: Duration,
}

impl HeldWait {
    /// A wait whose deadline is `budget` from now.
    pub(crate) fn new(budget: Duration) -> Self {
        Self {
            deadline: Instant::now() + budget,
            backoff: FIRST_BACKOFF,
        }
    }

    /// Whether the deadline has passed, so the next attempt is the last.
    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Sleep until the next attempt is due, never past the deadline.
    pub(crate) fn pause(&mut self) {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(self.backoff.min(remaining));
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
    }
}

/// Whether a rename failed only because another handle holds its source or
/// its destination for a moment: a sharing or lock violation, or the
/// `ERROR_ACCESS_DENIED` that `MoveFileExW` reports for a destination opened
/// without `FILE_SHARE_DELETE`.
#[cfg(windows)]
pub(crate) fn is_held_rename_failure(error: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    is_sharing_violation(error) || error.raw_os_error() == Some(ERROR_ACCESS_DENIED)
}

/// Whether a rename failed only because another handle holds its
/// destination. Never, here: a POSIX rename replaces a name others hold open.
#[cfg(not(windows))]
pub(crate) fn is_held_rename_failure(_error: &io::Error) -> bool {
    false
}

/// Whether a rename over an existing file failed with `ERROR_ACCESS_DENIED`,
/// which Windows reports when it cannot delete that file (a section of it is
/// in use) as well as when another handle holds it. Moving the file out of
/// the way gets past the first and not the second.
#[cfg(windows)]
pub(crate) fn is_denied_rename_over(error: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    error.raw_os_error() == Some(ERROR_ACCESS_DENIED)
}

/// Whether a rename over an existing file was denied because the file cannot
/// be deleted. Never, here: a POSIX rename unlinks a name, whatever uses the
/// file.
#[cfg(not(windows))]
pub(crate) fn is_denied_rename_over(_error: &io::Error) -> bool {
    false
}

/// Whether `error` is a Windows sharing or lock violation: another handle
/// denies the access this call needs, which clears once that handle closes.
#[cfg(windows)]
pub(crate) fn is_sharing_violation(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    matches!(
        error.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

/// Whether `error` is a Windows sharing or lock violation. Never, here.
#[cfg(not(windows))]
pub(crate) fn is_sharing_violation(_error: &io::Error) -> bool {
    false
}

/// Open `path` the way a scanner or indexer does for a moment: readable, but
/// without `FILE_SHARE_DELETE` (or `FILE_SHARE_WRITE`), so a delete of the
/// name fails with `ERROR_SHARING_VIOLATION` while the handle is open.
#[cfg(all(test, windows))]
pub(crate) fn hold_without_delete_sharing(path: &std::path::Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .expect("setup: open the file without delete sharing")
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn transient() -> io::Error {
        io::Error::other("transient")
    }

    fn is_transient(error: &io::Error) -> bool {
        error.to_string() == "transient"
    }

    #[test]
    fn a_transient_failure_is_retried_until_the_call_succeeds() {
        let attempts = Cell::new(0);
        let result = retry_transient(
            || {
                attempts.set(attempts.get() + 1);
                if attempts.get() < 4 {
                    Err(transient())
                } else {
                    Ok(attempts.get())
                }
            },
            is_transient,
            Duration::from_secs(10),
        );
        assert_eq!(result.unwrap(), 4);
    }

    #[test]
    fn any_other_failure_is_returned_after_one_attempt() {
        let attempts = Cell::new(0);
        let result: io::Result<()> = retry_transient(
            || {
                attempts.set(attempts.get() + 1);
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            },
            is_transient,
            Duration::from_secs(10),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(attempts.get(), 1, "a permanent failure must not be retried");
    }

    #[test]
    fn a_failure_that_outlasts_the_budget_is_returned_once_it_is_spent() {
        let budget = Duration::from_millis(200);
        let attempts: std::cell::RefCell<Vec<Instant>> = Default::default();
        let started = Instant::now();
        let result: io::Result<()> = retry_transient(
            || {
                attempts.borrow_mut().push(Instant::now());
                Err(transient())
            },
            is_transient,
            budget,
        );
        let elapsed = started.elapsed();
        assert!(is_transient(&result.unwrap_err()));
        assert!(
            elapsed >= budget,
            "the last attempt must run at the deadline, not before it: {elapsed:?}"
        );
        // The deadline is at most `budget` after the first attempt, so every
        // attempt but the last starts before this mark, however the machine
        // stalls; an attempt the retry made past its deadline would not.
        let attempts = attempts.borrow();
        let late = attempts
            .iter()
            .filter(|&&at| at >= attempts[0] + budget)
            .count();
        assert!(
            late <= 1,
            "the retry must stop at the first attempt past its deadline: {late} of {} attempts \
             started past it",
            attempts.len()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn nothing_is_a_sharing_violation_off_windows() {
        // 32 and 33 are Windows' sharing and lock violations, and EPIPE and
        // EDOM here: neither may be retried.
        assert!(!is_sharing_violation(&io::Error::from_raw_os_error(32)));
        assert!(!is_sharing_violation(&io::Error::from_raw_os_error(33)));
    }

    #[cfg(windows)]
    #[test]
    fn sharing_and_lock_violations_are_transient_and_access_denied_is_not() {
        assert!(is_sharing_violation(&io::Error::from_raw_os_error(32)));
        assert!(is_sharing_violation(&io::Error::from_raw_os_error(33)));
        // ERROR_ACCESS_DENIED: see the module docs for why it is not retried.
        assert!(!is_sharing_violation(&io::Error::from_raw_os_error(5)));
    }

    #[cfg(not(windows))]
    #[test]
    fn nothing_is_a_held_rename_failure_off_windows() {
        // 5 is ERROR_ACCESS_DENIED on Windows and EIO here.
        for code in [5, 32, 33] {
            assert!(!is_held_rename_failure(&io::Error::from_raw_os_error(code)));
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn no_rename_over_is_denied_for_an_undeletable_file_off_windows() {
        // 5 is ERROR_ACCESS_DENIED on Windows and EIO here; 13 is EACCES.
        for code in [5, 13] {
            assert!(!is_denied_rename_over(&io::Error::from_raw_os_error(code)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_access_denied_is_a_denied_rename_over() {
        assert!(is_denied_rename_over(&io::Error::from_raw_os_error(5)));
        // A sharing or lock violation is a handle's hold, which is waited out.
        for code in [2, 32, 33] {
            assert!(!is_denied_rename_over(&io::Error::from_raw_os_error(code)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_rename_over_a_held_destination_is_transient() {
        // MoveFileExW reports a held destination as ERROR_ACCESS_DENIED, so a
        // rename retries it where an unlink does not.
        for code in [5, 32, 33] {
            assert!(is_held_rename_failure(&io::Error::from_raw_os_error(code)));
        }
        assert!(!is_held_rename_failure(&io::Error::from_raw_os_error(2)));
    }

    /// What a call refused by a real hold saw: each refusal's OS error, and
    /// when the test released the hold, counted from the first attempt.
    #[cfg(windows)]
    #[derive(Debug, Default)]
    struct HeldAttempts {
        refusals: Vec<Option<i32>>,
        released_after: Option<Duration>,
    }

    /// Run `op` once per attempt under a real hold `held` on its file, and
    /// release the hold when the second refusal is seen: the release follows
    /// the event the retry depends on, not a timer, so a stalled machine
    /// delays both alike.
    #[cfg(windows)]
    fn release_on_second_refusal<T>(
        held: std::fs::File,
        mut op: impl FnMut() -> io::Result<T>,
    ) -> (
        impl FnMut() -> io::Result<T>,
        std::rc::Rc<std::cell::RefCell<HeldAttempts>>,
    ) {
        let started = Instant::now();
        let attempts = std::rc::Rc::new(std::cell::RefCell::new(HeldAttempts::default()));
        let seen = std::rc::Rc::clone(&attempts);
        let mut held = Some(held);
        let attempt = move || {
            let result = op();
            if let Err(error) = &result {
                let mut seen = seen.borrow_mut();
                seen.refusals.push(error.raw_os_error());
                if seen.refusals.len() == 2 && held.take().is_some() {
                    seen.released_after = Some(started.elapsed());
                }
            }
            result
        };
        (attempt, attempts)
    }

    #[cfg(windows)]
    #[test]
    fn a_held_unlink_is_retried_until_the_hold_is_released() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("held");
        std::fs::write(&path, b"bytes").unwrap();
        let held = hold_without_delete_sharing(&path);
        let (unlink, attempts) = release_on_second_refusal(held, || std::fs::remove_file(&path));

        let started = Instant::now();
        let removed = retry_transient(unlink, is_sharing_violation, crate::byte::HELD_FILE_WAIT);
        let elapsed = started.elapsed();

        let attempts = attempts.borrow();
        if let Err(error) = removed {
            panic!(
                "the unlink must succeed once the hold is released, and failed after {elapsed:?} \
                 of retrying with {error:?}; {attempts:?}"
            );
        }
        assert!(
            attempts.refusals.len() >= 2,
            "setup: the hold must refuse the unlink: {attempts:?}"
        );
        assert!(
            attempts
                .refusals
                .iter()
                .all(|code| is_sharing_violation(&io::Error::from_raw_os_error(code.unwrap_or(0)))),
            "a hold without delete sharing refuses an unlink with a sharing violation: {attempts:?}"
        );
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_rename_waits_out_a_hold_until_it_is_released() {
        let temp = tempfile::tempdir().unwrap();
        let from = temp.path().join("pending");
        let to = temp.path().join("published");
        std::fs::write(&from, b"bytes").unwrap();
        let held = hold_without_delete_sharing(&from);
        let (rename, attempts) = release_on_second_refusal(held, || std::fs::rename(&from, &to));

        let started = Instant::now();
        let renamed = waiting_out_held_renames(&from, &to, crate::byte::HELD_FILE_WAIT, rename);
        let elapsed = started.elapsed();

        let attempts = attempts.borrow();
        if let Err(error) = renamed {
            panic!(
                "the rename must succeed once the hold is released, and failed after {elapsed:?} \
                 with {error}; {attempts:?}"
            );
        }
        assert!(
            attempts.refusals.len() >= 2,
            "setup: the hold must refuse the rename: {attempts:?}"
        );
        assert!(to.exists() && !from.exists());
    }

    #[test]
    fn a_rename_that_fails_for_another_reason_names_both_paths_after_one_attempt() {
        let temp = tempfile::tempdir().unwrap();
        let from = temp.path().join("missing");
        let to = temp.path().join("published");
        let attempts = Cell::new(0);
        let error = waiting_out_held_renames(&from, &to, crate::byte::HELD_FILE_WAIT, || {
            attempts.set(attempts.get() + 1);
            std::fs::rename(&from, &to)
        })
        .expect_err("a rename of a missing file must fail");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            attempts.get(),
            1,
            "a failure that is not a hold is not retried"
        );
        let message = error.to_string();
        assert!(
            message.contains(&from.display().to_string())
                && message.contains(&to.display().to_string()),
            "the error must name both paths: {message}"
        );
    }
}
