// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The rename a CAS replace makes over the old file, and what the replace
//! does when Windows will not delete that file.
//!
//! Renaming over a file deletes the file that was there, and Windows refuses
//! to delete a file while a section of it is in use: an image section for as
//! long as it is mapped, and a data section whose cached pages the file
//! system cannot purge. Microsoft documents that conflict for the sections a
//! scanner's filter driver creates with `FltCreateSectionForDataScan`. A
//! section needs no open handle, so the old file still opens with `DELETE`
//! access while every rename over it fails with `ERROR_ACCESS_DENIED`, from
//! `MoveFileExW` and from the POSIX-semantics rename alike, for as long as
//! the section lives. Nothing bounds that by the publication's held-file
//! wait.
//!
//! Renaming the old file itself deletes nothing, and Windows renames a file
//! whose section is in use. So when the rename over is denied,
//! [`rename_over_or_set_aside`] moves the old file to a name of its own in
//! the instance staging dir and links the publication's copy at the vacated
//! CAS path, the link a fresh publication makes. A destination another
//! handle holds without `FILE_SHARE_DELETE` reports the same code, and
//! refuses the move too: the old file then stays where it is and the denial
//! is returned, for the publication to wait out off the lock.
//!
//! Only a regular file is set aside. Anything else at the path, such as a
//! directory in a damaged cache, stays where it is and the denial is
//! returned: the staging dir's removal would delete its contents with it.
//!
//! Between the move and the link the CAS path names no file. Both run under
//! the write lock, and the file that was there is one no read serves (its
//! key is tombstoned, or its size is wrong), so a reader in that window gets
//! a miss, as it would have from the old file. Neither it nor a sibling's
//! recovery drops a row for what it saw there: each looks for the file again
//! under the write lock before it deletes the row (see
//! `drop_row_of_missing_blob`), and by then the link is made. That holds for
//! processes of a release with that recheck. A process of an older release
//! sharing the index deletes the row without it, so its recovery or read
//! landing in the window can drop the republished row, and its recovery can
//! then unlink the republished file when no other row names the key: the
//! target is refetched. A crash in the window leaves the path empty, which
//! recovery and the next publication of the key treat as any missing file,
//! and the old file inside a staging dir that settling removes whole.
//!
//! The file set aside is unlinked at once when the section is already gone.
//! Otherwise it stays in the staging dir, which the cache's drop removes, or
//! the next recovery when the drop cannot, as for a staged file of a failed
//! fill (see `crate::fs_retry`).

use std::path::{Path, PathBuf};
use std::{fs, io};

use crate::fs_retry::is_denied_rename_over;

/// Extension of the name a CAS file is set aside under. It replaces the
/// marker's own `pub`, so the name is unique to the publication and is never
/// mistaken for a marker.
pub(super) const CAS_SET_ASIDE_EXTENSION: &str = "aside";

/// The operation a failed rename over is reported as.
const RENAME_OVER: &str = "rename replacement over destination";

/// The operation a failed link at the path a set-aside vacated is reported as.
const LINK_AT_VACATED_PATH: &str = "link marker at the CAS path its old file was moved from";

/// Why [`rename_over_or_set_aside`] failed.
#[derive(Debug)]
pub(super) struct ReplaceFailure {
    /// The operation that failed, for the diagnostic.
    pub(super) operation: &'static str,
    /// That operation's error, which decides whether the publication waits
    /// and tries again.
    pub(super) error: io::Error,
    /// The move aside a denied rename over was answered with, when it was
    /// refused too: the staging name the old file could not be moved to, and
    /// the move's error.
    pub(super) refused_move: Option<(PathBuf, io::Error)>,
}

impl ReplaceFailure {
    fn new(operation: &'static str, error: io::Error) -> Self {
        Self {
            operation,
            error,
            refused_move: None,
        }
    }
}

/// How much of a CAS key a log event carries: enough to correlate events.
const KEY_PREFIX_LEN: usize = 12;

/// Rename `replacement`, a second name of the publication marker `staged`,
/// over the CAS file at `dest`. When the rename is denied because the old
/// file cannot be deleted, set the old file aside and link `staged` at
/// `dest` instead; see the module docs.
///
/// On failure the old file is at `dest`, unless it was set aside and neither
/// the link nor the move back succeeded: the path is then empty, and the
/// error says so.
pub(super) fn rename_over_or_set_aside(
    staged: &Path,
    replacement: &Path,
    dest: &Path,
) -> Result<(), ReplaceFailure> {
    let denied = match rename_over(replacement, dest) {
        Ok(()) => {
            #[cfg(test)]
            record_outcome("the rename of the replacement to the CAS path succeeded".to_owned());
            return Ok(());
        }
        Err(error) => error,
    };
    let is_file = || fs::symlink_metadata(dest).is_ok_and(|metadata| metadata.is_file());
    if !cannot_delete_destination(&denied) || !is_file() {
        return Err(ReplaceFailure::new(RENAME_OVER, denied));
    }
    let aside = staged.with_extension(CAS_SET_ASIDE_EXTENSION);
    if let Err(refused) = fs::rename(dest, &aside) {
        // The denial still decides whether the publication waits; the move's
        // own error only says why the old file is still there.
        return Err(ReplaceFailure {
            refused_move: Some((aside, refused)),
            ..ReplaceFailure::new(RENAME_OVER, denied)
        });
    }
    #[cfg(test)]
    fire_window_seam(dest);
    if let Err(link) = fs::hard_link(staged, dest) {
        let error = match fs::rename(&aside, dest) {
            Ok(()) => link,
            Err(restore) => io::Error::new(
                link.kind(),
                format!(
                    "the old file was set aside at {} and the publication's copy could not \
                     be linked in its place ({link}), nor the old file moved back ({restore})",
                    aside.display()
                ),
            ),
        };
        return Err(ReplaceFailure::new(LINK_AT_VACATED_PATH, error));
    }
    let _ = fs::remove_file(replacement);
    let unlink = fs::remove_file(&aside);
    #[cfg(test)]
    record_outcome(match &unlink {
        Ok(()) => format!(
            "set the old file aside at {} and unlinked it there",
            aside.display()
        ),
        Err(error) => format!(
            "set the old file aside at {}, whose unlink failed: {error} (raw OS error {:?})",
            aside.display(),
            error.raw_os_error()
        ),
    });
    let unlinked = unlink.is_ok();
    tracing::info!(
        cache.cas_key.prefix = %key_prefix(staged),
        unlinked,
        "cache publication set aside a CAS file it was denied the rename over"
    );
    tracing::debug!(
        path = %dest.display(),
        set_aside = %aside.display(),
        "cache publication set a CAS file aside"
    );
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// How the last successful [`rename_over_or_set_aside`] on this thread
    /// published, for a test's failure message.
    static LAST_OUTCOME: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn record_outcome(outcome: String) {
    LAST_OUTCOME.with(|last| *last.borrow_mut() = Some(outcome));
}

/// How the last successful replace on this thread published, if one has
/// since the previous call: whether the rename of the replacement to the CAS
/// path succeeded (which does not show that a file was still there), or the
/// file there was set aside, and what the unlink of the file set aside
/// returned. Read
/// by the Windows test that maps the old file as an image.
#[cfg(all(test, windows))]
pub(crate) fn take_last_outcome() -> Option<String> {
    LAST_OUTCOME.with(|last| last.borrow_mut().take())
}

/// The first characters of the CAS key that leads the marker's name,
/// `<cas_key>.<n>.pub`.
fn key_prefix(staged: &Path) -> String {
    let name = staged
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let key = name.split('.').next().unwrap_or_default();
    key.chars().take(KEY_PREFIX_LEN).collect()
}

/// Whether a rename over a CAS file failed in the way setting the old file
/// aside gets past: see [`is_denied_rename_over`]. Off Windows a test's
/// `deny_cas_rename_over` counts as that failure too.
fn cannot_delete_destination(error: &io::Error) -> bool {
    #[cfg(all(test, not(windows)))]
    if error
        .get_ref()
        .is_some_and(|inner| inner.is::<SeamUndeletable>())
    {
        return true;
    }
    is_denied_rename_over(error)
}

/// Rename `replacement` over `dest`, unless a test's `deny_cas_rename_over`
/// denies it.
fn rename_over(replacement: &Path, dest: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some(denials) = DENIED_RENAMES_OVER.lock().ok().and_then(|denied| {
        denied
            .iter()
            .find(|denial| denial.path == dest)
            .map(|denial| std::sync::Arc::clone(&denial.denials))
    }) {
        denials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return Err(seam_denial());
    }
    fs::rename(replacement, dest)
}

/// Called by a test's `deny_cas_rename_over_pausing` in the set-aside's
/// window: the old file is moved, and nothing is linked at the path yet.
#[cfg(test)]
type WindowSeam = std::sync::Arc<dyn Fn() + Send + Sync>;

/// A CAS path whose rename over [`rename_over`] denies.
#[cfg(test)]
struct RenameOverDenial {
    path: std::path::PathBuf,
    /// How many renames over the path it has denied.
    denials: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    window: Option<WindowSeam>,
}

/// The denials in force, keyed by absolute path under each test's own temp
/// dir.
#[cfg(test)]
static DENIED_RENAMES_OVER: std::sync::Mutex<Vec<RenameOverDenial>> =
    std::sync::Mutex::new(Vec::new());

/// Run the window seam of `dest`'s denial, if it has one, with the registry
/// unlocked.
#[cfg(test)]
fn fire_window_seam(dest: &Path) {
    let seam = DENIED_RENAMES_OVER.lock().ok().and_then(|denied| {
        denied
            .iter()
            .find(|denial| denial.path == dest)
            .and_then(|denial| denial.window.clone())
    });
    if let Some(seam) = seam {
        seam();
    }
}

/// The error a test's denial fails the rename over with. On Windows it is
/// the system's own code, so a publication still waits out a real hold that
/// refuses the move aside.
#[cfg(test)]
fn seam_denial() -> io::Error {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        io::Error::from_raw_os_error(ERROR_ACCESS_DENIED)
    }
    #[cfg(not(windows))]
    {
        io::Error::new(io::ErrorKind::PermissionDenied, SeamUndeletable)
    }
}

/// What a test's denial carries off Windows, where no OS error means a file
/// that cannot be deleted; [`cannot_delete_destination`] accepts it.
#[cfg(all(test, not(windows)))]
#[derive(Debug)]
struct SeamUndeletable;

#[cfg(all(test, not(windows)))]
impl std::fmt::Display for SeamUndeletable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rename over denied by a test")
    }
}

#[cfg(all(test, not(windows)))]
impl std::error::Error for SeamUndeletable {}

/// Deny every rename over the CAS file at `path`, as Windows does while a
/// section of the file is in use, until the returned guard drops. Only the
/// rename over is denied: the file can still be moved and unlinked.
#[cfg(test)]
pub(crate) fn deny_cas_rename_over(path: &Path) -> DeniedCasRenameOver {
    register_denial(path, None)
}

/// [`deny_cas_rename_over`], calling `window` on the publishing thread each
/// time a set-aside has moved the old file and not yet linked the new one.
#[cfg(test)]
pub(crate) fn deny_cas_rename_over_pausing(
    path: &Path,
    window: impl Fn() + Send + Sync + 'static,
) -> DeniedCasRenameOver {
    register_denial(path, Some(std::sync::Arc::new(window)))
}

#[cfg(test)]
fn register_denial(path: &Path, window: Option<WindowSeam>) -> DeniedCasRenameOver {
    let denials = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    DENIED_RENAMES_OVER
        .lock()
        .expect("denied renames lock")
        .push(RenameOverDenial {
            path: path.to_path_buf(),
            denials: std::sync::Arc::clone(&denials),
            window,
        });
    DeniedCasRenameOver {
        path: path.to_path_buf(),
        denials,
    }
}

/// Guard from [`deny_cas_rename_over`]: renames over its path run again once
/// it drops.
#[cfg(test)]
pub(crate) struct DeniedCasRenameOver {
    path: std::path::PathBuf,
    denials: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl DeniedCasRenameOver {
    /// How many renames over the path this guard has denied.
    pub(crate) fn denials(&self) -> usize {
        self.denials.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl Drop for DeniedCasRenameOver {
    fn drop(&mut self) {
        if let Ok(mut denied) = DENIED_RENAMES_OVER.lock()
            && let Some(index) = denied.iter().position(|denial| denial.path == self.path)
        {
            denied.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::byte::{CAS_REPLACEMENT_EXTENSION, HELD_FILE_WAIT, is_held, replace_cas_file};
    use crate::fs_retry::retry_transient;

    /// The bytes the CAS file holds before a replace.
    const OLD_BYTES: &[u8] = b"old, corrupt bytes";

    /// The bytes the publication's staged copy holds.
    const NEW_BYTES: &[u8] = b"the publication's own staged copy";

    /// A CAS file holding [`OLD_BYTES`] and a publication marker holding
    /// [`NEW_BYTES`], as `replace_cas_file` finds them. Returns the marker
    /// and the CAS file.
    fn replace_fixture(root: &Path) -> (PathBuf, PathBuf) {
        let dest = root.join("blob");
        fs::write(&dest, OLD_BYTES).unwrap();
        let staged = root.join("blob.0.pub");
        fs::write(&staged, NEW_BYTES).unwrap();
        (staged, dest)
    }

    /// Run `attempt` again while it is refused the way a scanner's hold on a
    /// freshly written file refuses it, as a publication does. Off Windows
    /// nothing is a hold, and it runs once.
    fn waiting_out_holds<T>(attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        retry_transient(attempt, is_held, HELD_FILE_WAIT)
    }

    #[test]
    fn a_denied_rename_over_sets_the_old_file_aside_and_links_the_copy() {
        let temp = tempfile::tempdir().unwrap();
        let (staged, dest) = replace_fixture(temp.path());

        let denied = deny_cas_rename_over(&dest);
        let replaced = waiting_out_holds(|| {
            replace_cas_file(&staged, &dest, true).map_err(|failure| failure.error)
        });

        assert!(
            denied.denials() >= 1,
            "setup: the replace met the denial: {replaced:?}"
        );
        // A hold that refused the move aside brings the replace back here.
        #[cfg(not(windows))]
        assert_eq!(denied.denials(), 1, "the set-aside needs one try");
        replaced.expect("a replace denied only the rename over must set the old file aside");
        assert_eq!(fs::read(&dest).unwrap(), NEW_BYTES);
        assert!(
            same_file::is_same_file(&staged, &dest).unwrap(),
            "the marker and the CAS path name one file, as after a fresh link"
        );
        // Elsewhere a scanner can hold either name for a moment.
        #[cfg(unix)]
        {
            assert!(
                !staged.with_extension(CAS_REPLACEMENT_EXTENSION).exists(),
                "the replace must remove the name it made for the rename over"
            );
            assert!(
                !staged.with_extension(CAS_SET_ASIDE_EXTENSION).exists(),
                "nothing uses the old file, so setting it aside must unlink it"
            );
        }
    }

    #[test]
    fn an_old_file_that_cannot_be_moved_either_stays_and_the_denial_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        let (staged, dest) = replace_fixture(temp.path());
        // A directory with an entry: no rename of a file replaces it.
        let aside = staged.with_extension(CAS_SET_ASIDE_EXTENSION);
        fs::create_dir(&aside).unwrap();
        fs::write(aside.join("entry"), b"").unwrap();

        let denied = deny_cas_rename_over(&dest);
        let failure = replace_cas_file(&staged, &dest, true)
            .expect_err("a replace that can neither rename over nor move the old file fails");

        assert_eq!(denied.denials(), 1);
        assert_eq!(
            failure.error.kind(),
            io::ErrorKind::PermissionDenied,
            "the denied rename's error decides whether the publication waits"
        );
        let error = failure.into_publication_error(&dest, Duration::ZERO);
        assert!(
            error.message().contains(RENAME_OVER),
            "the error must be the denied rename's own: {error:?}"
        );
        assert!(
            error.message().contains("moved aside")
                && error.message().contains(&aside.display().to_string()),
            "the error must say the move aside was refused, and name where to: {error:?}"
        );
        assert_eq!(
            fs::read(&dest).unwrap(),
            OLD_BYTES,
            "a failed replace must leave the old file"
        );
        assert_eq!(fs::read(&staged).unwrap(), NEW_BYTES);
        // Elsewhere a scanner can hold the name for a moment.
        #[cfg(unix)]
        assert!(
            !staged.with_extension(CAS_REPLACEMENT_EXTENSION).exists(),
            "a failed replace must remove its temporary name"
        );
    }

    #[test]
    fn a_directory_at_the_cas_path_is_left_there_and_the_denial_is_reported() {
        // Set aside, it would sit in the staging dir until that dir's removal
        // deleted everything in it.
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("blob");
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("entry"), b"kept").unwrap();
        let staged = temp.path().join("blob.0.pub");
        fs::write(&staged, NEW_BYTES).unwrap();
        let replacement = staged.with_extension(CAS_REPLACEMENT_EXTENSION);
        fs::hard_link(&staged, &replacement).unwrap();

        let denied = deny_cas_rename_over(&dest);
        let failure = rename_over_or_set_aside(&staged, &replacement, &dest)
            .expect_err("a directory at the CAS path must fail the replace");

        assert_eq!(denied.denials(), 1);
        assert_eq!(failure.operation, RENAME_OVER, "{failure:?}");
        assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            failure.refused_move.is_none(),
            "no move may be tried: {failure:?}"
        );
        assert_eq!(
            fs::read(dest.join("entry")).unwrap(),
            b"kept",
            "the directory and what it holds must stay at the CAS path"
        );
        assert!(
            !staged.with_extension(CAS_SET_ASIDE_EXTENSION).exists(),
            "nothing may be moved into the staging dir"
        );
    }

    #[test]
    fn a_link_that_fails_after_the_move_puts_the_old_file_back_and_is_reported_as_itself() {
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("blob");
        fs::write(&dest, OLD_BYTES).unwrap();
        // No marker by this name, so the link at the vacated path fails.
        let staged = temp.path().join("blob.0.pub");
        let replacement = staged.with_extension(CAS_REPLACEMENT_EXTENSION);
        fs::write(&replacement, NEW_BYTES).unwrap();

        let denied = deny_cas_rename_over(&dest);
        // A scanner's hold on the old file refuses the move, not the link.
        let mut operation = "";
        let error = waiting_out_holds(|| {
            rename_over_or_set_aside(&staged, &replacement, &dest).map_err(|failure| {
                operation = failure.operation;
                failure.error
            })
        })
        .expect_err("a set-aside whose link fails must fail the replace");

        assert!(denied.denials() >= 1);
        assert_eq!(
            operation, LINK_AT_VACATED_PATH,
            "the failure must name the link, not the denied rename: {error:?}"
        );
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error.raw_os_error().is_some(),
            "the link's own OS error must be kept: {error:?}"
        );
        assert_eq!(
            fs::read(&dest).unwrap(),
            OLD_BYTES,
            "the old file must be back at the CAS path"
        );
        assert!(
            !staged.with_extension(CAS_SET_ASIDE_EXTENSION).exists(),
            "moving the old file back must leave nothing set aside"
        );
    }
}
