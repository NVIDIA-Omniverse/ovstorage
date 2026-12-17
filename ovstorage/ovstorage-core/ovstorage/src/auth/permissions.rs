// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Owner-only access to the auth directory and its database.
//!
//! This is the whole of the protection the credential store offers against
//! the threat model it was ruled against: another OS user on the same box,
//! and the bytes not landing in a backup or disk image someone else can read.
//! The secret store did not provide it — on Linux it resolved to kernel
//! keyutils, and the standalone C host had no store at all — and nothing
//! under `auth/` set a mode before the bytes moved into sqlite.
//!
//! Two cases, and the second is the one that bites. Creating a fresh
//! directory owner-only is straightforward. But an operator who already runs
//! with `OVSTORAGE_AUTH_DIR` has a directory and an `auth.sqlite` created at
//! whatever the umask was, commonly `0755` and `0644`, and this release is
//! the one that starts writing credential *bytes* into that file. Opening it
//! without correcting the mode would publish them. So both paths harden, and
//! they harden before the schema is created or a secret is written.

use std::path::Path;

use ovstorage_plugin::Result;
// Only the unix arm raises these directly; the Windows arm has its own
// imports inside `windows_impl`, so an ungated import here is unused there
// and `-D warnings` refuses it.
#[cfg(unix)]
use ovstorage_plugin::{Error, ErrorCode};

/// Create `dir` if absent and make it reachable only by its owner.
///
/// On unix, a directory already at `dir` — there before the call, or created
/// by a sibling process while this call was creating it — is used only once it
/// is established to be a real directory, not a symbolic link or a file, that
/// this user owns; its mode is then narrowed to `0700`. Those are the C host's
/// `ovc_private_dir_ensure` rules, so whichever host creates the shared auth
/// directory, the other accepts it on the same terms.
///
/// # Errors
///
/// - [`ovstorage_plugin::ErrorCode::StateRootUnavailable`] — the directory
///   cannot be created, or its permissions cannot be read or set; or, on unix,
///   what is at `dir` is a symbolic link, is not a directory, or is owned by
///   another user.
pub(super) fn create_private_dir(dir: &Path) -> Result<()> {
    create_private_dir_with(dir, || {})
}

/// [`create_private_dir`], running `before_leaf_create` immediately before the
/// leaf directory is created, so a test can have another process create it
/// first.
fn create_private_dir_with(dir: &Path, before_leaf_create: impl FnOnce()) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::ErrorKind;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        // The absence check is an `lstat`, not `Path::exists`. `exists`
        // follows links, so a dangling link would read as nothing there, the
        // `mkdir` below would then fail on the link with "File exists", and
        // the caller would be told setup failed rather than that a link is in
        // the way.
        let metadata = match std::fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // The parents first, at the umask's mode. `DirBuilder::mode`
                // carries to every component `recursive(true)` creates, so
                // building the whole path in one call would also tighten
                // `/var/lib/ovstorage` or a fresh `~/.local` to 0700 — ordinary
                // data directories this change has no mandate to narrow.
                if let Some(parent) = dir.parent() {
                    std::fs::create_dir_all(parent).map_err(super::map_io)?;
                }
                // The leaf is created 0700 rather than created-then-chmod'd:
                // between the two there is a window in which it is
                // traversable, and a process that wins it can open a handle
                // that survives the chmod.
                before_leaf_create();
                match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                    Ok(()) => return Ok(()),
                    // Something appeared between the `lstat` and the `mkdir`.
                    // Every process running as this user shares one auth
                    // directory, so on a fresh account a CLI, a broker and
                    // Kit started together all race to create it, and all but
                    // one of them land here. Failing them would turn an
                    // ordinary start-up into `StateRootUnavailable` while the
                    // directory they wanted sits there. So whatever won is
                    // judged exactly as a directory found before the call
                    // would be, by the checks below: a sibling's directory
                    // passes them (narrowed to 0700 if its creator's mode was
                    // looser), and a link or file raced in is refused just as
                    // it would have been had it been planted earlier.
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                        std::fs::symlink_metadata(dir).map_err(super::map_io)?
                    }
                    Err(error) => return Err(super::map_io(error)),
                }
            }
            Err(error) => return Err(super::map_io(error)),
        };
        // Pre-existing. Before touching its mode, establish that it is ours
        // and is a directory rather than a link to one.
        //
        // This matters because the no-home fallback puts the auth directory
        // under the shared temporary directory at a name derived from the
        // user id — fully predictable, in a world-writable place. Anyone can
        // create it first. Left unchecked, a symlink planted there is
        // followed by both the `set_permissions` below and the database open
        // that follows, so an attacker chooses a directory the victim owns,
        // has it narrowed to `0700`, and has `auth.sqlite` created inside it.
        // `symlink_metadata` does not follow, so the link is seen as a link.
        //
        // The home-directory paths cannot be attacked this way — their parent
        // is already the user's own — but the check is cheap and refusing a
        // directory owned by someone else is right on every path.
        if metadata.file_type().is_symlink() {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!(
                    "the auth directory {} is a symbolic link; refusing to follow it, \
                     because doing so would apply owner-only permissions to, and write \
                     credentials into, whatever it points at",
                    dir.display()
                ),
            ));
        }
        // A file is refused here rather than left for the database open to
        // trip over. That would surface as an sqlite error about a path under
        // it, after the `set_permissions` below had already narrowed the mode
        // of a file this call never meant to touch.
        if !metadata.is_dir() {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!(
                    "the auth directory {} exists but is not a directory; refusing to \
                     use it or change its permissions",
                    dir.display()
                ),
            ));
        }
        if metadata.uid() != unsafe { libc::getuid() } {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!(
                    "the auth directory {} is owned by uid {} rather than this user; \
                     refusing to store credentials in a directory another account controls",
                    dir.display(),
                    metadata.uid()
                ),
            ));
        }
        let current = std::fs::metadata(dir).map_err(super::map_io)?.permissions();
        if current.mode() & 0o777 != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(super::map_io)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if !dir.exists() {
            before_leaf_create();
            std::fs::create_dir_all(dir).map_err(super::map_io)?;
        }
        windows_impl::restrict_to_owner(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        before_leaf_create();
        std::fs::create_dir_all(dir).map_err(super::map_io)?;
        Ok(())
    }
}

/// Make `path` readable and writable only by its owner.
///
/// Called before the database is populated, and on every open rather than
/// only on the one that creates it, so a file left permissive by an earlier
/// release is corrected rather than inherited.
///
/// # Errors
///
/// - [`ovstorage_plugin::ErrorCode::StateRootUnavailable`] — the file's
///   permissions cannot be read or set.
pub(super) fn restrict_file_to_owner(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let current = std::fs::metadata(path)
            .map_err(super::map_io)?
            .permissions();
        if current.mode() & 0o777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(super::map_io)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_impl::restrict_to_owner(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;

    use ovstorage_plugin::{Error, ErrorCode, Result};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
        SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    /// Windows has no umask, so an owner-only ACL is real code rather than a
    /// mode argument.
    ///
    /// The trustee is read back off the object itself rather than from the
    /// process token. The object was just created by this process, so its
    /// owner already *is* the account to grant — and reading it needs only the
    /// `Win32_Security*` surface this crate already enables for
    /// `file::owner`, where the same call shape is in use.
    ///
    /// The DACL is applied as protected. Without that the object keeps
    /// inheriting its parent's entries, so an inherited "Users" grant would
    /// survive the single entry added here and the result would read as
    /// owner-only while granting more.
    pub(super) fn restrict_to_owner(path: &Path) -> Result<()> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);

        let mut owner: PSID = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `owner` points into `descriptor`,
        // which the call allocates on success and which is freed below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor as *mut _ as *mut _,
            )
        };
        if status != ERROR_SUCCESS || owner.is_null() {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!("failed to read the owner of {}", path.display()),
            ));
        }

        let result = apply_owner_only(&wide, owner, path);
        // SAFETY: `descriptor` was LocalAlloc'd by the call above, and
        // `owner` points inside it, so neither is used after this.
        unsafe { LocalFree(descriptor as HLOCAL) };
        result
    }

    fn apply_owner_only(wide: &[u16], owner: PSID, path: &Path) -> Result<()> {
        let mut access = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: owner as *mut u16,
            },
        };

        let mut acl: *mut ACL = std::ptr::null_mut();
        // SAFETY: one initialised entry in, a LocalAlloc'd ACL out, freed on
        // every path below.
        let status = unsafe { SetEntriesInAclW(1, &mut access, std::ptr::null_mut(), &mut acl) };
        if status != ERROR_SUCCESS {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!("failed to build an owner-only ACL for {}", path.display()),
            ));
        }

        // SAFETY: `wide` is NUL-terminated and `acl` is the ACL just built.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: `acl` came from `SetEntriesInAclW`, which LocalAlloc's it.
        unsafe { LocalFree(acl as HLOCAL) };

        if status != ERROR_SUCCESS {
            return Err(Error::new(
                ErrorCode::StateRootUnavailable,
                format!("failed to apply an owner-only ACL to {}", path.display()),
            ));
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    //! Two processes starting together on a fresh account race to create the
    //! auth directory, and the loser must not fail.
    //!
    //! `create_private_dir` decides "absent" with a check that follows links,
    //! then makes the leaf with a plain `mkdir`. When a sibling process (a CLI,
    //! a broker and Kit launched at once, or two test binaries sharing one
    //! fresh `HOME`) creates the directory between the check and the `mkdir`,
    //! the `mkdir` reports "File exists" and setup fails with
    //! `StateRootUnavailable`, although the directory the caller wanted is
    //! now there.
    //!
    //! The fix treats "already exists" as "verify it like any directory that
    //! was there before the call": refuse a symbolic link, refuse a directory
    //! another uid owns, refuse something that is not a directory, and narrow
    //! the mode to 0700. The absence check uses `lstat`, so a dangling link
    //! is seen as a link rather than as nothing.
    //!
    //! The seam `create_private_dir_with` runs a closure immediately before the
    //! leaf `mkdir`, so each test plays the sibling there, deterministically.
    //! Every path is nested two levels under a fresh tempdir, so the call also
    //! has to create the parents before it reaches the leaf.
    //!
    //! A directory owned by another uid is not covered here: planting one
    //! needs `chown`, which only root can do, and a test that skips itself
    //! when not root proves nothing on the machines that run it.

    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::*;

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// `<tempdir>/state/ovstorage/auth`, with nothing below the tempdir yet.
    fn nested_auth_dir(parent: &tempfile::TempDir) -> PathBuf {
        parent.path().join("state").join("ovstorage").join("auth")
    }

    /// Run `create_private_dir_with` with `racer` playing the sibling process
    /// in the window before the leaf `mkdir`, and insist the window was
    /// reached, so a test cannot pass without having raced anything.
    fn create_with_racer(dir: &Path, racer: impl FnOnce(&Path)) -> Result<()> {
        let ran = Cell::new(false);
        let result = create_private_dir_with(dir, || {
            ran.set(true);
            racer(dir);
        });
        assert!(
            ran.get(),
            "the seam never ran before the leaf mkdir, so this test raced nothing"
        );
        result
    }

    #[test]
    fn a_sibling_that_creates_the_directory_first_does_not_fail_setup() {
        let parent = tempfile::tempdir().unwrap();
        let dir = nested_auth_dir(&parent);

        let result = create_with_racer(&dir, |dir| {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        });

        if let Err(error) = &result {
            panic!(
                "a directory a sibling created between the absence check and the mkdir \
                 is the directory this call wanted, and must be accepted (#757), but \
                 setup failed: {error}"
            );
        }
        assert!(dir.is_dir(), "the auth directory must exist afterwards");
        assert_eq!(
            mode_of(&dir),
            0o700,
            "the auth directory a sibling created 0700 must still be owner-only"
        );
    }

    #[test]
    fn a_sibling_directory_created_with_a_loose_mode_is_narrowed_to_owner_only() {
        let parent = tempfile::tempdir().unwrap();
        let dir = nested_auth_dir(&parent);

        let result = create_with_racer(&dir, |dir| {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        });

        if let Err(error) = &result {
            panic!(
                "a directory a sibling created (and left 0755) between the absence check \
                 and the mkdir must be verified like any existing one and accepted (#757), \
                 but setup failed: {error}"
            );
        }
        assert_eq!(
            mode_of(&dir),
            0o700,
            "a raced-in auth directory left 0755 must be corrected to 0700 before \
             credentials are written into it"
        );
    }

    #[test]
    fn a_symlink_planted_in_the_window_is_refused_and_its_target_is_untouched() {
        let parent = tempfile::tempdir().unwrap();
        let dir = nested_auth_dir(&parent);
        let target = parent.path().join("someone-elses-dir");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

        let result = create_with_racer(&dir, |dir| {
            std::os::unix::fs::symlink(&target, dir).unwrap();
        });

        let error = match result {
            Ok(()) => panic!(
                "a symbolic link planted between the absence check and the mkdir must be \
                 refused, not accepted as the auth directory"
            ),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            ErrorCode::StateRootUnavailable,
            "a planted symlink must be refused as an unusable state root, got: {error}"
        );
        assert!(
            error.message().contains("symbolic link"),
            "a symlink raced in before the mkdir must be refused as a symbolic link, the \
             same as one that was there before the call, not reported as a failed mkdir \
             (#757); got: {error}"
        );
        assert!(
            fs::symlink_metadata(&dir).unwrap().file_type().is_symlink(),
            "the planted link must be left in place, not replaced"
        );
        assert_eq!(
            mode_of(&target),
            0o755,
            "the link target's mode must not be narrowed through the link"
        );
        assert_eq!(
            fs::read_dir(&target).unwrap().count(),
            0,
            "nothing may be created inside the link target"
        );
    }

    #[test]
    fn a_regular_file_planted_in_the_window_is_refused_as_not_a_directory() {
        let parent = tempfile::tempdir().unwrap();
        let dir = nested_auth_dir(&parent);

        let result = create_with_racer(&dir, |dir| {
            fs::write(dir, b"not a directory").unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o644)).unwrap();
        });

        let error = match result {
            Ok(()) => panic!(
                "a regular file planted between the absence check and the mkdir must be \
                 refused, not accepted as the auth directory"
            ),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            ErrorCode::StateRootUnavailable,
            "a planted regular file must be refused as an unusable state root, got: {error}"
        );
        assert!(
            error
                .message()
                .to_ascii_lowercase()
                .contains("not a directory"),
            "a regular file raced in before the mkdir must be refused because it is not a \
             directory, not reported as a failed mkdir (#757); got: {error}"
        );
        assert!(
            fs::symlink_metadata(&dir).unwrap().file_type().is_file(),
            "the planted file must be left in place"
        );
        assert_eq!(
            mode_of(&dir),
            0o644,
            "the planted file's mode must not be changed"
        );
    }

    #[test]
    fn a_dangling_symlink_already_at_the_path_is_refused_as_a_symbolic_link() {
        let parent = tempfile::tempdir().unwrap();
        let dir = nested_auth_dir(&parent);
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        let missing_target = parent.path().join("not-created-yet");
        std::os::unix::fs::symlink(&missing_target, &dir).unwrap();

        let error = match create_private_dir(&dir) {
            Ok(()) => panic!("a dangling symbolic link at the auth directory must be refused"),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            ErrorCode::StateRootUnavailable,
            "a dangling symlink must be refused as an unusable state root, got: {error}"
        );
        assert!(
            error.message().contains("symbolic link"),
            "the absence check must not follow links: a dangling link is a link, so it \
             must be refused as a symbolic link rather than reported as a failed mkdir \
             (#757); got: {error}"
        );
        assert!(
            !missing_target.exists(),
            "the dangling link's target must not be created by following the link"
        );
    }
}
