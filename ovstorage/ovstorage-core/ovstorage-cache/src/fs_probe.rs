// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Network-filesystem detection for the cache root.
//!
//! The byte cache keeps its SQLite WAL index, its key-lock and lease-owner
//! flocks and its CAS under one `cache_root`. Network filesystems claim
//! `flock` and `fsync` support that does not hold across hosts: WAL shared
//! memory is not coherent between clients, and advisory locks are emulated
//! or per-client, so two hosts can each believe they hold a lock, and one
//! host's recovery can read another's live sentinel as free. Every open of
//! the cache therefore refuses a root this probe calls a network one (see
//! `ByteCache::open_inner`), unless the opener overrides it.
//!
//! # What is detected
//!
//! A relative root is resolved against the working directory first, and a
//! root that does not exist yet is probed through its nearest existing
//! ancestor.
//!
//! - Every platform: a UNC-shaped path (`\\server\share`, `//server/share`,
//!   and the `\\?\UNC\` verbatim form).
//! - Linux: `statfs(2).f_type` of the nearest existing ancestor against NFS,
//!   SMB/CIFS (SMB, SMB2, CIFS), 9P, FUSE (which covers sshfs, s3fs and every
//!   other FUSE filesystem, local ones included), AFS, Lustre, Ceph, GFS2 and
//!   OCFS2. Anything else is local.
//! - macOS: `statfs(2)` of the nearest existing ancestor: a mount without
//!   `MNT_LOCAL` (NFS, SMB, AFP, WebDAV), or one whose type is a FUSE one.
//! - Windows: a drive whose root `GetDriveTypeW` reports as `DRIVE_REMOTE`
//!   (a mapped network drive).
//!
//! Not detected: a Windows `subst` drive, symlink or junction that points
//! at a share (its own drive or volume is local); an overlay mount whose
//! lower layer is a network filesystem (its own type is overlayfs); and
//! every other target, which reports [`FsKind::Unknown`] and is treated as
//! local once the UNC check passes.

use std::path::{Path, PathBuf};

/// Result of a backing-filesystem probe. Refusal lives at the call site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FsKind {
    /// Local filesystem (ext4, btrfs, xfs, apfs, NTFS, ReFS, ...).
    Local,
    /// Networked filesystem (NFS, SMB/CIFS, AFS, WebDAV, 9P, FUSE, ...).
    Network,
    /// Detection was not possible; the caller falls back to the UNC
    /// string check alone.
    Unknown,
}

/// Probe the backing filesystem of `path`, or of its nearest existing
/// ancestor when it does not exist yet; see the module docs for what each
/// platform detects. A relative `path` is resolved against the working
/// directory first, as every filesystem call the open makes resolves it.
pub fn fs_kind(path: &Path) -> FsKind {
    if looks_like_network_unc(path) {
        return FsKind::Network;
    }
    match std::path::absolute(path) {
        Ok(absolute) => fs_kind_of_absolute(&absolute),
        Err(_) => FsKind::Unknown,
    }
}

/// [`fs_kind`] for a path already made absolute: the probe of its nearest
/// existing ancestor, which always exists once the path is absolute (the
/// filesystem root does).
fn fs_kind_of_absolute(path: &Path) -> FsKind {
    if looks_like_network_unc(path) {
        return FsKind::Network;
    }
    let Some(existing) = nearest_existing(path) else {
        return FsKind::Unknown;
    };
    #[cfg(any(test, feature = "test-seams"))]
    if seam::is_network(&existing) {
        return FsKind::Network;
    }
    platform::fs_kind(&existing)
}

/// `path` itself, or the closest ancestor of it that exists: the directory
/// an open of a new `cache_root` creates it under.
fn nearest_existing(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .find(|ancestor| ancestor.exists())
        .map(Path::to_path_buf)
}

/// Detect Windows-style `\\server\share` (including the verbatim
/// `\\?\UNC\server\share`) and POSIX `//server/share` UNC paths by string
/// inspection.
pub fn looks_like_network_unc(path: &Path) -> bool {
    let value = path.to_string_lossy();
    if let Some(verbatim) = value.strip_prefix(r"\\?\") {
        return verbatim
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"));
    }
    value.starts_with("\\\\") || value.starts_with("//")
}

#[cfg(target_os = "linux")]
mod platform {
    use super::FsKind;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const NFS_MAGIC: i64 = 0x6969;
    const CIFS_MAGIC: i64 = 0xff534d42_u32 as i64;
    const SMB_MAGIC: i64 = 0x517B;
    const SMB2_MAGIC: i64 = 0xfe534d42_u32 as i64;
    const V9FS_MAGIC: i64 = 0x01021997;
    const FUSE_MAGIC: i64 = 0x65735546;
    const AFS_MAGIC: i64 = 0x5346414f;
    const LUSTRE_MAGIC: i64 = 0x0BD00BD0;
    const CEPH_MAGIC: i64 = 0x00C36400;
    const GFS2_MAGIC: i64 = 0x01161970;
    const OCFS2_MAGIC: i64 = 0x7461636f;

    pub fn fs_kind(path: &Path) -> FsKind {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return FsKind::Unknown;
        };
        // SAFETY: `statfs` writes only into the zeroed struct it is handed.
        let mut buf = unsafe { std::mem::zeroed::<libc::statfs>() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
        if rc != 0 {
            return FsKind::Unknown;
        }
        match buf.f_type as i64 {
            NFS_MAGIC | CIFS_MAGIC | SMB_MAGIC | SMB2_MAGIC | V9FS_MAGIC | FUSE_MAGIC
            | AFS_MAGIC | LUSTRE_MAGIC | CEPH_MAGIC | GFS2_MAGIC | OCFS2_MAGIC => FsKind::Network,
            _ => FsKind::Local,
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::FsKind;
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub fn fs_kind(path: &Path) -> FsKind {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return FsKind::Unknown;
        };
        // SAFETY: `statfs` writes only into the zeroed struct it is handed.
        let mut buf = unsafe { std::mem::zeroed::<libc::statfs>() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
        if rc != 0 {
            return FsKind::Unknown;
        }
        // SAFETY: the kernel NUL-terminates `f_fstypename`.
        let type_name = unsafe { CStr::from_ptr(buf.f_fstypename.as_ptr()) }.to_string_lossy();
        let fuse = type_name.contains("fuse");
        if fuse || buf.f_flags & (libc::MNT_LOCAL as u32) == 0 {
            FsKind::Network
        } else {
            FsKind::Local
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::FsKind;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Component, Path, Prefix};

    const DRIVE_REMOTE: u32 = 4;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    pub fn fs_kind(path: &Path) -> FsKind {
        let letter = match path.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
                Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return FsKind::Network,
                _ => return FsKind::Unknown,
            },
            _ => return FsKind::Unknown,
        };
        let root: Vec<u16> = std::ffi::OsStr::new(&format!("{}:\\", letter as char))
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `root` is a NUL-terminated wide string that outlives the call.
        match unsafe { GetDriveTypeW(root.as_ptr()) } {
            DRIVE_REMOTE => FsKind::Network,
            _ => FsKind::Local,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::FsKind;
    use std::path::Path;

    pub fn fs_kind(_path: &Path) -> FsKind {
        FsKind::Unknown
    }
}

/// `OVSTORAGE_ALLOW_NETWORK_FS=<non-empty>`: the process-wide form of the
/// override every opener also takes as `allow_network_filesystem`.
pub fn allow_network_fs_override() -> bool {
    std::env::var_os("OVSTORAGE_ALLOW_NETWORK_FS")
        .map(|value| !value.is_empty())
        .unwrap_or(false)
}

/// A test's stand-in for a network filesystem: every path under a root
/// registered here probes as [`FsKind::Network`], so a test can drive an
/// opener through the refusal and its override on a local temp dir.
#[cfg(any(test, feature = "test-seams"))]
mod seam {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static NETWORK_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn is_network(path: &Path) -> bool {
        NETWORK_ROOTS
            .lock()
            .is_ok_and(|roots| roots.iter().any(|root| path.starts_with(root)))
    }

    /// Guard from [`treat_as_network_filesystem`].
    #[derive(Debug)]
    pub struct NetworkFilesystemGuard(PathBuf);

    impl Drop for NetworkFilesystemGuard {
        fn drop(&mut self) {
            if let Ok(mut roots) = NETWORK_ROOTS.lock()
                && let Some(index) = roots.iter().position(|root| *root == self.0)
            {
                roots.remove(index);
            }
        }
    }

    /// Make every path under `root` probe as a network filesystem until the
    /// returned guard drops.
    pub fn treat_as_network_filesystem(root: &Path) -> NetworkFilesystemGuard {
        NETWORK_ROOTS
            .lock()
            .expect("network roots lock")
            .push(root.to_path_buf());
        NetworkFilesystemGuard(root.to_path_buf())
    }
}

#[cfg(any(test, feature = "test-seams"))]
#[doc(hidden)]
pub use seam::{NetworkFilesystemGuard, treat_as_network_filesystem};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn unc_detection_catches_double_slash_prefix() {
        assert!(looks_like_network_unc(&PathBuf::from("//server/share")));
        assert!(looks_like_network_unc(&PathBuf::from(r"\\server\share")));
        assert!(!looks_like_network_unc(&PathBuf::from("/server/share")));
        assert!(!looks_like_network_unc(&PathBuf::from("/home/user/cache")));
    }

    #[test]
    fn fs_kind_returns_network_for_unc_paths() {
        assert_eq!(fs_kind(&PathBuf::from("//host/share")), FsKind::Network);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fs_kind_returns_local_for_temp_dir_on_linux() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(fs_kind(temp.path()), FsKind::Local);
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn fs_kind_returns_local_for_temp_dir_on_macos_and_windows() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(fs_kind(temp.path()), FsKind::Local);
    }

    #[test]
    fn a_root_that_does_not_exist_yet_is_probed_through_its_nearest_ancestor() {
        let temp = tempfile::tempdir().unwrap();
        let nested = temp.path().join("not").join("created").join("yet");
        assert_eq!(
            nearest_existing(&nested).as_deref(),
            Some(temp.path()),
            "the probe must look at the closest existing ancestor, not the filesystem root"
        );
        // The stand-in answers for the probed ancestor, so this goes through
        // the walk above.
        let _network = treat_as_network_filesystem(temp.path());
        assert_eq!(fs_kind(&nested), FsKind::Network);
    }

    #[test]
    fn a_relative_root_is_probed_where_the_working_directory_puts_it() {
        // A relative root that does not exist yet has no non-empty ancestor
        // of its own; resolved against the working directory, it is probed
        // there, whether or not it exists.
        let cwd = std::env::current_dir().unwrap();
        let relative = Path::new("ovstorage-relative-root-that-does-not-exist").join("cache");
        let absolute = std::path::absolute(&relative).unwrap();
        assert_eq!(absolute, cwd.join(&relative));
        assert_eq!(nearest_existing(&absolute).as_deref(), Some(cwd.as_path()));
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        assert_ne!(
            fs_kind(&relative),
            FsKind::Unknown,
            "a relative root must be probed, not left unknown"
        );
        // A working directory on a network filesystem makes the relative
        // root a network one. No other test in this crate opens a root under
        // the working directory, so the stand-in affects only this probe.
        let _network = treat_as_network_filesystem(&cwd);
        assert_eq!(fs_kind(&relative), FsKind::Network);
        assert_eq!(fs_kind(Path::new(".")), FsKind::Network);
    }

    #[test]
    fn verbatim_unc_paths_are_network_and_verbatim_disks_are_not() {
        assert!(looks_like_network_unc(&PathBuf::from(
            r"\\?\UNC\server\share"
        )));
        assert!(!looks_like_network_unc(&PathBuf::from(r"\\?\C:\cache")));
    }
}
