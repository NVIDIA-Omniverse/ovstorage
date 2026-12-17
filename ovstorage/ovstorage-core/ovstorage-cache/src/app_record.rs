// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::record_file::{check_kind, check_record, path_names_file};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime},
};

/// Product metadata declared by the host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplicationIdentity {
    pub name: Option<String>,
    pub version: Option<String>,
}

const LIBRARY: &str = concat!("library: ", env!("CARGO_PKG_VERSION"), "\n");

fn record_content(identity: &ApplicationIdentity) -> String {
    let mut content = String::new();
    for (key, value) in [("name", &identity.name), ("version", &identity.version)] {
        if let Some(value) = value {
            let mut safe = String::new();
            for c in value.chars() {
                let c = if c.is_control() { '_' } else { c };
                if safe.len() + c.len_utf8() > 256 {
                    break;
                }
                safe.push(c);
            }
            if !safe.trim().is_empty() {
                content.push_str(&format!("{key}: {safe}\n"));
            }
        }
    }
    content.push_str(LIBRARY);
    content
}

fn record_name(content: &str) -> String {
    let hash = format!("{:x}", Sha256::digest(content.as_bytes()));
    format!("{}.app", &hash[..32])
}

#[derive(Debug)]
pub(crate) struct AppRecord {
    file: File,
    path: PathBuf,
    pid: u32,
}

#[cfg(all(unix, any(test, feature = "test-seams")))]
static REPLACE: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Replace the next record locked at this path before checking its identity.
#[cfg(all(unix, any(test, feature = "test-seams")))]
#[doc(hidden)]
pub fn replace_app_record_once(path: &Path) {
    REPLACE.lock().unwrap().push(path.to_owned());
}

fn wait_for_retry(error: io::Error, deadline: Instant) -> io::Result<()> {
    let pause = Duration::from_millis(25);
    if error.raw_os_error() != fs2::lock_contended_error().raw_os_error()
        || Instant::now() + pause > deadline
    {
        return Err(error);
    }
    thread::sleep(pause);
    Ok(())
}

fn lock_shared(file: &File, deadline: Instant) -> io::Result<()> {
    while let Err(error) = fs2::FileExt::try_lock_shared(file) {
        wait_for_retry(error, deadline)?;
    }
    Ok(())
}

fn open_directory(path: &Path) -> io::Result<File> {
    fs::create_dir_all(path)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        // Deny replacement of the directory throughout acquisition and repair.
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let directory = options.open(path)?;
    check_kind(&directory.metadata()?, true)?;
    Ok(directory)
}

#[cfg(unix)]
fn open_record(directory: &File, path: &Path) -> io::Result<File> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let name = std::ffi::CString::new(path.file_name().unwrap().as_bytes())?;
    let flags = libc::O_RDWR
        | libc::O_CREAT
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_NOCTTY;
    // SAFETY: directory and the terminated basename live through the call, with a promoted mode.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags,
            0o666 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat transfers this fresh descriptor to File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn open_record(_directory: &File, path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

impl AppRecord {
    pub(crate) fn hold(
        records: &mut std::collections::HashMap<String, Self>,
        store: &Path,
        identity: &ApplicationIdentity,
    ) {
        let content = record_content(identity);
        // A version alone identifies no application.
        let content = if content.starts_with("name: ") {
            content.as_str()
        } else {
            LIBRARY
        };
        let name = record_name(content);
        let path = store.join("apps").join(&name);
        if let std::collections::hash_map::Entry::Vacant(slot) = records.entry(name) {
            match Self::take(&path, content.as_bytes()) {
                Ok(record) => {
                    slot.insert(record);
                }
                Err(error) => {
                    tracing::warn!(path=%path.display(),%error,"cache application record could not be written")
                }
            }
        }
    }

    fn take(path: &Path, content: &[u8]) -> io::Result<Self> {
        let apps = path.parent().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut replacements = 0;
        while replacements < 3 {
            let directory = open_directory(apps)?;
            let mut file = open_record(&directory, path)?;
            check_record(&file)?;
            lock_shared(&file, deadline)?;
            #[cfg(all(unix, any(test, feature = "test-seams")))]
            {
                let mut replace = REPLACE.lock().unwrap();
                if let Some(i) = replace.iter().position(|p| p == path) {
                    replace.swap_remove(i);
                    fs::remove_file(path)?;
                    File::create_new(path)?;
                }
            }
            if !path_names_file(path, &file) {
                fs2::FileExt::unlock(&file)?;
                replacements += 1;
                continue;
            }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(content.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes != content {
                // A Windows shared byte-range lock prevents writes even by its owner.
                #[cfg(windows)]
                {
                    fs2::FileExt::unlock(&file)?;
                    if let Err(error) = fs2::FileExt::try_lock_exclusive(&file) {
                        // A peer can repair the record and retain a shared lock.
                        wait_for_retry(error, deadline)?;
                        continue;
                    }
                    if !path_names_file(path, &file) {
                        replacements += 1;
                        continue;
                    }
                }
                check_record(&file)?;
                file.rewind()?;
                file.write_all(content)?;
                file.set_len(content.len() as u64)?;
                file.sync_all()?;
                #[cfg(windows)]
                {
                    fs2::FileExt::unlock(&file)?;
                    lock_shared(&file, deadline)?;
                    if !path_names_file(path, &file) {
                        replacements += 1;
                        continue;
                    }
                }
            }
            crate::use_lock::stamp_file(&file, path, SystemTime::now())?;
            return Ok(Self {
                file,
                path: path.into(),
                pid: std::process::id(),
            });
        }
        Err(io::Error::other("application record path kept changing"))
    }
}

impl Drop for AppRecord {
    fn drop(&mut self) {
        if self.pid != std::process::id() {
            return;
        }
        if let Err(error) = crate::use_lock::stamp_file(&self.file, &self.path, SystemTime::now()) {
            tracing::debug!(path=%self.path.display(),%error,"cache application time could not be set");
        }
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn a_replaced_directory_cannot_redirect_record_creation() {
        let root = tempfile::tempdir().unwrap();
        let apps = root.path().join("apps");
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        let directory = open_directory(&apps).unwrap();
        let moved = root.path().join("moved");
        fs::rename(&apps, &moved).unwrap();
        std::os::unix::fs::symlink(&target, &apps).unwrap();
        let file = open_record(&directory, &apps.join("record.app")).unwrap();
        assert!(path_names_file(&moved.join("record.app"), &file));
        assert!(!target.join("record.app").exists());
        assert!(open_directory(&apps).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn the_application_directory_cannot_be_replaced_during_acquisition() {
        let root = tempfile::tempdir().unwrap();
        let apps = root.path().join("apps");
        let moved = root.path().join("moved");
        let directory = open_directory(&apps).unwrap();
        assert!(fs::rename(&apps, &moved).is_err());
        drop(directory);
        fs::rename(apps, moved).unwrap();
    }

    fn kit() -> ApplicationIdentity {
        ApplicationIdentity {
            name: Some("Kit".into()),
            version: Some("107.1".into()),
        }
    }
    #[test]
    fn record_content_is_frozen() {
        let library = concat!("library: ", env!("CARGO_PKG_VERSION"), "\n");
        assert_eq!(
            record_content(&kit()),
            format!("name: Kit\nversion: 107.1\n{library}")
        );
        assert_eq!(record_content(&Default::default()), library);
        assert_eq!(
            record_content(&ApplicationIdentity {
                name: None,
                ..kit()
            }),
            format!("version: 107.1\n{library}")
        );
    }
    #[test]
    fn declared_values_are_made_safe() {
        for (name, expected) in [
            ("a\n\r\x07b".to_owned(), "name: a___b\n".to_owned()),
            ("é".repeat(300), format!("name: {}\n", "é".repeat(128))),
            ("   ".to_owned(), String::new()),
        ] {
            assert!(
                record_content(&ApplicationIdentity {
                    name: Some(name),
                    ..kit()
                })
                .starts_with(&format!("{expected}version: "))
            );
        }
    }
    #[test]
    fn record_name_is_the_hash_of_the_content() {
        let text = record_content(&kit());
        let hash = format!("{:x}", Sha256::digest(text.as_bytes()));
        assert_eq!(record_name(&text), format!("{}.app", &hash[..32]));
    }
}
