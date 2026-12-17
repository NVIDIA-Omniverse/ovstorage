// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{self, File},
    io,
};

pub(crate) fn check_kind(meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    let refused = || io::Error::other("unsafe cache record or directory");
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(refused());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(refused());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !directory && meta.nlink() > 1 {
            return Err(refused());
        }
    }
    Ok(())
}

pub(crate) fn check_record(file: &File) -> io::Result<()> {
    check_kind(&file.metadata()?, false)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file owns a live handle and info is writable for the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.nNumberOfLinks > 1 {
            return Err(io::Error::other("multiply linked cache record"));
        }
    }
    Ok(())
}

// Reopening a path replaced with a FIFO can block indefinitely.
#[cfg(unix)]
pub(crate) fn path_names_file(path: &std::path::Path, file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(path), file.metadata()) {
        (Ok(named), Ok(held)) => {
            named.is_file() && named.dev() == held.dev() && named.ino() == held.ino()
        }
        _ => false,
    }
}

#[cfg(not(unix))]
pub(crate) use crate::lease::path_names_file;
