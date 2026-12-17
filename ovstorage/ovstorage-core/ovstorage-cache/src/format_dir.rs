// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_layer::{Error, ErrorCode, Result};
use std::path::Path;

/// The only format directory this release creates.
pub const FORMAT_DIR: &str = "ovcache-1";

// An initializer serializes epoch setup on the directory without another on-disk name.
#[cfg(unix)]
pub(crate) fn initialization_guard(store: &Path, creating: bool) -> std::io::Result<impl Drop> {
    struct Guard(std::fs::File);
    impl Drop for Guard {
        fn drop(&mut self) {
            // An inherited descriptor in a forked child can outlive this open.
            let _ = fs2::FileExt::unlock(&self.0);
        }
    }

    use std::os::unix::fs::OpenOptionsExt;
    let directory = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(store)?;
    if creating {
        fs2::FileExt::try_lock_exclusive(&directory)?;
    } else {
        fs2::FileExt::try_lock_shared(&directory)?;
    }
    Ok(Guard(directory))
}

/// A cache format is identified by both parts, compared byte for byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormatName<'a> {
    pub name: &'a str,
    pub major: &'a str,
}

/// Parse a complete directory name under the cache format contract.
pub fn parse_format_name(entry: &str) -> Option<FormatName<'_>> {
    let (name, major) = entry.rsplit_once('-')?;
    if !(1..=9).contains(&major.len())
        || major.starts_with('0')
        || !major.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if name != "ovcache" {
        let tag = name.strip_prefix("ovcache-")?;
        if tag.len() > 32
            || !tag.as_bytes().first()?.is_ascii_lowercase()
            || !tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return None;
        }
    }
    Some(FormatName { name, major })
}

/// Reject a nested store before the host applies its open-failure policy.
pub fn refuse_format_named_root(cache_root: &Path) -> Result<()> {
    if let Some(component) = cache_root.file_name().and_then(|s| s.to_str())
        && parse_format_name(component).is_some()
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "cache_root {} is refused: its last component, {component}, is a cache format directory name (ovcache-<major> or ovcache-<tag>-<major>). A cache_root holds format directories and is never one. Use a path whose last component has another form",
                cache_root.display()
            ),
        ));
    }
    Ok(())
}
