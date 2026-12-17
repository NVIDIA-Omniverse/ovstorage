// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Evidence from a failed CAS replacement, captured before its cleanup.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use ovstorage_layer::Error;

use super::{CAS_REPLACEMENT_EXTENSION, is_held, publish_rename_error};

/// The failing operation and its original error retain the retry decision.
#[derive(Debug)]
pub(super) struct CasReplaceError {
    pub(super) error: io::Error,
    operation: &'static str,
    snapshot: Option<String>,
    /// The move aside a denied rename over was answered with, refused too.
    refused_move: Option<String>,
}

impl CasReplaceError {
    pub(super) fn new(
        operation: &'static str,
        error: io::Error,
        staged: &Path,
        dest: &Path,
        last_try: bool,
    ) -> Self {
        let snapshot = (last_try || !is_held(&error)).then(|| {
            let replacement = staged.with_extension(CAS_REPLACEMENT_EXTENSION);
            format!(
                "before cleanup: marker [{}]; replacement [{}]; destination [{}]; \
                 marker/replacement same file: {:?}; marker/destination same file: {:?}",
                path_state(staged),
                path_state(&replacement),
                path_state(dest),
                same_file::is_same_file(staged, &replacement),
                same_file::is_same_file(staged, dest),
            )
        });
        Self {
            error,
            operation,
            snapshot,
            refused_move: None,
        }
    }

    /// Add to the diagnostic that the old file could not be moved aside
    /// either: to which staging name, and why. `error` stays the failed
    /// operation's own, so the retry decision is unchanged.
    pub(super) fn with_refused_move(mut self, refused: Option<(PathBuf, io::Error)>) -> Self {
        self.refused_move = refused.map(|(aside, error)| {
            format!(
                "; the old file could not be moved aside to {}: {error}",
                aside.display()
            )
        });
        self
    }

    pub(super) fn into_publication_error(self, dest: &Path, wait: Duration) -> Error {
        let raw = self.error.raw_os_error();
        let mapped = publish_rename_error("replace the corrupt file at", dest, self.error, wait);
        Error::new(
            mapped.code(),
            format!(
                "{}; failing operation: {}; raw OS error: {raw:?}{}; {}",
                mapped.message(),
                self.operation,
                self.refused_move.as_deref().unwrap_or_default(),
                self.snapshot.as_deref().unwrap_or("snapshot unavailable"),
            ),
        )
    }
}

/// These probes observe a later instant than the failed operation itself.
fn path_state(path: &Path) -> String {
    let metadata = fs::metadata(path).map(|metadata| {
        format!(
            "file={}, len={}, readonly={}",
            metadata.is_file(),
            metadata.len(),
            metadata.permissions().readonly()
        )
    });
    #[cfg(windows)]
    let extra = {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
        // DELETE access is only probed; this handle changes no file or attribute.
        let delete = fs::OpenOptions::new()
            .access_mode(0x0001_0000)
            .share_mode(0x7)
            .open(path)
            .map(|_| ());
        let attributes = fs::metadata(path).map(|metadata| metadata.file_attributes());
        format!("; attributes={attributes:?}; DELETE-access probe={delete:?}")
    };
    #[cfg(not(windows))]
    let extra = "";
    format!("{}: {metadata:?}{extra}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte::replace_cas_file;

    #[test]
    fn a_failed_replacement_link_names_its_operation_and_missing_marker() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("missing.pub");
        let dest = temp.path().join("blob");
        fs::write(&dest, b"old").unwrap();

        let failure = replace_cas_file(&staged, &dest, true).unwrap_err();
        assert_eq!(failure.error.kind(), io::ErrorKind::NotFound);
        let error = failure.into_publication_error(&dest, Duration::ZERO);
        assert!(error.message().contains("create replacement hard link"));
        assert!(error.message().contains(&staged.display().to_string()));
        assert!(error.message().contains("len=3"));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[test]
    fn a_refused_move_aside_adds_its_path_and_error_to_the_diagnostic() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("marker.pub");
        let dest = temp.path().join("blob");
        let aside = temp.path().join("marker.aside");
        let denial = || io::Error::from(io::ErrorKind::PermissionDenied);

        let failure =
            CasReplaceError::new("rename over", denial(), &staged, &dest, true).with_refused_move(
                Some((aside.clone(), io::Error::other("the move's own error"))),
            );
        assert_eq!(
            failure.error.kind(),
            io::ErrorKind::PermissionDenied,
            "the failed operation's error, which decides the retry, must stay as it was"
        );
        let error = failure.into_publication_error(&dest, Duration::ZERO);
        let expected = format!(
            "could not be moved aside to {}: the move's own error",
            aside.display()
        );
        assert!(error.message().contains(&expected), "{error:?}");

        let unmoved = CasReplaceError::new("rename over", denial(), &staged, &dest, true)
            .with_refused_move(None)
            .into_publication_error(&dest, Duration::ZERO);
        assert!(!unmoved.message().contains("moved aside"), "{unmoved:?}");
    }

    #[test]
    fn a_failed_replacement_cleanup_names_the_stale_directory() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("marker.pub");
        let replacement = staged.with_extension(CAS_REPLACEMENT_EXTENSION);
        let dest = temp.path().join("blob");
        fs::write(&staged, b"new").unwrap();
        fs::write(&dest, b"old").unwrap();
        fs::create_dir(&replacement).unwrap();

        let failure = replace_cas_file(&staged, &dest, true).unwrap_err();
        let error = failure.into_publication_error(&dest, Duration::ZERO);
        assert!(error.message().contains("remove stale replacement"));
        assert!(error.message().contains(&replacement.display().to_string()));
        assert!(error.message().contains("file=false"));
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(fs::read(&staged).unwrap(), b"new");
    }
}
