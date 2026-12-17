// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket `stat`: bucket info for the root, the bounded tree probe
//! alone for a slash-terminated address, and paths-info then that probe for a
//! slash-less one. The bucket flavour of the listing walk lives beside the
//! repository one in `list`; `read` shares the resolve-hop loop; `write` and
//! `delete` live in `bucket_write`, `copy` and `rename` in `bucket_copy`; all
//! four share the paths-info lookup here, and `delete`, `copy` and `rename`
//! share the prefix probe. A bucket is flat and keeps no history, so nothing
//! here takes a revision.

use ovstorage_plugin::*;

use super::HfBackend;
use crate::errors::not_found_error;
use crate::{api, parse};

/// The refusal every version slot answers on a bucket root, before any
/// request: a bucket keeps no commit history to list or resolve.
pub(super) fn versions_unsupported() -> Error {
    Error::new(
        ErrorCode::Unsupported,
        "huggingface Storage Buckets keep no version history",
    )
}

impl HfBackend {
    pub(super) async fn bucket_stat(&self, address: &Url) -> Result<ObjectInfo> {
        let entry_ref = self.config.parse_hf_address(address)?;
        if entry_ref.path.is_empty() {
            let request = self.direct.get(api::bucket_info_url(&self.config));
            let response = self.send_api(request).await?;
            let info: api::BucketInfo = self.decode_json(response).await?;
            return Ok(parse::bucket_root_info(address, &info));
        }
        // A bucket is flat, so a key `x` and keys under `x/` can both be
        // present. A slash-terminated address names the prefix: it is
        // answered by the prefix probe alone and never by a file entry.
        if entry_ref.path.ends_with('/') {
            let prefix = entry_ref.path.trim_end_matches('/');
            if self.bucket_prefix_exists(prefix).await? {
                return Ok(parse::bucket_prefix_info(address));
            }
            return Err(not_found_error(self.is_anonymous(), None));
        }
        // A slash-less address names the key first. paths-info names files
        // only, so a directory prefix is absent from its answer whether or
        // not anything lives under it; one tree page anchored under the
        // prefix and bounded to a single entry tells the two apart.
        let entries = self.bucket_paths_info(&entry_ref.path).await?;
        if let Some(entry) = entries.first() {
            return parse::bucket_entry_info(address, entry);
        }
        if self.bucket_prefix_exists(&entry_ref.path).await? {
            return Ok(parse::bucket_prefix_info(address));
        }
        Err(not_found_error(self.is_anonymous(), None))
    }

    /// One paths-info lookup. Only existing files are returned; a missing
    /// path answers `200` with an empty array, as it does for a repository.
    pub(super) async fn bucket_paths_info(&self, path: &str) -> Result<Vec<api::BucketEntry>> {
        let request = self
            .direct
            .post(api::bucket_paths_info_url(&self.config))
            .json(&serde_json::json!({ "paths": [path] }));
        let response = self.send_api(request).await?;
        self.decode_json(response).await
    }

    /// Whether at least one object lives under `prefix`: the recursive tree,
    /// anchored to the directory boundary by its URL spelling and bounded to
    /// one entry. A missing prefix answers an empty page, not an error. The
    /// entry is also checked to lie under the prefix, so a page that ignored
    /// the anchor reports a miss rather than inventing a directory.
    pub(super) async fn bucket_prefix_exists(&self, prefix: &str) -> Result<bool> {
        let request = self
            .direct
            .get(api::bucket_tree_url(&self.config, prefix))
            .query(&[("recursive", "true"), ("limit", "1")]);
        let response = self.send_api(request).await?;
        let entries: Vec<api::BucketEntry> = self.decode_json(response).await?;
        Ok(entries.iter().any(|entry| {
            entry
                .path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        }))
    }
}
