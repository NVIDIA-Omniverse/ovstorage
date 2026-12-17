// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository endpoints: the `/api/{plural}/{repo_id}` URL builders, the
//! content `resolve` URL, and the JSON models those endpoints answer with.

use serde::Deserialize;

use super::{enc_path, enc_rev};
use crate::HfConnectionConfig;

pub(super) fn api_base(config: &HfConnectionConfig) -> String {
    format!(
        "{}/api/{}/{}",
        config.endpoint,
        config.repo_type.plural(),
        config.repo_id
    )
}

/// `GET` — repository tree listing at `revision`, rooted at `dir_path`
/// (repo-relative, no trailing slash, empty = repo root).
pub(crate) fn tree_url(config: &HfConnectionConfig, revision: &str, dir_path: &str) -> String {
    let base = format!("{}/tree/{}", api_base(config), enc_rev(revision));
    if dir_path.is_empty() {
        base
    } else {
        format!("{base}/{}", enc_path(dir_path))
    }
}

/// `POST` — batched path metadata at `revision`.
pub(crate) fn paths_info_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/paths-info/{}", api_base(config), enc_rev(revision))
}

/// `GET` — commit history of `revision` (newest first, `Link`-paginated).
pub(crate) fn commits_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/commits/{}", api_base(config), enc_rev(revision))
}

/// `GET` — repository info pinned at `revision`; carries the resolved `sha`.
pub(crate) fn revision_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/revision/{}", api_base(config), enc_rev(revision))
}

/// `GET` — a short-lived Xet write token for the repository: the CAS
/// endpoint, the token and its expiry. `revision` is one percent-encoded
/// path segment. Also the URL hf-xet refreshes the token at.
pub(crate) fn repo_write_token_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/xet-write-token/{}", api_base(config), enc_rev(revision))
}

/// `GET`/`HEAD` — file content at `revision`. Non-LFS answers `200` with the
/// bytes; LFS answers `302` with a signed CDN URL in `Location`.
pub(crate) fn resolve_url(config: &HfConnectionConfig, revision: &str, path: &str) -> String {
    format!(
        "{}/{}{}/resolve/{}/{}",
        config.endpoint,
        config.repo_type.resolve_prefix(),
        config.repo_id,
        enc_rev(revision),
        enc_path(path)
    )
}

/// One tree / paths-info entry. Tolerant of absent fields so a Hub schema
/// addition never fails a page; `type` is the only load-bearing discriminator.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TreeEntry {
    #[serde(rename = "type")]
    pub(crate) entry_type: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) oid: Option<String>,
    #[serde(default)]
    pub(crate) size: Option<u64>,
    #[serde(default)]
    pub(crate) lfs: Option<LfsInfo>,
    #[serde(default)]
    pub(crate) last_commit: Option<LastCommit>,
}

/// LFS pointer facts: `oid` is the content sha256; the entry-level `size` is
/// already the real content size, `pointer_size` is the pointer file's.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LfsInfo {
    pub(crate) oid: String,
    #[serde(default)]
    pub(crate) pointer_size: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LastCommit {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) date: Option<String>,
}

/// One entry of the commits history.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommitInfo {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) date: Option<String>,
    #[serde(default)]
    pub(crate) authors: Vec<CommitAuthor>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommitAuthor {
    #[serde(default)]
    pub(crate) user: Option<String>,
}

/// Repo-info projection: only the resolved commit sha is read.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct RepoInfo {
    #[serde(default)]
    pub(crate) sha: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use crate::api::RepoType;

    fn config(repo_type: RepoType) -> HfConnectionConfig {
        let mut config = HashMap::new();
        config.insert(
            "repo_id".into(),
            ovstorage_plugin::ConfigValue::String("acme/demo".into()),
        );
        let type_text = match repo_type {
            RepoType::Model => "model",
            RepoType::Dataset => "dataset",
            RepoType::Space => "space",
            RepoType::Bucket => "bucket",
        };
        config.insert(
            "repo_type".into(),
            ovstorage_plugin::ConfigValue::String(type_text.into()),
        );
        crate::__test_only_parse_config(&config).unwrap()
    }

    #[test]
    fn url_spelling_covers_all_repo_types() {
        let model = config(RepoType::Model);
        assert_eq!(
            tree_url(&model, "main", ""),
            "https://huggingface.co/api/models/acme/demo/tree/main"
        );
        assert_eq!(
            resolve_url(&model, "main", "weights/model.bin"),
            "https://huggingface.co/acme/demo/resolve/main/weights/model.bin"
        );
        let dataset = config(RepoType::Dataset);
        assert_eq!(
            paths_info_url(&dataset, "main"),
            "https://huggingface.co/api/datasets/acme/demo/paths-info/main"
        );
        assert_eq!(
            resolve_url(&dataset, "main", "data.csv"),
            "https://huggingface.co/datasets/acme/demo/resolve/main/data.csv"
        );
        let space = config(RepoType::Space);
        assert_eq!(
            commits_url(&space, "main"),
            "https://huggingface.co/api/spaces/acme/demo/commits/main"
        );
        assert_eq!(
            resolve_url(&space, "main", "app.py"),
            "https://huggingface.co/spaces/acme/demo/resolve/main/app.py"
        );
    }

    /// The token route names the repository by its plural and the revision
    /// as one path segment: the Hub was observed to answer `404` for a
    /// branch name carrying an unencoded slash.
    #[test]
    fn the_repository_write_token_url_carries_the_revision_as_one_segment() {
        let model = config(RepoType::Model);
        assert_eq!(
            repo_write_token_url(&model, "main"),
            "https://huggingface.co/api/models/acme/demo/xet-write-token/main"
        );
        assert_eq!(
            repo_write_token_url(&model, "feature/x"),
            "https://huggingface.co/api/models/acme/demo/xet-write-token/feature%2Fx"
        );
        assert_eq!(
            repo_write_token_url(&config(RepoType::Dataset), "main"),
            "https://huggingface.co/api/datasets/acme/demo/xet-write-token/main"
        );
        assert_eq!(
            repo_write_token_url(&config(RepoType::Space), "main"),
            "https://huggingface.co/api/spaces/acme/demo/xet-write-token/main"
        );
    }

    #[test]
    fn revision_with_slashes_is_percent_encoded() {
        let model = config(RepoType::Model);
        assert_eq!(
            tree_url(&model, "refs/pr/1", "sub dir"),
            "https://huggingface.co/api/models/acme/demo/tree/refs%2Fpr%2F1/sub%20dir"
        );
        assert_eq!(
            resolve_url(&model, "refs/convert/parquet", "a/b c.txt"),
            "https://huggingface.co/acme/demo/resolve/refs%2Fconvert%2Fparquet/a/b%20c.txt"
        );
        assert_eq!(
            revision_url(&model, "refs/pr/1"),
            "https://huggingface.co/api/models/acme/demo/revision/refs%2Fpr%2F1"
        );
    }
}
