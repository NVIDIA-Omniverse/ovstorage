// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Hub backend: one [`HfBackend`] per connection. `stat` and the version
//! lookups live here; `read`, the listings, the commit-backed repository
//! `write` (of bytes, a local file or a stream) and `delete`, the LFS upload
//! a write of a large file performs, the hf-xet upload a repository write
//! of a stream past its read-ahead performs, the Xet write token both roots
//! upload under, the single-commit repository `copy` and `rename`, the
//! hf-xet-backed Storage Bucket `write` (of bytes, a local file or a stream)
//! and `delete`, the batch-backed Storage Bucket `copy` and `rename`, and
//! the Storage Bucket `watch_directory` live in the sibling modules.

use std::sync::Arc;

use ovstorage_plugin::content_cache::reqwest::parallel::{LayerPartLimits, PartLimiter};
use ovstorage_plugin::*;
use parking_lot::RwLock;
use tracing::Instrument;

use crate::config::HfConnectionConfig;
use crate::errors::not_found_error;
use crate::http::HfHttpClients;
use crate::{api, cdn_grants, content_cache, parse};

mod bucket;
mod bucket_copy;
mod bucket_watch;
mod bucket_write;
mod commit;
mod lfs;
mod list;
mod read;
mod repo_copy;
mod repo_stream;
#[cfg(test)]
mod wire_tests;
pub(crate) mod write;
mod xet_grant;

pub use repo_stream::REPOSITORY_STREAM_PREFIX_BYTES;

fn needs_commit_facts(fields: InfoFields, versioned_address: bool) -> bool {
    versioned_address
        || fields.intersects(InfoFields::MTIME | InfoFields::VERSION)
        || fields.contains(InfoFields::SYSTEM_METADATA)
}

/// Hub backend serving one repository or one Storage Bucket. All I/O funnels
/// through the helpers here so status mapping and redaction cannot be
/// bypassed.
#[derive(Clone)]
pub struct HfBackend {
    pub(crate) config: HfConnectionConfig,
    /// Client the content cache never sees. It builds every request and
    /// carries every one that does not take the cache: all of them without a
    /// cache, and the requests whose class routes `Direct` (`POST
    /// paths-info`, the `preupload` and `commit` mutations, the LFS batch,
    /// upload `PUT`s, completion and verify, a repository's and a Storage
    /// Bucket's write-token `GET`, and a bucket's batch `POST`s) with one.
    pub(crate) direct: reqwest::Client,
    /// The content-cache route for storage-origin requests, when one is
    /// configured.
    pub(crate) cache: Option<content_cache::CacheClient>,
    pub(crate) parallel: PartLimiter,
    /// Authorized CDN grants retained briefly to keep cache keys stable.
    pub(crate) cdn_grants: Arc<parking_lot::Mutex<cdn_grants::CdnGrants>>,
    /// Live bearer shared with the connection's [`crate::driver::HfDriver`]:
    /// `activate` writes it, every request re-reads it.
    pub(crate) live_token: Arc<RwLock<Option<SecretBytes>>>,
    /// Bumped when the Hub answers a bearer-carrying request with `401`: the
    /// connection-wide half of the promotion witness, read around a write.
    pub(crate) refusals: crate::promotion::RefusalEpoch,
    /// The hf-xet session and staging directory this connection's writes to
    /// the Xet store upload through (a Storage Bucket's writes, a
    /// repository's streams past the read-ahead), built on the first such
    /// write and dropped with the connection.
    pub(crate) xet: Arc<crate::xet::XetConnection>,
    /// The Xet write token the Hub minted for this connection's writes to
    /// the Xet store, kept until it nears expiry, the bearer rotates, or an
    /// upload under it fails in a class that can hide the store refusing it.
    pub(crate) xet_tokens: Arc<crate::xet::token::WriteTokenCache>,
    /// The connection's bucket watches: one events stream shared by every
    /// watch. Built for every connection and used only by a tokened Storage
    /// Bucket; the layer refuses the others before it is reached.
    pub(crate) watch: Arc<crate::watch::BucketWatch>,
}

impl HfBackend {
    pub(crate) fn new(
        config: HfConnectionConfig,
        clients: HfHttpClients,
        live_token: Arc<RwLock<Option<SecretBytes>>>,
        token_changed: crate::watch::TokenSignal,
        part_limits: &LayerPartLimits,
    ) -> Self {
        let refusals = crate::promotion::RefusalEpoch::default();
        let watch = crate::watch::BucketWatch::new(
            config.clone(),
            clients.direct.clone(),
            live_token.clone(),
            refusals.clone(),
            token_changed,
        );
        Self {
            parallel: part_limits.for_connection(config.parallel),
            config,
            direct: clients.direct,
            cache: clients.cache,
            cdn_grants: Arc::default(),
            live_token,
            refusals,
            watch,
            xet: Arc::new(crate::xet::XetConnection::new()),
            xet_tokens: Arc::default(),
        }
    }

    pub(crate) fn is_anonymous(&self) -> bool {
        self.live_token.read().is_none()
    }

    /// Resolve a ref to its commit sha via repo-info; `None` when the server
    /// omits it.
    pub(super) async fn fetch_revision_sha(&self, revision: &str) -> Result<Option<String>> {
        let request = self.direct.get(api::revision_url(&self.config, revision));
        let response = self.send_api(request).await?;
        let info: api::RepoInfo = self.decode_json(response).await?;
        Ok(info.sha)
    }

    /// One paths-info lookup. A missing path answers `200` with an empty
    /// array — the caller maps that to `NotFound`. As a body-carrying `POST`
    /// it routes direct even when a content cache is configured; see
    /// [`content_cache::api_request_class`].
    pub(super) async fn paths_info(
        &self,
        revision: &str,
        path: &str,
        expand: bool,
    ) -> Result<Vec<api::TreeEntry>> {
        self.paths_info_many(revision, &[path], expand).await
    }

    /// One paths-info call naming several paths. The Hub answers an entry
    /// for each path that exists and nothing for the others, each entry
    /// echoing the spelling it was asked by; a path named twice is answered
    /// twice, so a caller that matches entries by path names distinct ones.
    pub(super) async fn paths_info_many(
        &self,
        revision: &str,
        paths: &[&str],
        expand: bool,
    ) -> Result<Vec<api::TreeEntry>> {
        let request = self
            .direct
            .post(api::paths_info_url(&self.config, revision))
            .json(&serde_json::json!({ "paths": paths, "expand": expand }));
        let response = self.send_api(request).await?;
        self.decode_json(response).await
    }

    /// Repository paths-info expands the entry when the caller requests its
    /// modification time, version, system metadata, or versioned address.
    /// An expanded file entry can pin its address to its last commit.
    pub async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "huggingface.stat",
            op = "stat",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                if self.config.repo_type.is_bucket() {
                    return self.bucket_stat(&target.resolved_address).await;
                }
                let entry_ref = self.config.parse_hf_address(&target.resolved_address)?;
                let revision = entry_ref.effective_revision(&self.config);
                if entry_ref.path.is_empty() {
                    // The repo root is a real directory; repo-info also
                    // resolves the ref to a commit sha.
                    let sha = self.fetch_revision_sha(revision).await?;
                    return Ok(parse::repo_root_info(&target.resolved_address, sha));
                }
                // The trailing slash is a hint, not an answer: paths-info
                // reports the entry's real kind either way.
                let lookup = entry_ref.path.trim_end_matches('/');
                let entries = self
                    .paths_info(
                        revision,
                        lookup,
                        needs_commit_facts(opts.fields, opts.versioned_address),
                    )
                    .await?;
                let Some(entry) = entries.first() else {
                    // paths-info reports a missing path as 200 + [].
                    return Err(not_found_error(self.is_anonymous(), None));
                };
                parse::entry_info(&target.resolved_address, entry)
            }
            .instrument(span),
        )
        .await
    }

    /// Resolve the effective revision to its immutable commit sha and return
    /// the addressed object pinned to THAT sha — the metadata is fetched at the
    /// resolved sha, and the returned address names it, so `version`, the
    /// entry facts, and the pin are one consistent snapshot even if the ref
    /// advances mid-call, and the returned address matches the immutable form
    /// `list_versions` emits. `versioned_address` is that same pinned address:
    /// the head sha, where `stat`/`list` pin the entry's last-touching commit.
    pub async fn get_latest_version(
        &self,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "huggingface.get_latest_version",
            op = "stat",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                if self.config.repo_type.is_bucket() {
                    return Err(bucket::versions_unsupported());
                }
                let entry_ref = self.config.parse_hf_address(&target.resolved_address)?;
                let revision = entry_ref.effective_revision(&self.config).to_string();
                let sha = self.fetch_revision_sha(&revision).await?.ok_or_else(|| {
                    Error::new(
                        ErrorCode::NotFound,
                        "Hugging Face revision did not resolve to a commit",
                    )
                })?;
                let mut base = target.resolved_address.clone();
                base.set_query(None);
                base.set_fragment(None);
                // Pin to the resolved sha (not the caller's possibly-mutable
                // ref), and read the entry AT that sha, so metadata and pin
                // cannot name two different commits.
                let pinned_address = address::with_query_pair(&base, "revision", &sha)?;
                if entry_ref.path.is_empty() {
                    return Ok(parse::repo_root_info(&pinned_address, Some(sha)));
                }
                let lookup = entry_ref.path.trim_end_matches('/');
                let entries = self.paths_info(&sha, lookup, false).await?;
                let Some(entry) = entries.first() else {
                    return Err(not_found_error(self.is_anonymous(), None));
                };
                let mut info = parse::entry_info(&pinned_address, entry)?;
                info.version = Some(sha);
                info.versioned_address = Some(pinned_address);
                Ok(info)
            }
            .instrument(span),
        )
        .await
    }
}
