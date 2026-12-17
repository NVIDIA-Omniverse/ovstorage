// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Listings: the Hub tree walk shared by `list` and the pull-driven
//! `list_stream`, and the commit-history walk behind `list_versions`.

use std::collections::VecDeque;

use ovstorage_plugin::*;
use tracing::Instrument;

use super::{HfBackend, bucket, needs_commit_facts};
use crate::{api, parse};

/// Fixed continuation history for detecting a misbehaving Hub pagination
/// cycle without retaining one token per page in an arbitrarily large list.
const LIST_STREAM_LINK_WINDOW: usize = 32;

/// Immutable address and option state shared by every page of one tree walk.
struct HfListWalkSpec {
    first_url: String,
    recursive: bool,
    /// Ask the Hub for per-entry commit facts (`expand=true`).
    expand: bool,
    containment_prefix: Url,
    revision_pin: Option<String>,
    /// A Storage Bucket walk: the bucket tree endpoint, bucket entries, and
    /// no revision pin to carry.
    bucket: bool,
    /// The repo-relative directory listed (empty = the root) and, for a
    /// repository, the revision it is listed at: what a tree miss is checked
    /// against before it is reported.
    dir_path: String,
    revision: Option<String>,
}

impl HfListWalkSpec {
    /// Query parameters of the first page. A bucket tree is recursive unless
    /// told otherwise, so `recursive` always rides, and `sort=path` rides with
    /// it so the lexicographic order a flat listing promises is asked for
    /// rather than assumed; a repository tree takes `recursive` and `expand`
    /// opt-ins.
    fn first_page_query(&self) -> Vec<(&'static str, String)> {
        let mut query = Vec::new();
        if self.bucket {
            query.push(("recursive", self.recursive.to_string()));
            query.push(("sort", "path".to_string()));
        } else {
            if self.recursive {
                query.push(("recursive", "true".to_string()));
            }
            if self.expand {
                query.push(("expand", "true".to_string()));
            }
        }
        query
    }
}

/// Pull-owned state for the Hub's `Link: rel="next"` tree walk.
///
/// The state retains only the current decoded provider page and a fixed-size
/// continuation history. The next HTTP request is made only when the caller
/// polls after the current page has been consumed.
struct HfListStreamState {
    backend: HfBackend,
    spec: HfListWalkSpec,
    current_items: std::vec::IntoIter<ObjectInfo>,
    next_url: Option<Url>,
    started: bool,
    recent_links: VecDeque<String>,
    pending_error: Option<Error>,
    cancel: Option<CancellationToken>,
}

impl HfListStreamState {
    fn repeated_link_error() -> Error {
        Error::new(
            ErrorCode::Transient,
            "huggingface list could not advance because the service repeated a pagination link",
        )
    }

    async fn next_item(mut self) -> Result<Option<(ObjectInfo, Self)>> {
        loop {
            bail_if_cancelled(&self.cancel)?;
            if let Some(item) = self.current_items.next() {
                return Ok(Some((item, self)));
            }
            if let Some(error) = self.pending_error.take() {
                return Err(error);
            }

            let first_page = !self.started;
            let (request, requested_url) = if self.started {
                let Some(url) = self.next_url.take() else {
                    return Ok(None);
                };
                (self.backend.direct.get(url.clone()), url)
            } else {
                self.started = true;
                let mut url = Url::parse(&self.spec.first_url).map_err(|_| {
                    Error::new(
                        ErrorCode::Internal,
                        "huggingface tree endpoint is not an absolute URL",
                    )
                })?;
                // Opening the query serializer leaves a dangling `?` even when
                // nothing is appended, and the self-link guard below compares
                // this URL to the Hub's `Link` byte for byte.
                let first_page_query = self.spec.first_page_query();
                if !first_page_query.is_empty() {
                    let mut query = url.query_pairs_mut();
                    for (key, value) in &first_page_query {
                        query.append_pair(key, value);
                    }
                }
                (self.backend.direct.get(url.clone()), url)
            };

            let cancel = self.cancel.clone();
            let (items, link) = race_cancel(cancel.as_ref(), async {
                let response = self.backend.send_api(request).await?;
                let response = if first_page {
                    self.backend
                        .first_page_or_type_mismatch(&self.spec, response)
                        .await?
                } else {
                    response
                };
                let link = api::parse_link_next(response.headers(), &self.backend.config.endpoint)?;
                let items = self.backend.decode_tree_page(&self.spec, response).await?;
                Ok((items, link))
            })
            .await?;

            if let Some(link) = link.as_ref() {
                if link == &requested_url {
                    // The current response is still valid, so yield it once;
                    // surface the no-progress failure after its entries rather
                    // than fetching and emitting the same page again.
                    self.pending_error = Some(Self::repeated_link_error());
                    self.next_url = None;
                    self.current_items = items.into_iter();
                    continue;
                }
                let token = link.as_str();
                if self.recent_links.iter().any(|seen| seen == token) {
                    return Err(Self::repeated_link_error());
                }
                if self.recent_links.len() == LIST_STREAM_LINK_WINDOW {
                    self.recent_links.pop_front();
                }
                self.recent_links.push_back(token.to_string());
            }

            self.next_url = link;
            self.current_items = items.into_iter();
        }
    }
}

impl HfBackend {
    fn list_walk_spec(
        &self,
        prefix: &ResolvedTarget,
        opts: &ListOptions,
    ) -> Result<HfListWalkSpec> {
        let entry_ref = self.config.parse_hf_address(&prefix.resolved_address)?;
        let bucket = self.config.repo_type.is_bucket();
        let dir_path = entry_ref.path.trim_end_matches('/');
        let mut revision = None;
        let first_url = if bucket {
            api::bucket_tree_url(&self.config, dir_path)
        } else {
            let at = entry_ref.effective_revision(&self.config).to_string();
            let url = api::tree_url(&self.config, &at, dir_path);
            revision = Some(at);
            url
        };
        // Containment is checked against a prefix whose pin is re-spelled
        // through the SAME `with_query_pair` normalization the children get:
        // `is_ancestor_or_self` compares queries by exact raw equality, and
        // the caller's spelling of a pin (`?revision=refs/pr/1`) re-encodes
        // under form-urlencoding (`?revision=refs%2Fpr%2F1`). Comparing
        // against the raw caller spelling would drop every child of a
        // slashed-ref pin.
        let containment_prefix = match entry_ref.revision_pin.as_deref() {
            Some(pin) => {
                let mut base = prefix.resolved_address.clone();
                base.set_query(None);
                base.set_fragment(None);
                address::with_query_pair(&base, "revision", pin)?
            }
            None => prefix.resolved_address.clone(),
        };
        Ok(HfListWalkSpec {
            first_url,
            recursive: opts.recursive,
            // Bucket entries carry their facts on every page; `expand` is a
            // repository knob.
            expand: !bucket && needs_commit_facts(opts.fields, opts.versioned_address),
            containment_prefix,
            revision_pin: entry_ref.revision_pin,
            bucket,
            dir_path: dir_path.to_string(),
            revision,
        })
    }

    /// The first page of a repository walk, or the refusal a tree miss on a
    /// sub-path turns out to deserve. The Hub answers `tree/{rev}/{file}`
    /// and `tree/{rev}/{missing}` alike (`404`), and the listing contract
    /// tells them apart: a prefix that names a file is a type mismatch
    /// (`InvalidArgument`), a missing one is `NotFound`. One `paths-info`
    /// lookup of the prefix settles which, and only an answer naming the
    /// prefix is judged: an answer for some other path is refused, exactly
    /// as a mutation's destination is. Every later page is a `Link` the Hub
    /// minted and is decoded as answered.
    async fn first_page_or_type_mismatch(
        &self,
        spec: &HfListWalkSpec,
        response: reqwest::Response,
    ) -> Result<reqwest::Response> {
        let Some(revision) = spec.revision.as_deref() else {
            return Ok(response);
        };
        if response.status().as_u16() != 404 || spec.dir_path.is_empty() {
            return Ok(response);
        }
        let miss = self.map_response(404, Some(response.headers()));
        match self.destination(revision, &spec.dir_path).await? {
            Some(entry) if entry.entry_type == "file" => Err(Error::new(
                ErrorCode::InvalidArgument,
                "list target is a file; use stat() or read()",
            )),
            _ => Err(miss),
        }
    }

    /// Decode one tree page and convert it, in the shape the walk is for.
    async fn decode_tree_page(
        &self,
        spec: &HfListWalkSpec,
        response: reqwest::Response,
    ) -> Result<Vec<ObjectInfo>> {
        if spec.bucket {
            let entries: Vec<api::BucketEntry> = self.decode_json(response).await?;
            self.convert_bucket_entries(spec, entries)
        } else {
            let entries: Vec<api::TreeEntry> = self.decode_json(response).await?;
            self.convert_list_entries(spec, entries)
        }
    }

    /// Convert one bucket page under the same omission rules as a repository
    /// page: an unspellable or escaping entry is dropped with a warning rather
    /// than failing its siblings. Bucket children carry no pin.
    fn convert_bucket_entries(
        &self,
        spec: &HfListWalkSpec,
        entries: Vec<api::BucketEntry>,
    ) -> Result<Vec<ObjectInfo>> {
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let Ok(child) = address::join_relative(&self.config.address_root, &entry.path) else {
                tracing::warn!(
                    target: "ovstorage.huggingface.backend",
                    plugin = "huggingface",
                    "huggingface: bucket entry path is not addressable as a URI path; omitted from listing",
                );
                continue;
            };
            let child = if entry.entry_type == "directory" {
                address::to_directory(&child)?
            } else {
                child
            };
            if !address::is_ancestor_or_self(&spec.containment_prefix, &child) {
                tracing::warn!(
                    target: "ovstorage.huggingface.backend",
                    plugin = "huggingface",
                    "huggingface: bucket entry escapes the listed prefix; omitted",
                );
                continue;
            }
            match parse::bucket_entry_info(&child, &entry) {
                Ok(info) => items.push(info),
                Err(_) => {
                    tracing::warn!(
                        target: "ovstorage.huggingface.backend",
                        plugin = "huggingface",
                        "huggingface: bucket entry has an unrecognized shape; omitted",
                    );
                }
            }
        }
        Ok(items)
    }

    /// Convert one provider page, preserving the buffered listing's omission
    /// rules and emission order.
    fn convert_list_entries(
        &self,
        spec: &HfListWalkSpec,
        entries: Vec<api::TreeEntry>,
    ) -> Result<Vec<ObjectInfo>> {
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let Ok(child) = address::join_relative(&self.config.address_root, &entry.path) else {
                // The name cannot be spelled as a URI path, so any address
                // built for it would resolve to a different object. Invisible
                // beats mis-addressed, and failing the page would hide every
                // sibling too.
                tracing::warn!(
                    target: "ovstorage.huggingface.backend",
                    plugin = "huggingface",
                    "huggingface: entry path is not addressable as a URI path; omitted from listing",
                );
                continue;
            };
            let child = if entry.entry_type == "directory" {
                address::to_directory(&child)?
            } else {
                child
            };
            // A revision names a whole tree snapshot, so a pinned listing
            // emits pinned children — an unpinned child would silently resolve
            // to head.
            let child = match spec.revision_pin.as_deref() {
                Some(pin) => address::with_query_pair(&child, "revision", pin)?,
                None => child,
            };
            if !address::is_ancestor_or_self(&spec.containment_prefix, &child) {
                tracing::warn!(
                    target: "ovstorage.huggingface.backend",
                    plugin = "huggingface",
                    "huggingface: entry escapes the listed prefix; omitted",
                );
                continue;
            }
            match parse::entry_info(&child, &entry) {
                Ok(info) => items.push(info),
                Err(_) => {
                    tracing::warn!(
                        target: "ovstorage.huggingface.backend",
                        plugin = "huggingface",
                        "huggingface: entry has an unrecognized shape; omitted",
                    );
                }
            }
        }
        Ok(items)
    }

    /// Unpaginated listing (the layer folds and paginates). Entries the Hub
    /// reports outside the listed prefix, with unspellable names, or with an
    /// unknown type are omitted with a warning rather than failing the page.
    ///
    /// Expanded repository entries carry last-commit metadata. File entries
    /// can pin their address to that commit. Directories carry no pin.
    pub async fn list(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        let span = tracing::debug_span!(
            "huggingface.list",
            op = "list",
            plugin = "huggingface",
            object.address = %RedactedUrl(&prefix.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let spec = self.list_walk_spec(&prefix, &opts)?;
                let query = spec.first_page_query();
                let mut items: Vec<ObjectInfo> = Vec::new();
                let mut next: Option<Url> = None;
                loop {
                    let (request, first_page) = match next.take() {
                        // The cursor rides inside the server's own next URL.
                        Some(url) => (self.direct.get(url), false),
                        None => (self.direct.get(&spec.first_url).query(&query), true),
                    };
                    let response = self.send_api(request).await?;
                    let response = if first_page {
                        self.first_page_or_type_mismatch(&spec, response).await?
                    } else {
                        response
                    };
                    let link = api::parse_link_next(response.headers(), &self.config.endpoint)?;
                    items.extend(self.decode_tree_page(&spec, response).await?);
                    match link {
                        Some(url) => next = Some(url),
                        None => break,
                    }
                }
                Ok(items)
            }
            .instrument(span),
        )
        .await
    }

    /// Pull-driven listing over the Hub's native `Link: rel="next"` cursor.
    ///
    /// The returned stream retains one decoded Hub page and does not fetch the
    /// next page until the consumer polls past the current one.
    pub async fn list_stream(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        bail_if_cancelled(&cancel)?;
        let spec = self.list_walk_spec(&prefix, &opts)?;
        let state = HfListStreamState {
            backend: self.clone(),
            spec,
            current_items: Vec::new().into_iter(),
            next_url: None,
            started: false,
            recent_links: VecDeque::new(),
            pending_error: None,
            cancel,
        };
        Ok(Box::pin(futures::stream::try_unfold(
            state,
            HfListStreamState::next_item,
        )))
    }

    /// Repository commit history pinned onto the input address. Versions are
    /// repository commits (the git model): adjacent versions of a file may be
    /// byte-identical, and a pin predating the file answers `NotFound` on
    /// dereference — both contract-blessed shapes. Only per-commit facts are
    /// populated; file size/etag under a historical commit are unknown here
    /// and never fabricated.
    pub async fn list_versions(
        &self,
        target: ResolvedTarget,
        opts: ListVersionsOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        let span = tracing::debug_span!(
            "huggingface.list_versions",
            op = "list",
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
                // The walk starts from the connection's DEFAULT revision, not
                // the address pin: a pin selects one version, it never filters
                // the listing — walking a sha pin's git ancestry would omit
                // every commit newer than it (the same rule under which S3 and
                // GCS ignore versionId/generation pins here).
                let revision = self.config.revision.clone();
                let mut base = target.resolved_address.clone();
                base.set_query(None);
                base.set_fragment(None);
                let kind = if entry_ref.path.is_empty() || entry_ref.path.ends_with('/') {
                    ObjectKind::Directory
                } else {
                    ObjectKind::File
                };
                // Walk the FULL history here, following the Hub's own `Link`
                // cursor; the layer streams the collected commits.
                let ListVersionsOptions {} = opts;
                let first_url = api::commits_url(&self.config, &revision);
                let mut versions: Vec<ObjectInfo> = Vec::new();
                let mut next: Option<Url> = None;
                loop {
                    let request = match next.take() {
                        Some(url) => self.direct.get(url),
                        None => self.direct.get(&first_url),
                    };
                    let response = self.send_api(request).await?;
                    let link = api::parse_link_next(response.headers(), &self.config.endpoint)?;
                    let commits: Vec<api::CommitInfo> = self.decode_json(response).await?;
                    for commit in commits {
                        let pinned = address::with_query_pair(&base, "revision", &commit.id)?;
                        let mut system_metadata = SystemMetadata::new();
                        if let Some(title) = commit.title.as_deref() {
                            system_metadata.insert("hf.commit.title".into(), title.to_string());
                        }
                        versions.push(ObjectInfo {
                            etag_strength: EtagStrength::Unspecified,
                            address: pinned.clone(),
                            kind,
                            etag: None,
                            version: Some(commit.id.clone()),
                            size: None,
                            mtime: commit.date.as_deref().and_then(parse::parse_rfc3339),
                            checksums: ChecksumSet::default(),
                            effective_permissions: None,
                            system_metadata: if system_metadata.is_empty() {
                                None
                            } else {
                                Some(system_metadata)
                            },
                            user_metadata: None,
                            modified_by: commit
                                .authors
                                .first()
                                .and_then(|author| author.user.clone()),
                            versioned_address: Some(pinned),
                        });
                    }
                    match link {
                        Some(url) => next = Some(url),
                        None => break,
                    }
                }
                Ok(versions)
            }
            .instrument(span),
        )
        .await
    }
}
