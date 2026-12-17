// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `read`: the in-process resolve-hop loop, identity capture from the Hub's
//! linked headers, range validation, and the cancellable byte stream.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

use futures::StreamExt;
use ovstorage_plugin::content_cache::Route;
use ovstorage_plugin::content_cache::reqwest::checksum::{
    StreamingVerifier, parse_content_md5, verified_stream,
};
use ovstorage_plugin::content_cache::reqwest::parallel::{
    self, ParallelRead, PartAnswer, PartGuard, PartSender,
};
use ovstorage_plugin::*;
use parking_lot::Mutex;
use tracing::Instrument;

use super::HfBackend;
use crate::cdn_grants::HubAuthorization;
use crate::errors::{check_etag, map_reqwest_error, strip_etag_wire_form};
use crate::http::is_same_origin;
use crate::{api, cdn_grants, content_cache, parse};

/// Cap on the redirect chain `read` follows before erroring; a longer chain is
/// a misbehaving origin, not a deeper cache.
pub(crate) const MAX_RESOLVE_HOPS: u32 = 5;
const MAX_PART_RESUMES: u32 = 5;

fn rejects_cdn_grant(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 410)
}

impl HfBackend {
    pub async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let span = tracing::debug_span!(
            "huggingface.read",
            op = "read",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let stream_cancel = cancel.clone();
        race_cancel(
            cancel.as_ref(),
            async move {
                let entry_ref = self.config.parse_hf_address(&target.resolved_address)?;
                if entry_ref.path.is_empty() || entry_ref.path.ends_with('/') {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "huggingface read requires a file address",
                    ));
                }
                let revision = entry_ref.effective_revision(&self.config);
                // Inverted ranges are refused here, before any wire call.
                let range_header = read_range_header(opts.range.as_ref())?;
                let endpoint_origin = Url::parse(&self.config.endpoint).map_err(|_| {
                    Error::new(
                        ErrorCode::Internal,
                        "huggingface endpoint is not an absolute URL",
                    )
                })?;
                let bucket = self.config.repo_type.is_bucket();
                let resolve = if bucket {
                    api::bucket_resolve_url(&self.config, &entry_ref.path)
                } else {
                    api::resolve_url(&self.config, revision, &entry_ref.path)
                };
                let mut wire_url = Url::parse(&resolve).map_err(|_| {
                    Error::new(
                        ErrorCode::Internal,
                        "huggingface resolve URL failed to parse",
                    )
                })?;
                // `resolve` answers with two redirect shapes and the plugin
                // FOLLOWS BOTH in-process rather than delegating either to the
                // host's redirect follower. A same-origin hop (often a
                // relative Location: the resolve-cache path for non-LFS files,
                // or a renamed repository) is followed with the bearer
                // re-attached; an off-origin hop is the signed CDN/LFS URL,
                // followed WITHOUT a bearer (its signature is the grant),
                // whatever its host, port or scheme, and a later hop back to
                // the endpoint's origin carries the bearer again. Two
                // reasons not to mint a delegated `ReadRedirect`: (1) the LFS
                // canonical identity is the `x-linked-etag` sha256 on the 302,
                // which the CDN response does not carry, so a delegated read
                // could not report a `stat`-consistent etag; (2) it keeps an
                // attacker-influenced off-origin URL away from the host
                // follower's `file://` arm. Every hop's target is admitted
                // before it is fetched (`admit_resolve_redirect`).
                let mut hops = 0u32;
                // The LFS canonical identity, captured from whichever 302
                // carried the linked headers (the byte stream then comes from
                // the CDN, but the identity stays the sha256 the SPI wants).
                let mut linked: Option<LinkedIdentity> = None;
                let mut fresh_fallback = None;
                let mut issuer = None;
                let (response, same_origin, authorization) = loop {
                    let same_origin = is_same_origin(&wire_url, &endpoint_origin);
                    let (request, bearer_attached) =
                        self.resolve_get(&wire_url, same_origin, range_header.as_deref(), None)?;
                    let authorization = HubAuthorization::from_request(&request);
                    // Same-origin hops are `Metadata`, the CDN hop is `Data`: a
                    // bearer-authorized answer must never be stored by a cache
                    // keyed without `Authorization`, while the signed,
                    // immutable CDN body is exactly what the cache is for. The
                    // full reasoning sits on `content_cache::resolve_hop_class`.
                    let response = self
                        .execute(
                            request,
                            content_cache::resolve_hop_class(same_origin),
                            bearer_attached,
                        )
                        .await?;
                    let status = response.status().as_u16();
                    if rejects_cdn_grant(status)
                        && let Some(fresh) = fresh_fallback.take()
                    {
                        self.cdn_grants.lock().reject(&wire_url);
                        wire_url = fresh;
                        continue;
                    }
                    if !(300..400).contains(&status) {
                        break (response, same_origin, authorization);
                    }
                    let captured = LinkedIdentity::from_headers(response.headers(), bucket);
                    let has_fresh_identity = captured.is_some();
                    if let Some(captured) = captured {
                        // The 302 carries the canonical LFS identity, so
                        // `if_match` and a whole-object `max_bytes` settle HERE,
                        // before the CDN is fetched — a precondition failure or
                        // an over-cap object never touches the wire again.
                        check_etag(opts.if_match.as_deref(), Some(&captured.etag))?;
                        if let (Some(max_bytes), Some(size)) = (opts.max_bytes, captured.size)
                            && opts.range.is_none()
                            && size > max_bytes
                        {
                            return Err(Error::new(
                                ErrorCode::ReadCapExceeded,
                                format!(
                                    "Hugging Face object is {size} bytes, over the \
                                     caller-supplied max_bytes {max_bytes}"
                                ),
                            ));
                        }
                        if same_origin {
                            // The Hub binds the bytes served by the redirect chain to this hash.
                            issuer = parse::decode_hex_sha256(&captured.etag)
                                .map(|_| (wire_url.clone(), captured.etag.clone(), authorization));
                        } else if issuer
                            .as_ref()
                            .is_some_and(|(_, etag, _)| etag != &captured.etag)
                        {
                            issuer = None;
                        }
                        linked = Some(captured);
                    }
                    let redirect_target = redirect_location(&response, &wire_url)?;
                    hops += 1;
                    if hops > MAX_RESOLVE_HOPS {
                        return Err(Error::new(
                            ErrorCode::Transient,
                            format!(
                                "Hugging Face resolve did not settle after \
                                 {MAX_RESOLVE_HOPS} redirects"
                            ),
                        ));
                    }
                    fresh_fallback = None;
                    let selected = if self.cache.is_some()
                        && same_origin
                        && has_fresh_identity
                        && !is_same_origin(&redirect_target, &endpoint_origin)
                        && let Some(identity) = linked.as_ref()
                    {
                        // The Hub has authorized this read and confirmed its
                        // content hash. Keep one short-lived signed URL so
                        // rotating signatures do not fragment the proxy key.
                        self.cdn_grants.lock().choose(
                            cdn_grants::GrantKey {
                                resolve: wire_url.clone(),
                                etag: identity.etag.clone(),
                                size: identity.size,
                                range: range_header.clone(),
                            },
                            authorization,
                            &redirect_target,
                        )
                    } else {
                        redirect_target.clone()
                    };
                    if selected != redirect_target {
                        fresh_fallback = Some(redirect_target);
                    }
                    wire_url = selected;
                };
                let status = response.status().as_u16();
                if !(200..300).contains(&status) {
                    return Err(self.map_response(status, Some(response.headers())));
                }
                if range_header.is_some() && status == 200 {
                    // Reject before buffering: an ignored open-ended
                    // `bytes=N-` has no cap, so draining first risks a
                    // multi-GB buffer.
                    drop(response);
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        "Hugging Face origin ignored Range during ranged read (returned 200 OK)",
                    ));
                }
                let hmap = lowercase_headers(response.headers());
                // A 206 must select exactly the requested interval; a server
                // answering `bytes 0-3/…` to a `bytes 100-103` request would
                // otherwise return bytes from the wrong offset.
                let content_range_total = if status == 206 {
                    Some(validate_content_range_206(
                        hmap.get("content-range"),
                        opts.range.as_ref(),
                    )?)
                } else {
                    None
                };
                // Identity: for an LFS object the canonical etag/size/version
                // are the linked headers from the 302, not the CDN response;
                // for a direct read they come from the resolve 200 itself
                // (ETag = git blob oid).
                let info = if let Some(linked) = linked.as_ref() {
                    // `if_match` / `max_bytes` for the linked identity were
                    // already settled at capture, before the CDN was fetched.
                    let mut checksums = ChecksumSet::new();
                    let mut system_metadata = SystemMetadata::new();
                    if bucket {
                        // A bucket's identity is the Xet content hash from
                        // `x-xet-hash`: a content address, but not a SHA-256
                        // of the object, so it is published as metadata and
                        // never as a checksum.
                        system_metadata.insert("hf.xet-hash".into(), linked.etag.clone());
                    } else if let Some(sha256) = parse::decode_hex_sha256(&linked.etag) {
                        checksums.insert(ChecksumAlgorithm::sha256(), sha256);
                    }
                    if let Some(commit) = linked.repo_commit.as_deref() {
                        system_metadata.insert("x-repo-commit".into(), commit.to_string());
                    }
                    ObjectInfo {
                        etag_strength: EtagStrength::Strong,
                        address: target.resolved_address.clone(),
                        kind: ObjectKind::File,
                        etag: Some(linked.etag.clone()),
                        version: linked.repo_commit.clone(),
                        size: linked.size,
                        mtime: None,
                        checksums,
                        effective_permissions: None,
                        system_metadata: (!system_metadata.is_empty()).then_some(system_metadata),
                        user_metadata: None,
                        modified_by: None,
                        versioned_address: None,
                    }
                } else {
                    let advertised = hmap
                        .get("content-length")
                        .and_then(|value| value.parse::<u64>().ok());
                    let identity = identity_from_headers(&hmap, advertised, content_range_total);
                    check_etag(opts.if_match.as_deref(), identity.etag.as_deref())?;
                    ObjectInfo {
                        etag_strength: identity.etag_strength,
                        address: target.resolved_address.clone(),
                        kind: ObjectKind::File,
                        etag: identity.etag,
                        version: hmap.get("x-repo-commit").cloned(),
                        size: identity.size,
                        mtime: identity.mtime,
                        checksums: ChecksumSet::default(),
                        effective_permissions: None,
                        system_metadata: Some(headers_to_metadata(hmap)),
                        user_metadata: None,
                        modified_by: None,
                        versioned_address: None,
                    }
                };
                // A caller `max_bytes` bounds a whole-object read before any
                // byte is fetched when the size is known up front.
                if let (Some(max_bytes), Some(size)) = (opts.max_bytes, info.size)
                    && opts.range.is_none()
                    && size > max_bytes
                {
                    return Err(Error::new(
                        ErrorCode::ReadCapExceeded,
                        format!(
                            "Hugging Face object is {size} bytes, over the caller-supplied \
                             max_bytes {max_bytes}"
                        ),
                    ));
                }
                let open_ended = opts
                    .range
                    .as_ref()
                    .is_none_or(|range| range.end_inclusive.is_none());
                if open_ended {
                    // Only the Hub can bind a repository LFS digest to these bytes.
                    // Bucket Xet identities are published as metadata, without a checksum.
                    let lfs_sha256 = issuer
                        .as_ref()
                        .and_then(|_| info.checksums.get(&ChecksumAlgorithm::sha256()));
                    let source = if same_origin {
                        Some(PartSource::Hub {
                            authorization,
                            etag: info
                                .etag
                                .as_ref()
                                .filter(|_| info.etag_strength == EtagStrength::Strong)
                                .cloned(),
                        })
                    } else {
                        issuer.map(|(hub, etag, authorization)| {
                            PartSource::Cdn(Arc::new(CdnPartGrant {
                                hub,
                                etag,
                                authorization,
                                current: Mutex::new(Some(wire_url.clone())),
                            }))
                        })
                    };
                    let stream = self.open_ended_stream(
                        response,
                        source.map(|source| (wire_url, source)),
                        opts.range.as_ref().map_or(0, |range| range.start),
                        content_range_total,
                        lfs_sha256,
                        stream_cancel,
                    );
                    return Ok(ReadResult::Stream { stream, info });
                }
                // A closed range buffers under the SMALLER of the range length
                // and the caller's `max_bytes` (+1 to observe an overrun), so
                // a large range with a small cap cannot allocate the whole
                // range before the cap is enforced.
                let range_len = opts
                    .range
                    .as_ref()
                    .and_then(|range| range.end_inclusive)
                    .map(|end| {
                        end.saturating_sub(opts.range.as_ref().map(|r| r.start).unwrap_or(0))
                            .saturating_add(1)
                    })
                    .unwrap_or(u64::MAX);
                let cap = opts
                    .max_bytes
                    .map(|max_bytes| range_len.min(max_bytes.saturating_add(1)))
                    .unwrap_or(range_len);
                let mut body: Vec<u8> = Vec::new();
                let mut stream = response.bytes_stream();
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.map_err(map_reqwest_error)?;
                    let remaining = cap.saturating_sub(body.len() as u64);
                    if remaining == 0 {
                        break;
                    }
                    let take = (chunk.len() as u64).min(remaining) as usize;
                    body.extend_from_slice(&chunk[..take]);
                    if (chunk.len() as u64) > remaining {
                        break;
                    }
                }
                if let Some(max_bytes) = opts.max_bytes
                    && body.len() as u64 > max_bytes
                {
                    return Err(Error::new(
                        ErrorCode::ReadCapExceeded,
                        format!(
                            "Hugging Face ranged read exceeded the caller-supplied \
                             max_bytes {max_bytes}"
                        ),
                    ));
                }
                Ok(ReadResult::Bytes { bytes: body, info })
            }
            .instrument(span),
        )
        .await
    }

    fn resolve_get(
        &self,
        url: &Url,
        same_origin: bool,
        range: Option<&str>,
        guard: Option<&PartGuard>,
    ) -> Result<(reqwest::Request, bool)> {
        let request = self.direct.get(url.clone());
        let (mut request, bearer_attached) = if same_origin {
            self.apply_bearer(request)?
        } else {
            (request, false)
        };
        if let Some(range) = range {
            request = request.header(reqwest::header::RANGE, range);
        }
        if let Some(guard) = guard {
            request = guard.apply(request);
        }
        let request = request.build().map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!(
                    "Hugging Face resolve request could not be built: {}",
                    error.without_url()
                ),
            )
        })?;
        Ok((request, bearer_attached))
    }

    // Charge each hop to its live origin, including a replacement CDN after renewal.
    async fn part_get(
        &self,
        url: &Url,
        hub_authorization: Option<&HubAuthorization>,
        range: &str,
        guard: Option<&PartGuard>,
    ) -> Result<reqwest::Response> {
        let permit = self.parallel.acquire_for(url).await?;
        let same_origin = hub_authorization.is_some();
        let (request, bearer_attached) = self.resolve_get(url, same_origin, Some(range), guard)?;
        if hub_authorization
            .is_some_and(|original| *original != HubAuthorization::from_request(&request))
        {
            return Err(authorization_changed());
        }
        // The client has no timeout of its own. A part that holds its slot
        // and gets no headers gives the slot back and is retried.
        let mut response = parallel::part_response_headers(self.execute(
            request,
            content_cache::resolve_hop_class(same_origin),
            bearer_attached,
        ))
        .await?;
        response.extensions_mut().insert(Arc::new(permit));
        Ok(response)
    }

    fn open_ended_stream(
        &self,
        response: reqwest::Response,
        target: Option<(Url, PartSource)>,
        start: u64,
        content_range_total: Option<u64>,
        lfs_sha256: Option<&[u8]>,
        cancel: Option<CancellationToken>,
    ) -> ReadStream {
        let body = |response: reqwest::Response| -> ReadStream {
            Box::pin(
                response
                    .bytes_stream()
                    .map(|item| item.map_err(map_reqwest_error)),
            )
        };
        let single_stream = |response| -> ReadStream {
            Box::pin(CancelableStream::new(body(response), cancel.clone()))
        };
        // Without a Hub-supplied immutable identity a new CDN grant cannot
        // safely replace an expired one. The initial response can still finish.
        let Some((wire_url, source)) = target else {
            return single_stream(response);
        };
        if self.resolve_hop_uses_cache(&wire_url, matches!(source, PartSource::Hub { .. })) {
            return single_stream(response);
        }
        let total = match response.status() {
            reqwest::StatusCode::OK => response.content_length(),
            reqwest::StatusCode::PARTIAL_CONTENT => content_range_total,
            _ => None,
        };
        if let Some(total) = total
            && parallel::should_split(self.parallel.config(), total.saturating_sub(start))
            && let Some(guard) = PartGuard::for_direct_parts(response.headers())
        {
            let span = ByteRange {
                start,
                end_inclusive: Some(total - 1),
            };
            if content_range_total.is_some()
                && parallel::validate_part_206(&response, &span, total).is_err()
            {
                return single_stream(response);
            }
            let verifier = if start != 0 {
                StreamingVerifier::Inactive
            } else if let Some(expected) = lfs_sha256 {
                StreamingVerifier::Sha256 {
                    hasher: Default::default(),
                    expected: expected.to_vec(),
                }
            } else if let Some(expected) = response
                .headers()
                .get("content-md5")
                .and_then(|value| value.to_str().ok())
                .and_then(parse_content_md5)
            {
                StreamingVerifier::Md5 {
                    hasher: Default::default(),
                    expected,
                }
            } else {
                StreamingVerifier::Inactive
            };
            let switch_to_cache = self.cache.as_ref().map(|_| CancellationToken::new());
            let sender = Arc::new(HfPartSender {
                backend: self.clone(),
                wire_url: wire_url.clone(),
                source,
                guard,
                total,
                switch_to_cache: switch_to_cache.clone(),
            });
            let mut parts = parallel::parallel_read_stream(ParallelRead {
                first: body(response),
                span,
                origin: wire_url,
                sender: sender.clone(),
                limiter: self.parallel.clone(),
                max_part_resumes: MAX_PART_RESUMES,
            });
            if let Some(switch) = switch_to_cache {
                parts = parallel::follow_part_route(
                    parts,
                    switch,
                    start,
                    total - 1,
                    move |range| async move {
                        let header =
                            read_range_header(Some(&range))?.expect("a suffix has a range");
                        let response = sender.resolve_range(&header, false, None).await?;
                        match sender.part_answer(response, &range, false)? {
                            PartAnswer::Ranged(response) => Ok(body(response)),
                            PartAnswer::HttpError(error, _) | PartAnswer::Unusable(error) => {
                                Err(error)
                            }
                            PartAnswer::Declined => Err(Error::new(
                                ErrorCode::Unsupported,
                                "Hugging Face cache-routed continuation did not honor the requested range",
                            )),
                        }
                    },
                );
            }
            return parallel::cancellable_read_stream(verified_stream(parts, verifier), cancel);
        }
        single_stream(response)
    }

    fn resolve_hop_uses_cache(&self, url: &Url, same_origin: bool) -> bool {
        self.cache.is_some()
            && content_cache::resolve_hop_class(same_origin).route_to(url, false)
                == Route::ContentCache
    }
}

#[derive(Clone)]
enum PartSource {
    Hub {
        authorization: HubAuthorization,
        etag: Option<String>,
    },
    Cdn(Arc<CdnPartGrant>),
}

struct CdnPartGrant {
    // The same-origin Hub hop that issued the grant and named its content.
    hub: Url,
    etag: String,
    authorization: HubAuthorization,
    // Shared only by workers of this read. An opaque grant may cover multiple ranges.
    current: Mutex<Option<Url>>,
}

#[derive(Clone)]
struct HfPartSender {
    backend: HfBackend,
    wire_url: Url,
    source: PartSource,
    guard: PartGuard,
    total: u64,
    switch_to_cache: Option<CancellationToken>,
}

impl HfPartSender {
    async fn resolve_range(
        &self,
        range: &str,
        is_probe: bool,
        switch_to_cache: Option<&CancellationToken>,
    ) -> Result<reqwest::Response> {
        let identity_changed = || {
            Error::new(
                ErrorCode::ObjectModified,
                "Hugging Face range redirect did not repeat the original content identity",
            )
        };
        let (hub, authorization, etag) = match &self.source {
            PartSource::Hub {
                authorization,
                etag,
            } => (&self.wire_url, authorization, etag.as_deref()),
            PartSource::Cdn(grant) => (&grant.hub, &grant.authorization, Some(grant.etag.as_str())),
        };
        let hub_read = matches!(self.source, PartSource::Hub { .. });
        let unbound_redirect = || {
            Error::new(
                if is_probe {
                    ErrorCode::Unsupported
                } else {
                    ErrorCode::ObjectModified
                },
                "Hugging Face range redirect could not be bound to the original object",
            )
        };
        let mut url = hub.clone();
        let mut verified = false;
        for _ in 0..=MAX_RESOLVE_HOPS {
            let same_origin = is_same_origin(&url, hub);
            if verified
                && let Some(switch) = switch_to_cache
                && self.backend.resolve_hop_uses_cache(&url, same_origin)
            {
                if is_probe {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        "Hugging Face range probe redirected to the content cache",
                    ));
                }
                // The grant can be range-scoped. Resolve the unread suffix once
                // after all concurrent parts have been dropped.
                switch.cancel();
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "renewed Hugging Face grant switched to the content cache",
                ));
            }
            let response = self
                .backend
                .part_get(
                    &url,
                    same_origin.then_some(authorization),
                    range,
                    (hub_read || verified).then_some(&self.guard),
                )
                .await?;
            if !response.status().is_redirection() {
                if response.status().is_success() && !verified {
                    if !hub_read {
                        return Err(identity_changed());
                    }
                    if &url != hub {
                        // Across Hub paths the repeated wire ETag must identify content.
                        let wire_etag = self
                            .guard
                            .precondition
                            .as_ref()
                            .filter(|(name, _)| name == reqwest::header::IF_MATCH)
                            .and_then(|(_, value)| {
                                value.to_str().ok()?.strip_prefix('"')?.strip_suffix('"')
                            });
                        if !wire_etag.is_some_and(|tag| {
                            parse::is_commit_sha(tag) || parse::decode_hex_sha256(tag).is_some()
                        }) {
                            return Err(unbound_redirect());
                        }
                    }
                }
                return Ok(response);
            }
            if let Some(identity) = LinkedIdentity::from_headers(
                response.headers(),
                self.backend.config.repo_type.is_bucket(),
            ) && let Some(etag) = etag
            {
                if identity.etag != etag {
                    return Err(identity_changed());
                }
                verified |= same_origin && parse::decode_hex_sha256(etag).is_some();
            }
            url = redirect_location(&response, &url)?;
            if !verified && !is_same_origin(&url, hub) {
                return Err(unbound_redirect());
            }
        }
        Err(Error::new(
            ErrorCode::Transient,
            format!("Hugging Face range request did not settle after {MAX_RESOLVE_HOPS} redirects"),
        ))
    }

    async fn response(
        &self,
        range: &str,
        is_probe: bool,
    ) -> Result<(reqwest::Response, Option<&CdnPartGrant>)> {
        let grant = match &self.source {
            PartSource::Hub { .. } => {
                let response = self
                    .resolve_range(range, is_probe, self.switch_to_cache.as_ref())
                    .await?;
                return Ok((response, None));
            }
            PartSource::Cdn(grant) => grant,
        };
        let current = grant.current.lock().clone();
        if let Some(url) = current {
            let response = self
                .backend
                .part_get(&url, None, range, Some(&self.guard))
                .await?;
            let status = response.status();
            let renew = status.is_redirection()
                || status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                || rejects_cdn_grant(status.as_u16());
            if is_probe || !renew {
                return Ok((response, None));
            }
            // A concurrent worker may already have obtained a replacement.
            grant.current.lock().take_if(|current| *current == url);
        }
        // A replacement can expire or be scoped to a different byte range.
        // Resolve this exact range once, under the original linked identity.
        let response = self
            .resolve_range(range, is_probe, self.switch_to_cache.as_ref())
            .await?;
        Ok((response, Some(grant)))
    }

    fn part_answer(
        &self,
        response: reqwest::Response,
        range: &ByteRange,
        is_probe: bool,
    ) -> Result<PartAnswer> {
        match response.status() {
            reqwest::StatusCode::PRECONDITION_FAILED => Err(Error::new(
                ErrorCode::ObjectModified,
                "Hugging Face part precondition failed (HTTP 412)",
            )),
            status if !PartAnswer::handles_status(status, is_probe) => Ok(PartAnswer::HttpError(
                self.backend
                    .map_response(status.as_u16(), Some(response.headers())),
                parallel::retry_after(response.headers()),
            )),
            _ => PartAnswer::from_response(response, range, self.total, &self.guard, is_probe),
        }
    }
}

impl PartSender for HfPartSender {
    fn manages_origin_permits(&self) -> bool {
        true
    }

    fn send_part(
        &self,
        range: ByteRange,
        is_probe: bool,
    ) -> futures::future::BoxFuture<'static, Result<PartAnswer>> {
        let sender = self.clone();
        Box::pin(async move {
            let header = read_range_header(Some(&range))?.expect("a part has a range");
            let (response, renewed) = match sender.response(&header, is_probe).await {
                Err(error) if is_authorization_change(&error) => {
                    return Ok(PartAnswer::Unusable(error));
                }
                result => result?,
            };
            let answer = sender.part_answer(response, &range, is_probe)?;
            if let (Some(grant), PartAnswer::Ranged(response)) = (renewed, &answer)
                && !is_same_origin(response.url(), &grant.hub)
            {
                grant
                    .current
                    .lock()
                    .get_or_insert_with(|| response.url().clone());
            }
            Ok(answer)
        })
    }
}

const AUTHORIZATION_CHANGED: &str =
    "Hugging Face credentials changed during the read; retry the read";

/// A part found the Hub credentials changed since the read began. That does
/// not show the file changed, so the probe declines to the original response
/// and a committed part fails the read as `Transient`, for a retry to start
/// under the new credentials.
fn authorization_changed() -> Error {
    Error::new(ErrorCode::Transient, AUTHORIZATION_CHANGED)
}

fn is_authorization_change(error: &Error) -> bool {
    error.code() == ErrorCode::Transient && error.message() == AUTHORIZATION_CHANGED
}

/// The admitted target of a redirect `response` from `from`: relative forms
/// resolve against the URL that answered, the `Location`'s userinfo is
/// dropped, and the target must pass `admit_resolve_redirect`. Whether the
/// hop carries the Hub bearer is decided by the caller, by origin.
fn redirect_location(response: &reqwest::Response, from: &Url) -> Result<Url> {
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "Hugging Face resolve answered a redirect without a \
                 Location header",
            )
        })?;
    // Resolve relative forms against the URL that answered.
    let redirect_target = from.join(location).map(without_userinfo).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "Hugging Face resolve answered a redirect with an \
             unparsable Location",
        )
    })?;
    admit_resolve_redirect(&redirect_target)?;
    Ok(redirect_target)
}

/// Open-ended ranges emit `bytes=start-`; inverted ranges are refused with
/// `InvalidArgument` before any wire call so a bad slice cannot panic the
/// host-side follower.
fn read_range_header(range: Option<&ByteRange>) -> Result<Option<String>> {
    let Some(range) = range else {
        return Ok(None);
    };
    if let Some(end) = range.end_inclusive
        && end < range.start
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "huggingface read: inverted byte range start={} end_inclusive={end}",
                range.start
            ),
        ));
    }
    let end = range
        .end_inclusive
        .map(|end| end.to_string())
        .unwrap_or_default();
    Ok(Some(format!("bytes={}-{end}", range.start)))
}

/// The canonical identity carried on a `resolve` 302: for a repository the
/// content sha256 (`x-linked-etag`) and the serving commit (`x-repo-commit`),
/// for a Storage Bucket the Xet content hash the Hub names explicitly
/// (`x-xet-hash`), plus the real object size (`x-linked-size`) either way.
/// Captured before the redirect is followed so the final `ObjectInfo`
/// reports the same etag `stat` does, even though the byte stream comes from
/// a CDN response that carries a different tag.
struct LinkedIdentity {
    etag: String,
    size: Option<u64>,
    repo_commit: Option<String>,
}

impl LinkedIdentity {
    fn from_headers(headers: &reqwest::header::HeaderMap, bucket: bool) -> Option<Self> {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(strip_etag_wire_form)
        };
        // A bucket's `x-linked-etag` is the same hash in quoted form, so it
        // only stands in when the explicit header is missing; it never
        // overrides the hash the Hub names.
        let etag = if bucket {
            header("x-xet-hash").or_else(|| header("x-linked-etag"))?
        } else {
            header("x-linked-etag")?
        };
        Some(Self {
            etag,
            size: headers
                .get("x-linked-size")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok()),
            repo_commit: headers
                .get("x-repo-commit")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string),
        })
    }
}

/// A redirect target without the userinfo its `Location` carried. The
/// transport turns URL userinfo into an `Authorization: Basic` header, and a
/// redirect names where to go next, not who to be there: a hop carries the
/// connection's bearer on the Hub's origin and no `Authorization` anywhere
/// else, whatever the server wrote.
fn without_userinfo(mut target: Url) -> Url {
    let _ = target.set_username("");
    let _ = target.set_password(None);
    target
}

/// Admit a `resolve` redirect target before it is fetched.
///
/// This judges the host as written. A name that resolves to an
/// instance-metadata address is refused by the direct client's resolver
/// (`http::build_http_client`) before the connector dials it.
///
/// Every `http` or `https` target is followed, on any host and port, and an
/// `https` → `http` hop like any other: a hop that leaves the endpoint's
/// origin carries no bearer, so there is nothing for it to disclose. Two
/// targets are refused because of what they would fetch rather than what
/// they would be sent. A scheme other than `http` and `https` (notably
/// `file://`) is not a redirect this client can follow, and a cloud
/// instance-metadata endpoint answers with the process's own credentials, so
/// a hostile endpoint cannot steer the read at either.
///
/// An upload target is held to a narrower rule on its transport
/// (`lfs::offorigin_target_allowed`), and the difference is what the request
/// carries. A read hop that leaves the endpoint's origin sends no Hub bearer
/// and no request body; of the caller's request it still carries the byte
/// range that was asked for (`Range`), on a cleartext hop too. An upload
/// sends the caller's data as its body, so that body does not travel in
/// cleartext: the batch endpoint chooses the destination, which must be
/// `https`, on any host, and only an endpoint that is itself cleartext
/// loopback may also name a cleartext loopback target. Neither rule limits
/// which host is reached. A read hop can fetch from any `http` or `https`
/// host this process can reach, as an `http` connection's redirect can;
/// where that matters, the control is the process's egress policy.
///
/// # Errors
///
/// [`ErrorCode::PermissionDenied`], naming the scheme or the origin only.
fn admit_resolve_redirect(target: &Url) -> Result<()> {
    if !matches!(target.scheme(), "http" | "https") {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "Hugging Face resolve redirected to a target that is neither http nor \
                 https (scheme '{}'), which is not followed",
                target.scheme()
            ),
        ));
    }
    ovstorage_plugin::instance_metadata::refuse_instance_metadata(target)
}

/// Validate a `206 Content-Range` against the requested interval and return
/// the object total. The start must equal the requested start (a server
/// answering `bytes 0-3/…` to a `bytes 100-103` request would otherwise hand
/// back bytes from the wrong offset), and the end must match the requested
/// end or the object's last byte.
fn validate_content_range_206(
    header: Option<&String>,
    requested: Option<&ByteRange>,
) -> Result<u64> {
    let mismatch = |detail: &str| {
        Error::new(
            ErrorCode::Internal,
            format!("Hugging Face 206 response {detail}"),
        )
    };
    let raw = header.ok_or_else(|| mismatch("carried no Content-Range"))?;
    // `bytes START-END/TOTAL` (TOTAL may be `*`).
    let spec = raw
        .trim()
        .strip_prefix("bytes ")
        .ok_or_else(|| mismatch("Content-Range was not a `bytes` range"))?;
    let (range_part, total_part) = spec
        .split_once('/')
        .ok_or_else(|| mismatch("Content-Range lacked a `/total`"))?;
    let (start_text, end_text) = range_part
        .split_once('-')
        .ok_or_else(|| mismatch("Content-Range lacked a `start-end`"))?;
    let start: u64 = start_text
        .trim()
        .parse()
        .map_err(|_| mismatch("Content-Range start was not a number"))?;
    let end: u64 = end_text
        .trim()
        .parse()
        .map_err(|_| mismatch("Content-Range end was not a number"))?;
    let total = total_part.trim().parse::<u64>().ok();
    if end < start {
        return Err(mismatch("Content-Range end preceded start"));
    }
    let requested = requested.ok_or_else(|| mismatch("arrived for an unranged request"))?;
    if start != requested.start {
        return Err(mismatch("started at the wrong offset"));
    }
    if let Some(requested_end) = requested.end_inclusive {
        // The server may clamp the end to the object's last byte.
        let clamped = total.map(|total| requested_end.min(total.saturating_sub(1)));
        if end != requested_end && Some(end) != clamped {
            return Err(mismatch("ended at the wrong offset"));
        }
    }
    total.ok_or_else(|| mismatch("did not report an object total"))
}

fn lowercase_headers(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        if let Ok(text) = value.to_str() {
            map.insert(name.as_str().to_ascii_lowercase(), text.to_string());
        }
    }
    map
}

/// Per-response identity fields; only `etag` is the SPI precondition token.
struct HttpIdentity {
    etag_strength: EtagStrength,
    etag: Option<String>,
    size: Option<u64>,
    mtime: Option<SystemTime>,
}

fn identity_from_headers(
    headers: &HashMap<String, String>,
    observed_len: Option<u64>,
    total_size: Option<u64>,
) -> HttpIdentity {
    let (etag, etag_strength) =
        normalize_optional_wire_etag(headers.get("etag").map(String::as_str));
    let mtime = headers
        .get("last-modified")
        .and_then(|raw| httpdate::parse_http_date(raw).ok());
    let size = total_size
        .or_else(|| {
            headers
                .get("content-length")
                .and_then(|value| value.parse().ok())
        })
        .or(observed_len);
    HttpIdentity {
        etag_strength,
        etag,
        size,
        mtime,
    }
}

/// Response headers that must not be republished as object metadata: they
/// describe the connection's identity or session, not the bytes.
const NON_METADATA_RESPONSE_HEADERS: &[&str] = &[
    "authorization",
    "authentication-info",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "set-cookie",
    "set-cookie2",
    "www-authenticate",
];

/// Republish the origin's response headers as object system metadata, minus
/// the credential/session set. A denylist, deliberately, so `x-repo-commit`
/// and future Hub headers arrive intact. (Only the direct-read 200 path runs
/// through here; a resolve 3xx is followed or minted before its headers could
/// be republished.)
fn headers_to_metadata(headers: HashMap<String, String>) -> SystemMetadata {
    headers
        .into_iter()
        .filter(|(name, _)| {
            !NON_METADATA_RESPONSE_HEADERS
                .iter()
                .any(|banned| name.eq_ignore_ascii_case(banned))
        })
        .collect()
}

/// Byte stream that surfaces host cancellation as `ErrorCode::Cancelled`
/// mid-body instead of hanging on a stalled origin.
struct CancelableStream<S> {
    inner: Option<S>,
    cancelled: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<S> CancelableStream<S> {
    fn new(inner: S, cancel: Option<CancellationToken>) -> Self {
        let cancelled = cancel.map(|token| {
            Box::pin(token.cancelled_owned()) as Pin<Box<dyn Future<Output = ()> + Send>>
        });
        Self {
            inner: Some(inner),
            cancelled,
        }
    }
}

impl<S> futures::Stream for CancelableStream<S>
where
    S: futures::Stream<Item = Result<bytes::Bytes>> + Unpin,
{
    type Item = Result<bytes::Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let cancelled_now = match this.cancelled.as_mut() {
            Some(fut) => fut.as_mut().poll(cx).is_ready(),
            None => false,
        };
        if cancelled_now {
            this.inner = None;
            return Poll::Ready(Some(Err(Error::new(
                ErrorCode::Cancelled,
                "cancelled by host",
            ))));
        }
        match Pin::new(inner).poll_next(cx) {
            Poll::Ready(None) => {
                this.inner = None;
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverted_range_is_refused_at_the_plugin_boundary() {
        let range = ByteRange {
            start: 10,
            end_inclusive: Some(3),
        };
        let err = read_range_header(Some(&range)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            read_range_header(Some(&ByteRange {
                start: 5,
                end_inclusive: None,
            }))
            .unwrap()
            .as_deref(),
            Some("bytes=5-")
        );
        assert_eq!(
            read_range_header(Some(&ByteRange {
                start: 0,
                end_inclusive: Some(9),
            }))
            .unwrap()
            .as_deref(),
            Some("bytes=0-9")
        );
    }

    #[test]
    fn content_range_206_validates_the_selected_interval() {
        let range = ByteRange {
            start: 100,
            end_inclusive: Some(103),
        };
        // Correct 206 for a 100-103 request.
        assert_eq!(
            validate_content_range_206(Some(&"bytes 100-103/1000".to_string()), Some(&range))
                .unwrap(),
            1000
        );
        // The wrong-offset case the reviewer flagged: 0-3 for a 100-103 ask.
        let err = validate_content_range_206(Some(&"bytes 0-3/1000".to_string()), Some(&range))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        // Missing Content-Range on a 206 is a protocol violation.
        assert!(validate_content_range_206(None, Some(&range)).is_err());
        // The server may clamp the end to the object's last byte.
        let open = ByteRange {
            start: 0,
            end_inclusive: Some(4096),
        };
        assert_eq!(
            validate_content_range_206(Some(&"bytes 0-9/10".to_string()), Some(&open)).unwrap(),
            10
        );
    }

    #[test]
    fn credential_headers_are_not_republished_as_metadata() {
        let mut headers = HashMap::new();
        headers.insert("x-repo-commit".to_string(), "deadbeef".to_string());
        headers.insert("set-cookie".to_string(), "session=secret".to_string());
        headers.insert("www-authenticate".to_string(), "Bearer".to_string());
        let metadata = headers_to_metadata(headers);
        assert_eq!(
            metadata.get("x-repo-commit").map(String::as_str),
            Some("deadbeef")
        );
        assert!(!metadata.contains_key("set-cookie"));
        assert!(!metadata.contains_key("www-authenticate"));
    }

    #[test]
    fn userinfo_in_a_location_never_reaches_the_next_request() {
        for (location, expected) in [
            (
                "http://mallory:secret@cdn.example/blob?sig=1",
                "http://cdn.example/blob?sig=1",
            ),
            ("https://user@cdn.example/blob", "https://cdn.example/blob"),
            ("https://cdn.example/blob", "https://cdn.example/blob"),
        ] {
            assert_eq!(
                without_userinfo(Url::parse(location).unwrap()).as_str(),
                expected
            );
        }
    }

    #[test]
    fn a_resolve_redirect_is_followed_to_any_http_or_https_target() {
        let admit = |url: &str| admit_resolve_redirect(&Url::parse(url).unwrap());
        for followed in [
            "https://cdn-lfs.huggingface.co/blob",
            "https://cdn.example:8443/blob",
            "http://127.0.0.1:9099/blob",
            "http://[::1]:9099/blob",
            // Cleartext to a host that is not loopback: followed like any
            // other hop off the endpoint's origin, without the bearer.
            "http://cdn.example/blob",
            "http://10.0.0.7:8080/blob",
        ] {
            assert!(admit(followed).is_ok(), "{followed}");
        }
        // Refused for what they would fetch: a local file, another protocol,
        // and the instance's own credentials.
        for refused in [
            "file:///etc/passwd",
            "ftp://cdn.example/blob",
            "http://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/computeMetadata/v1/",
        ] {
            let error = admit(refused).unwrap_err();
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "{refused}");
            assert!(
                !error.message().contains("meta-data") && !error.message().contains("passwd"),
                "the refusal names the scheme or origin only: {}",
                error.message()
            );
        }
    }

    #[test]
    fn identity_without_content_length_leaves_size_unknown() {
        let identity = identity_from_headers(&HashMap::new(), None, None);
        assert!(identity.size.is_none());
        assert!(identity.etag.is_none());
        assert_eq!(identity.etag_strength, EtagStrength::Unspecified);
        assert!(identity.mtime.is_none());
    }

    #[test]
    fn direct_response_etag_strength_comes_from_http_syntax() {
        for (wire, expected_token, expected_strength) in [
            ("\"strong\"", "strong", EtagStrength::Strong),
            ("W/\"weak\"", "weak", EtagStrength::Weak),
            ("bare", "bare", EtagStrength::Unspecified),
        ] {
            let headers = HashMap::from([("etag".to_string(), wire.to_string())]);
            let identity = identity_from_headers(&headers, None, None);
            assert_eq!(identity.etag.as_deref(), Some(expected_token));
            assert_eq!(identity.etag_strength, expected_strength);
        }
    }
}
