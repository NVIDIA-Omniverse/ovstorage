// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `NucleusBackend` operations plus the
//! `NucleusContinuation` codec for the `write_redirect` / `continue_write` roundtrip.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use nucleus_client::LftClient;
use nucleus_client::types::{PathAtBranch, PathAtVersion, PathsToCopy, PathsToRename, StatusType};
use ovstorage_plugin::instance_metadata::refuse_instance_metadata;
use ovstorage_plugin::{
    AccessDecision, AccessOps, BodyStream, CancellationToken, Capabilities, ChangeKindSet,
    CopyOptions, CreateDirectoryOptions, DeleteDirectoryOptions, DeleteOptions,
    EffectivePermissions, Error, ErrorCode, IfDestExists, InfoFields, ListOptions,
    ListVersionsOptions, ObjectInfo, ObjectKind, ReadOptions, RedactedUrl, RenameOptions,
    ResolvedTarget, Result, StatOptions, SystemMetadata, UpdateMetadataOptions, Url,
    VersionListOrder, WatchDirectoryOptions, WriteOptions, WriteResult,
};
use ovstorage_plugin::{
    BackendChangeStream, BackendItemInfo, HttpRequest, ReadRedirect, ReadResult,
    RedirectBodySource, RedirectCredential, RedirectResultBatch, RedirectScope, ResponseParsing,
    ResultCapture, WriteRedirect, WriteRedirectBatch, WriteStep, race_cancel,
    validate_redirect_results,
};

use tracing::Instrument;

use super::ancestors::Ensured;
use super::convert::{
    create_asset_to_object_info, list_entry_to_item, omni1_etag, path_at_version, poisoned_state,
    read_result_to_object_info, stat2_to_object_info, update_asset_to_object_info,
};
use super::session::NucleusShared;
use super::watch::WatchIter;
use crate::address::{
    NucleusTarget, checkpoint_selector, parse_nucleus_address, path_is_under_prefix,
};
use crate::convert::{check_read_pin, require_etag_only_if_match};
use crate::ops::{NucleusOps, acl_to_effective_permissions, status_to_result};

pub struct NucleusBackend {
    server: String,
    prefix: String,
    root: Url,
    shared: Arc<NucleusShared>,
}

/// The directory form of a Nucleus path: one trailing separator.
///
/// **A directory verb derives this itself**, as every other backend in the tree
/// now does. `x` and `x/` name one node, so the host does not rewrite a
/// directory-verb address to match the slot — choosing for the backend would be
/// choosing which object a `delete_directory` destroys. Nucleus needs it more
/// sharply than the flat stores do: `delete2` takes the path verbatim, so a
/// slashless `delete_directory("omniverse://srv/docs")` would target the FILE
/// `/docs` rather than the folder `/docs/`, and `list2` would return the
/// contents of a sibling named `docsx` as well.
///
/// The root is already `/` and is left alone; appending would make `//`.
pub(super) fn directory_path(path: &str) -> String {
    if path.is_empty() || path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}/")
    }
}

/// Fold a batched omni1 mutation's top-level status and its first per-path
/// status into one `Result`, so a `NotFound` from either drives the same
/// ancestor retry.
fn batch_status(status: StatusType, responses: &[StatusType], op: &str) -> Result<()> {
    status_to_result(status, op)?;
    if let Some(per_path) = responses.first() {
        status_to_result(*per_path, &format!("{op} entry"))?;
    }
    Ok(())
}

/// Map the status of the first frame of a `read_asset_version` answer.
///
/// A successful answer is one `OK` content frame per history entry, starting
/// at the asset's last full update, closed by a `Latest` frame that carries no
/// etag and no content. A failed answer is a single error frame. An answer
/// that opens with `Latest` therefore holds no content frame: it describes no
/// bytes and is never an empty asset, which arrives as an `OK` frame without
/// content. The server answers this way when every attempt to reserve the
/// asset's content fails, through contention between concurrent readers of
/// that content or a damaged reference count, and when the asset's record
/// holds no history entry from its last full update onward. Contention passes,
/// so the answer is a retryable `Transient` failure; a damaged record fails
/// the same way once the caller's retries are spent.
fn read_answer_status(status: StatusType) -> Result<()> {
    match status {
        StatusType::Latest => Err(Error::new(
            ErrorCode::Transient,
            "nucleus read_asset_version: the server answered without a content frame",
        )),
        status => status_to_result(status, "read_asset_version"),
    }
}

fn read_redirect_credential(
    lft: &LftClient,
    redirect_url: &str,
) -> Result<(Vec<(String, String)>, RedirectCredential)> {
    if lft.is_same_http_origin(redirect_url)
        && let Ok(url) = Url::parse(redirect_url)
    {
        if url.scheme() == "http" && !lft.cleartext_session() {
            let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "refusing to send TLS session credentials over http to {host}. \
                     Please serve LFT over https."
                ),
            ));
        }
        return Ok((lft.auth_headers(), RedirectCredential::Connection));
    }
    Ok((lft.user_agent_headers(), RedirectCredential::Unspecified))
}

impl NucleusBackend {
    pub(crate) fn from_shared(shared: Arc<NucleusShared>) -> Self {
        Self {
            server: shared.config.server.clone(),
            prefix: shared.config.prefix.clone(),
            root: shared.config.root.clone(),
            shared,
        }
    }

    fn apply_route_permissions(&self, info: &mut ObjectInfo) {
        if self.shared.config.signed_in_fallback
            && let Some(permissions) = &mut info.effective_permissions
        {
            *permissions &= EffectivePermissions::READ;
        }
    }

    /// The live session cell, for layer-side lifecycle actions that must
    /// reach past the data-path surface (the failed-rotation session clear).
    pub(crate) fn shared(&self) -> &Arc<NucleusShared> {
        &self.shared
    }

    /// The connection's route prefix; ancestor creation never climbs above it.
    pub(super) fn prefix(&self) -> &str {
        &self.prefix
    }

    fn target(&self, target: &ResolvedTarget) -> Result<NucleusTarget> {
        let parsed = parse_nucleus_address(&target.resolved_address)?;
        if parsed.server != self.server {
            return Err(Error::new(
                ErrorCode::NoRoute,
                "Nucleus target server does not match backend server",
            ));
        }
        if !path_is_under_prefix(&parsed.path, &self.prefix) {
            return Err(Error::new(
                ErrorCode::NoRoute,
                "Nucleus target path is outside the configured prefix",
            ));
        }
        Ok(parsed)
    }

    fn ops(&self) -> Result<Arc<dyn NucleusOps>> {
        self.shared
            .ops
            .lock()
            .map_err(poisoned_state)?
            .clone()
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::AuthRequired,
                    "Sign in to this Nucleus connection before issuing object operations",
                )
            })
    }

    /// Reject mutating ops on a `?checkpoint=N` address. Nucleus checkpoints
    /// are frozen historical versions; without this guard the omni1
    /// `PathAtBranch`-typed ops (create_asset, delete2, rename2) silently
    /// strip the version and operate on the head, which loses data.
    /// Read-side ops use `PathAtVersion` and need no guard. Cp source is also
    /// allowed — copying out of an old version is a legitimate use.
    fn reject_checkpoint(parsed: &NucleusTarget, op: &str) -> Result<()> {
        if parsed.checkpoint.is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Nucleus {op}: cannot mutate a frozen checkpoint version \
                     (drop the ?checkpoint=N suffix to operate on the current version)"
                ),
            ));
        }
        Ok(())
    }

    fn reject_user_metadata(opts: &WriteOptions, op: &str) -> Result<()> {
        if opts.user_metadata.as_ref().is_some_and(|m| !m.is_empty()) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "Nucleus {op}: backend has no caller-owned user-metadata facet; \
                     drop opts.user_metadata or target a backend that supports it"
                ),
            ));
        }
        Ok(())
    }

    /// `None` when `use_lft = false` or LFT is not yet wired up.
    fn lft(&self) -> Result<Option<Arc<LftClient>>> {
        if !self.shared.config.use_lft {
            return Ok(None);
        }
        Ok(self
            .shared
            .lft_client
            .lock()
            .map_err(poisoned_state)?
            .clone())
    }

    /// Buffered commit shared by `write` and the below-LFT-threshold `write_stream` path.
    /// Above-threshold streaming writes return `Unsupported` until LFT redirect plumbing
    /// carries `Body::Stream` through to a streaming `reqwest::Body`.
    pub(crate) async fn commit_buffered(
        &self,
        address: Url,
        parsed: NucleusTarget,
        bytes: Vec<u8>,
        opts: WriteOptions,
    ) -> Result<WriteResult> {
        let ops = self.ops()?;
        let path = PathAtBranch {
            path: parsed.path.clone(),
            branch: parsed.branch.clone(),
        };
        // Universal contract: backends advertising supports_version_listing produce a version on every write; map None to Some("") so omni1 always checkpoints.
        let message = Some(opts.message.clone().unwrap_or_default());
        let info = match &opts.if_dest {
            IfDestExists::MatchEtag(etag) => {
                let result = ops
                    .update_asset(
                        path,
                        Some(etag.clone()),
                        None,
                        Some(bytes.as_slice()),
                        None,
                        None,
                        message,
                    )
                    .await?;
                status_to_result(result.status, "update_asset")?;
                update_asset_to_object_info(address.clone(), result)
            }
            IfDestExists::Overwrite | IfDestExists::Fail => {
                let overwrite = matches!(opts.if_dest, IfDestExists::Overwrite);
                // A write creates its path: the folder is ensured before the body travels.
                let ensured = self.ensure_parent_for_write(&ops, &parsed).await?;
                // The body is borrowed by the wire call, so the one retry re-sends it
                // without ever holding a second copy.
                let result = ops
                    .create_asset(
                        path.clone(),
                        Some(bytes.as_slice()),
                        None,
                        Some(overwrite),
                        message.clone(),
                    )
                    .await?;
                let result = match status_to_result(result.status, "create_asset") {
                    Ok(()) => result,
                    // A set-answered parent may be stale: re-ensure it live and
                    // re-send once. The body goes out twice only on this path.
                    Err(err)
                        if err.code() == ErrorCode::NotFound && ensured.retry_after_not_found() =>
                    {
                        if let Err(recovery) = self.recreate_parent(&ops, &parsed).await {
                            Self::note_recovery_failure(&recovery);
                            return Err(err);
                        }
                        let result = ops
                            .create_asset(
                                path,
                                Some(bytes.as_slice()),
                                None,
                                Some(overwrite),
                                message,
                            )
                            .await?;
                        status_to_result(result.status, "create_asset")?;
                        result
                    }
                    Err(err) => return Err(err),
                };
                self.remember_parent(&parsed)?;
                create_asset_to_object_info(address.clone(), result)
            }
        };
        Ok(WriteResult { info })
    }

    /// Finalize an LFT upload via `create_asset`/`update_asset(content_id=Some(N))`
    /// over the omni1 websocket after the host has driven the redirect.
    pub(crate) async fn finalize_with_content_id(
        &self,
        address: Url,
        parsed: NucleusTarget,
        content_id: u64,
        opts: &WriteOptions,
    ) -> Result<WriteResult> {
        let ops = self.ops()?;
        let path = PathAtBranch {
            path: parsed.path.clone(),
            branch: parsed.branch.clone(),
        };
        let message = Some(opts.message.clone().unwrap_or_default());
        let info = match &opts.if_dest {
            IfDestExists::MatchEtag(etag) => {
                let response = ops
                    .update_asset(
                        path,
                        Some(etag.clone()),
                        None,
                        None,
                        Some(content_id),
                        None,
                        message,
                    )
                    .await?;
                status_to_result(response.status, "update_asset")?;
                update_asset_to_object_info(address.clone(), response)
            }
            IfDestExists::Overwrite | IfDestExists::Fail => {
                let overwrite = matches!(opts.if_dest, IfDestExists::Overwrite);
                let ensured = self.ensure_parent_for_write(&ops, &parsed).await?;
                let response = ops
                    .create_asset(
                        path.clone(),
                        None,
                        Some(content_id),
                        Some(overwrite),
                        message.clone(),
                    )
                    .await?;
                let response = match status_to_result(response.status, "create_asset") {
                    Ok(()) => response,
                    Err(err)
                        if err.code() == ErrorCode::NotFound && ensured.retry_after_not_found() =>
                    {
                        if let Err(recovery) = self.recreate_parent(&ops, &parsed).await {
                            Self::note_recovery_failure(&recovery);
                            return Err(err);
                        }
                        let response = ops
                            .create_asset(path, None, Some(content_id), Some(overwrite), message)
                            .await?;
                        status_to_result(response.status, "create_asset")?;
                        response
                    }
                    Err(err) => return Err(err),
                };
                self.remember_parent(&parsed)?;
                create_asset_to_object_info(address.clone(), response)
            }
        };
        Ok(WriteResult { info })
    }

    /// Build a multi-part `WriteRedirectBatch` to the LFT upload URL: one
    /// `WriteRedirect` per part, each carrying its own `Content-Start` so
    /// the server can derive `part_number = Content-Start / chunk + 1`.
    /// Files <= chunk size collapse to a single part.
    ///
    /// The server's per-PUT cap is 24 MiB (`CLIENT_MAX_SIZE` in the LFT
    /// server); we defensively clamp the part size to 20 MiB if a
    /// deployment ever advertises a larger `multipart_chunk_size`, which
    /// would otherwise 413 the upload.
    pub(crate) fn build_lft_redirect_batch(
        &self,
        parsed: &NucleusTarget,
        opts: &WriteOptions,
        lft: &LftClient,
        lft_info: &nucleus_client::LftUploadInfo,
        total_len: u64,
    ) -> Result<WriteRedirectBatch> {
        const PART_SIZE_CEILING: u64 = 20 * 1024 * 1024;
        let advertised = lft.chunk_size().max(1);
        let chunk = if advertised > PART_SIZE_CEILING {
            tracing::warn!(
                advertised,
                clamped_to = PART_SIZE_CEILING,
                "nucleus LFT: server-advertised multipart_chunk_size exceeds the 24 MiB \
                 per-PUT cap; clamping to stay under it"
            );
            PART_SIZE_CEILING
        } else {
            advertised
        };
        let part_count = if total_len == 0 {
            1
        } else {
            total_len.div_ceil(chunk)
        };
        let expires = SystemTime::now() + Duration::from_secs(300);
        let (if_match_etag, no_overwrite) = match &opts.if_dest {
            IfDestExists::MatchEtag(etag) => (Some(etag.clone()), false),
            IfDestExists::Fail => (None, true),
            IfDestExists::Overwrite => (None, false),
        };
        let cont = NucleusContinuation {
            path: parsed.path.clone(),
            branch: parsed.branch.clone(),
            content_id: lft_info.content_id,
            if_match_etag,
            no_overwrite,
            message: opts.message.clone(),
        };
        let continuation = encode_nucleus_continuation(&cont);
        let mut redirects = Vec::with_capacity(part_count as usize);
        for i in 0..part_count {
            let offset = i * chunk;
            let len = if total_len == 0 {
                0
            } else {
                chunk.min(total_len - offset)
            };
            let headers = lft.part_headers(
                &lft_info.content_id_str,
                lft_info.content_id,
                offset,
                &parsed.path,
            );
            redirects.push(WriteRedirect {
                request: HttpRequest {
                    method: "PUT".into(),
                    url: lft_info.upload_url.clone(),
                    headers,
                },
                body_source: RedirectBodySource::UserBytes { offset, len },
                result_capture: ResultCapture::default(),
                expires_at: expires,
                scope: RedirectScope {
                    physical_url_prefix: lft_info.upload_url.clone(),
                    operations: AccessOps {
                        write: true,
                        ..AccessOps::default()
                    },
                    expires_at: expires,
                    // `part_headers` carries the LFT connection's own
                    // authentication, which names neither this object nor this
                    // upload and outlives the redirect.
                    credential: RedirectCredential::Connection,
                },
                audit_id: format!("nucleus-lft-write:{}:{}", parsed.path, i),
                policy_epoch: 0,
            });
        }
        Ok(WriteRedirectBatch {
            continuation,
            redirects,
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct NucleusContinuation {
    /// The path and branch this continuation was minted for. (`branch` is
    /// always `None` in practice: the only address spelling that yields one is
    /// `?branch&N`, which also yields a checkpoint, and every mutating verb
    /// refuses a checkpoint.) Written to the encoded form but never read back
    /// from it. The broker's client-driven RPC authenticates the blob and its
    /// address binding, but direct SPI callers, follower routes, and unsealed
    /// hosts have no equivalent Layer guarantee, so `continue_write` re-derives
    /// both from the authorized request address. `skip_deserializing` makes an
    /// unsealed caller's path unreachable rather than merely unused; both are
    /// still serialized so a continuation minted here stays decodable by a
    /// peer replica running an earlier build while an upload is in flight.
    #[serde(skip_deserializing)]
    pub path: String,
    #[serde(skip_deserializing)]
    pub branch: Option<String>,
    pub content_id: u64,
    pub if_match_etag: Option<String>,
    pub no_overwrite: bool,
    /// Persisted across the redirect round-trip so finalize sees the same
    /// `WriteOptions::message` the original `write_redirect` was given.
    #[serde(default)]
    pub message: Option<String>,
}

pub(crate) fn encode_nucleus_continuation(cont: &NucleusContinuation) -> Vec<u8> {
    serde_json::to_vec(cont).expect("NucleusContinuation serialization is infallible")
}

pub(super) fn decode_nucleus_continuation(raw: &[u8]) -> Result<NucleusContinuation> {
    serde_json::from_slice(raw).map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("invalid Nucleus write continuation: {err}"),
        )
    })
}

/// The Nucleus object/data operations delegated to by
/// `crate::layer::NucleusLayer`. The recovery loop
/// (`ConnectionSet::with_recovery` + `NucleusDriver::refresh`) owns
/// refresh-and-retry-once at the layer.
impl NucleusBackend {
    /// `versioned_address` on a file costs one `get_checkpoints` plus one
    /// `stat2` at the chosen checkpoint on top of the stat2 probes. The facts
    /// returned (etag, size, mtime, ...) are that checkpoint's own rather than
    /// the head's, so a save landing between the two calls cannot leave the
    /// pin naming newer bytes than the facts describe; the address stays the
    /// requested one. When the address already carries a `?branch&checkpoint`
    /// pin, that pin names one checkpoint and is echoed without a lookup.
    /// Folders and files without checkpoints carry `None` and keep their head
    /// facts.
    pub async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let parsed = self.target(&target)?;
        let address = target.resolved_address.clone();
        let span = tracing::info_span!("nucleus.stat", op = "stat", plugin = "nucleus", "object.address" = %RedactedUrl(&address));
        // Without a trailing slash, probe the file spelling first. A file takes
        // one stat2 RPC. A folder or missing path takes two sequential RPCs
        // because any file probe failure triggers the trailing-slash probe.
        let needs_dual_probe = !parsed.path.ends_with('/');
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let address = address.clone();
            async move {
                let ops = self.ops()?;
                let mut info = if !needs_dual_probe {
                    let result = ops.stat2(path_at_version(&parsed)).await?;
                    status_to_result(result.status, "stat2")?;
                    stat2_to_object_info(address.clone(), result)
                } else {
                    let probe = async |path| {
                        let result = ops.stat2(path).await?;
                        status_to_result(result.status, "stat2")?;
                        Ok::<_, Error>(result)
                    };
                    match probe(path_at_version(&parsed)).await {
                        Ok(file_result) => stat2_to_object_info(address.clone(), file_result),
                        Err(file_err) => {
                            let mut folder_target = parsed.clone();
                            folder_target.path.push('/');
                            let Ok(folder_result) = probe(path_at_version(&folder_target)).await
                            else {
                                return Err(file_err);
                            };
                            let mut folder_address = address.clone();
                            let new_path = format!("{}/", folder_address.path());
                            folder_address.set_path(&new_path);
                            stat2_to_object_info(folder_address, folder_result)
                        }
                    }
                };
                if info.kind == ObjectKind::File {
                    match parsed.checkpoint {
                        Some(checkpoint) => {
                            info.versioned_address =
                                Some(checkpoint_address(&address, &parsed, checkpoint));
                        }
                        None if opts.versioned_address => {
                            if let Some(checkpoint) = latest_checkpoint_id(&*ops, &parsed).await? {
                                info = checkpoint_pinned_info(&*ops, &address, &parsed, checkpoint)
                                    .await?;
                            }
                        }
                        None => {}
                    }
                }
                self.apply_route_permissions(&mut info);
                Ok(info)
            }
        })
        .instrument(span)
        .await
    }

    pub async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        require_etag_only_if_match(opts.if_match.as_deref())?;
        // Reject inverted ranges with the more specific InvalidArgument
        // before the blanket Unsupported refusal below: an inverted
        // range from a buggy caller is best surfaced as a typed error
        // rather than silently falling through into the catch-all
        // message (or panicking a downstream slice).
        if let Some(range) = opts.range.as_ref()
            && let Some(end) = range.end_inclusive
            && end < range.start
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Nucleus read: inverted byte range: start={} end_inclusive={end}",
                    range.start,
                ),
            ));
        }
        if opts.range.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus read: ranged reads are not supported by omni1 read_asset_version",
            ));
        }
        let parsed = self.target(&target)?;
        let address = target.resolved_address.clone();
        let span = tracing::info_span!("nucleus.read", op = "read", plugin = "nucleus", "object.address" = %RedactedUrl(&address));
        let pin = opts.if_match;
        race_cancel(
            cancel.as_ref(),
            {
                let parsed = parsed.clone();
                let address = address.clone();
                async move {
                    let ops = self.ops()?;
                    let result = ops.read_asset_version(path_at_version(&parsed)).await?;
                    read_answer_status(result.status)?;
                    // The pin is checked against the frame whose bytes this
                    // read returns, inline or behind the LFT redirect, before
                    // either is handed out.
                    let (etag, etag_strength) = omni1_etag(result.etag.clone());
                    check_read_pin(pin.as_deref(), etag.as_deref())?;
                    // Nucleus signals an LFT download by setting uri_redirection;
                    // observed live, it ALSO returns `content: Some([])` (empty
                    // placeholder) alongside, so we cannot gate on `content.is_none()`.
                    // The redirect URL takes precedence whenever it's set.
                    if let Some(redirect_url) = result.uri_redirection.as_deref() {
                        tracing::debug!(redirect.kind = "lft_download", "nucleus read: LFT redirect");
                        let lft = self.lft()?.ok_or_else(|| {
                            Error::new(
                                ErrorCode::Unsupported,
                                "Nucleus server returned an LFT download redirect but the \
                                 plugin has no LftClient (set use_lft=true and authenticate)",
                            )
                        })?;
                        if self.shared.config.signed_in_fallback {
                            let allowed_destination = if let Ok(url) = Url::parse(redirect_url) {
                                refuse_instance_metadata(&url)?;
                                // Compare the percent-encoded omniverse host in HTTP's IDNA form.
                                let addressed_host = self.root.host_str()
                                    .and_then(|host| url::Host::parse(host).ok());
                                addressed_host.zip(url.host())
                                    .is_some_and(|(addressed, destination)| addressed == destination)
                                    && (url.scheme() == "https"
                                        || (url.scheme() == "http"
                                            && nucleus_discovery::is_local_cleartext(&self.server)))
                            } else {
                                false
                            };
                            if !allowed_destination || !lft.is_same_http_origin(redirect_url) {
                                return Err(Error::new(
                                    ErrorCode::PermissionDenied,
                                    "a signed-in Nucleus fallback read requires a redirect to the \
                                     session's LFT origin on the addressed Nucleus host over HTTPS, \
                                     or HTTP when that host is local",
                                ));
                            }
                        }
                        let (headers, credential) = read_redirect_credential(&lft, redirect_url)?;
                        let expires = SystemTime::now() + Duration::from_secs(300);
                        return Ok(ReadResult::Redirect(ReadRedirect {
                            request: HttpRequest {
                                method: "GET".into(),
                                url: redirect_url.to_string(),
                                headers,
                            },
                            // The follower checks the pin against the declared strong omni1
                            // etag and uses it to guard resume and parallel ranged parts.
                            // LFT sends neither ETag nor Last-Modified, so without an
                            // omni1 etag the read stays on one stream and cannot resume.
                            response_parsing: ResponseParsing {
                                etag_header: etag.as_ref().map(|_| "etag".into()),
                                declared_etag: etag,
                                etag_strength,
                                ..ResponseParsing::default()
                            },
                            expires_at: expires,
                            scope: RedirectScope {
                                physical_url_prefix: redirect_url.to_string(),
                                operations: AccessOps {
                                    read: true,
                                    ..AccessOps::default()
                                },
                                expires_at: expires,
                                // LFT uses the connection's credentials. A mounted
                                // URL may carry a signature of unknown scope.
                                credential,
                            },
                            audit_id: format!("nucleus-lft-read:{}", parsed.path),
                            policy_epoch: 0,
                        }));
                    }
                    let bytes = result.content.clone().unwrap_or_default();
                    // Compare lengths, not blob presence: ConnLib yields None without
                    // a NUL separator, and SOWS never yields Some([]). The redirect
                    // branch above intentionally bypasses this inline size guard.
                    // Without a declared size, metadata uses the received length;
                    // there is no expected inline length to validate against.
                    if let Some(declared) = result.size
                        && declared != bytes.len() as u64
                    {
                        return Err(Error::new(
                            ErrorCode::ContentMismatch,
                            format!(
                                "nucleus read_asset_version: server declared size {declared} but returned {} inline bytes",
                                bytes.len()
                            ),
                        ));
                    }
                    let info = read_result_to_object_info(address, &result, &bytes);
                    Ok(ReadResult::Bytes { bytes, info })
                }
            },
        )
        .instrument(span)
        .await
    }

    pub async fn write(
        &self,
        target: ResolvedTarget,
        bytes: Vec<u8>,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "write")?;
        Self::reject_user_metadata(&opts, "write")?;
        let address = target.resolved_address.clone();
        let span = tracing::info_span!("nucleus.write", op = "write", plugin = "nucleus", "object.address" = %RedactedUrl(&address));
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let address = address.clone();
            let bytes = bytes.clone();
            let opts = opts.clone();
            async move { self.commit_buffered(address, parsed, bytes, opts).await }
        })
        .instrument(span)
        .await
    }

    pub async fn write_stream(
        &self,
        target: ResolvedTarget,
        stream: BodyStream,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::info_span!("nucleus.write", op = "write", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "write_stream")?;
        Self::reject_user_metadata(&opts, "write_stream")?;
        // Session gate BEFORE the body is touched: a parked / never-signed-in
        // connection must refuse with `AuthRequired` without draining a single
        // chunk (draining first would buffer an unbounded caller body only to
        // throw it away).
        let _ = self.ops()?;
        // Below LFT threshold: drain and use the buffered create_asset path.
        // At/above threshold: inline streaming PUT requires `Body::Stream`
        // propagation through the LFT client (deferred); draining to
        // `Vec<u8>` would be a memory-DoS half-measure forbidden by the
        // public-gateway streaming policy. Use `write_redirect` instead.
        let lft = self.lft()?;
        // ONE effective inline ceiling drives both the routing decision and
        // the drain cap, so the two can never disagree (a gate on the raw
        // server threshold would happily buffer 64 MiB of an ACCURATELY
        // hinted body only for the clamped cap to reject it). The server
        // hint is bounded on both ends: `should_use_lft` treats
        // `threshold == 0` (the handshake's mapping of an omitted
        // `lft_threshold`) as never-LFT, so 0 means "the default inline
        // cap", not a 0-byte ceiling that would fail every nonempty body;
        // and an excessively large server-supplied threshold must not defeat
        // the LOCAL memory bound, so the cap clamps to a plugin-controlled
        // maximum independent of the hint.
        let byte_cap = lft
            .as_ref()
            .map(|lft| {
                if lft.threshold > 0 {
                    lft.threshold
                } else {
                    DEFAULT_LFT_THRESHOLD_BYTES
                }
            })
            .unwrap_or(DEFAULT_LFT_THRESHOLD_BYTES)
            .min(MAX_BUFFERED_WRITE_BYTES);
        // With an LFT redirect path available, a hint-absent or above-ceiling
        // body routes there IMMEDIATELY — before a single chunk buffers.
        if lft.is_some() && opts.size_hint.is_none_or(|n| n > byte_cap) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus write_stream: streams above the inline buffered-write ceiling require \
                 redirect (use write_redirect with an accurate opts.size_hint); inline streaming \
                 PUT pending Body::Stream propagation through the LFT client",
            ));
        }
        // `size_hint` is advisory, not a memory-safety bound: enforce the
        // ceiling while draining (an understated hint, or a no-LFT
        // connection with no redirect path to gate on, stops at the cap
        // instead of collecting unboundedly), and validate each chunk
        // BEFORE it is copied so the accumulator never transiently exceeds
        // the cap.
        let mut bytes = Vec::new();
        for chunk in stream {
            if cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
                return Err(Error::new(ErrorCode::Cancelled, "cancelled by host"));
            }
            let chunk = chunk?;
            if would_exceed_cap(bytes.len() as u64, chunk.len() as u64, byte_cap) {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    format!(
                        "Nucleus write_stream: body exceeded the {byte_cap}-byte buffered-write \
                         ceiling (size_hint understated or absent); supply an accurate \
                         opts.size_hint and use write_redirect, or pass Body::Bytes"
                    ),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        race_cancel(
            cancel.as_ref(),
            self.commit_buffered(target.resolved_address, parsed, bytes, opts),
        )
        .instrument(span)
        .await
    }

    pub async fn write_redirect(
        &self,
        target: ResolvedTarget,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        let span = tracing::info_span!("nucleus.write", op = "write", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "write_redirect")?;
        Self::reject_user_metadata(&opts, "write_redirect")?;
        let lft = self.lft()?.ok_or_else(|| {
            Error::new(
                ErrorCode::Unsupported,
                "Nucleus write_redirect: no LftClient (set use_lft=true and authenticate)",
            )
        })?;
        // Multipart needs a known total length to compute part offsets.
        // Body::Stream of unknown length is deferred work; the host preserves
        // Body::Bytes/Body::LocalFile across redirect rounds and populates
        // size_hint from those, so the practical CLI/SDK paths are covered.
        let total_len = opts.size_hint.ok_or_else(|| {
            Error::new(
                ErrorCode::Unsupported,
                "Nucleus LFT multipart write requires opts.size_hint; \
                 streams of unknown length are not yet supported",
            )
        })?;
        let path = parsed.path.clone();
        let lft_for_generate = Arc::clone(&lft);
        let ops = self.ops()?;
        let parsed_for_ensure = parsed.clone();
        let opts_for_ensure = opts.clone();
        let lft_info = race_cancel(cancel.as_ref(), async move {
            // The mint names the asset path, so its folder is ensured here and the
            // later finalize finds it in the set. An etag precondition asserts the
            // target exists, so its folder does too: no ancestor call for it.
            if !matches!(opts_for_ensure.if_dest, IfDestExists::MatchEtag(_)) {
                self.ensure_parent_for_write(&ops, &parsed_for_ensure)
                    .await?;
            }
            lft_for_generate
                .generate_upload(&path)
                .await
                .map_err(|err| {
                    Error::new(
                        ErrorCode::Internal,
                        format!("Nucleus LFT generate_upload failed: {err:#}"),
                    )
                })
        })
        .instrument(span)
        .await?;
        self.build_lft_redirect_batch(&parsed, &opts, &lft, &lft_info, total_len)
    }

    pub async fn continue_write(
        &self,
        target: ResolvedTarget,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        tracing::debug!(op = "write", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address), "nucleus continue_write");
        validate_redirect_results(&redirects, &results)?;
        for (i, part) in results.results.iter().enumerate() {
            if !(200..300).contains(&part.status_code) {
                let context = format!(
                    "Nucleus LFT upload part {} of {} returned HTTP {} (body: {} bytes)",
                    i + 1,
                    results.results.len(),
                    part.status_code,
                    part.captured_body.len()
                );
                return Err(map_lft_http_status(part.status_code, context));
            }
        }
        let cont = decode_nucleus_continuation(&redirects.continuation)?;
        // Derive the asset from the authorized request address — the same
        // expression `write_redirect` used at mint — rather than reading the
        // path back out of the blob. The broker seals this binding on its
        // client-driven RPC, while the Layer rule keeps direct SPI callers,
        // follower routes, and unsealed hosts safe too.
        let parsed = self.target(&target)?;
        // `write_redirect` refuses a `?checkpoint=N` address, and
        // `finalize_with_content_id` would silently commit to the branch head,
        // so the derived target has to be refused here for the same reason.
        Self::reject_checkpoint(&parsed, "continue_write")?;
        let if_dest = match (cont.if_match_etag, cont.no_overwrite) {
            (Some(etag), _) => IfDestExists::MatchEtag(etag),
            (None, true) => IfDestExists::Fail,
            (None, false) => IfDestExists::Overwrite,
        };
        let opts = WriteOptions {
            if_dest,
            size_hint: None,
            user_metadata: None,
            message: cont.message,
        };
        let address = target.resolved_address.clone();
        let content_id = cont.content_id;
        let result = race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let opts = opts.clone();
            let address = address.clone();
            async move {
                self.finalize_with_content_id(address, parsed, content_id, &opts)
                    .await
            }
        })
        .await?;
        Ok(WriteStep::Done(result))
    }

    pub async fn delete(
        &self,
        target: ResolvedTarget,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // omni1 delete2 takes Vec<PathAtVersion>; PathAtVersion has no etag
        // field, so if-match is not expressible at the protocol level. The
        // host doesn't synthesize CAS (would race a concurrent writer
        // between our stat and the delete). See `project_nucleus_no_conditional_mutate`.
        require_etag_only_if_match(opts.if_match.as_deref())?;
        if opts.if_match.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus delete: if_match preconditions are not expressible in omni1 delete2",
            ));
        }
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "delete")?;
        let span = tracing::info_span!("nucleus.delete", op = "delete", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            async move {
                let ops = self.ops()?;
                let response = ops.delete2(vec![path_at_version(&parsed)]).await?;
                // delete is idempotent: a missing target is success.
                match status_to_result(response.status, "delete2") {
                    Ok(()) => {}
                    Err(err) if err.code() == ErrorCode::NotFound => return Ok(()),
                    Err(err) => return Err(err),
                }
                if let Some(per_path) = response.responses.first() {
                    match status_to_result(*per_path, "delete2 entry") {
                        Ok(()) => {}
                        Err(err) if err.code() == ErrorCode::NotFound => return Ok(()),
                        Err(err) => return Err(err),
                    }
                }
                Ok(())
            }
        })
        .instrument(span)
        .await
    }

    /// One level of a folder as omni1 `list2` reports it.
    ///
    /// `versioned_address` costs one `get_checkpoints` plus one `stat2` per
    /// file entry on top of the single `list2` call: omni1 keeps checkpoints
    /// per path and `list2` does not report them, and the entry's facts are
    /// re-read at the chosen checkpoint so they describe the same bytes the
    /// pin names. A failed lookup fails the page; folders and files without
    /// checkpoints carry `None` and keep their `list2` facts.
    pub async fn list(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        if opts.recursive {
            // omni1 list2 returns one level per call; the SPI rule forbids
            // silently amplifying a single call into N internal calls.
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus list: recursive listing is not supported (omni1 list2 returns one level per call)",
            ));
        }
        let parsed = self.target(&prefix)?;
        let span = tracing::info_span!("nucleus.list", op = "list", plugin = "nucleus", "object.address" = %RedactedUrl(&prefix.resolved_address));
        let prefix_address = prefix.resolved_address.clone();
        let recursive = opts.recursive;
        let versioned_address = opts.versioned_address;
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let prefix_address = prefix_address.clone();
            async move {
                let ops = self.ops()?;
                let path = directory_path(&parsed.path);
                let branches = parsed.branch.clone().map(|b| vec![b]);
                let responses = ops.list2(path.clone(), branches, None, None).await?;
                let mut items = Vec::new();
                // Per-frame status was already validated by `ops.list2`; re-checking
                // here would reject `PartiallyCompleted` frames that the streaming
                // loop deliberately accepts.
                for response in responses {
                    for entry in response.entries.into_iter().flatten() {
                        let Some(mut item) =
                            list_entry_to_item(&prefix_address, &path, entry, recursive)?
                        else {
                            continue;
                        };
                        if versioned_address && item.kind == ObjectKind::File {
                            let child = parse_nucleus_address(&item.address)?;
                            if let Some(checkpoint) = latest_checkpoint_id(&*ops, &child).await? {
                                item = checkpoint_pinned_info(
                                    &*ops,
                                    &item.address,
                                    &child,
                                    checkpoint,
                                )
                                .await?;
                            }
                        }
                        self.apply_route_permissions(&mut item);
                        items.push(item);
                    }
                }
                Ok(items)
            }
        })
        .instrument(span)
        .await
    }

    pub async fn list_versions(
        &self,
        target: ResolvedTarget,
        opts: ListVersionsOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        // omni1 `get_checkpoints` answers the whole history in one call.
        let ListVersionsOptions {} = opts;
        let parsed = self.target(&target)?;
        let span = tracing::info_span!("nucleus.list_versions", op = "list_versions", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        let base_address = target.resolved_address.clone();
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let base_address = base_address.clone();
            async move {
                let ops = self.ops()?;
                let path = PathAtBranch {
                    path: parsed.path.clone(),
                    branch: parsed.branch.clone(),
                };
                let response = ops.get_checkpoints(path).await?;
                status_to_result(response.status, "get_checkpoints")?;
                let mut items = Vec::with_capacity(response.checkpoints.len());
                for checkpoint in response.checkpoints {
                    let Some(id) = checkpoint.checkpoint_id else {
                        continue;
                    };
                    let mut system_metadata = SystemMetadata::new();
                    if let Some(message) = checkpoint.message {
                        system_metadata.insert(CHECKPOINT_MESSAGE_KEY.into(), message);
                    }
                    let address = checkpoint_address(&base_address, &parsed, id);
                    let info = ObjectInfo {
                        etag_strength: Default::default(),
                        address: address.clone(),
                        kind: ObjectKind::File,
                        etag: None,
                        version: Some(id.to_string()),
                        size: None,
                        mtime: None,
                        checksums: Default::default(),
                        effective_permissions: None,
                        system_metadata: (!system_metadata.is_empty()).then_some(system_metadata),
                        user_metadata: None,
                        modified_by: None,
                        versioned_address: Some(address),
                    };
                    items.push(info);
                }
                Ok(items)
            }
        })
        .instrument(span)
        .await
    }

    pub async fn get_latest_version(
        &self,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let parsed = self.target(&target)?;
        let address = target.resolved_address.clone();
        let span = tracing::info_span!(
            "nucleus.get_latest_version",
            op = "get_latest_version",
            plugin = "nucleus",
            "object.address" = %RedactedUrl(&address),
        );
        race_cancel(
            cancel.as_ref(),
            {
                let parsed = parsed.clone();
                let address = address.clone();
                async move {
                    let ops = self.ops()?;
                    let (checkpoint, message) = match parsed.checkpoint {
                        Some(checkpoint) => (checkpoint, None),
                        None => latest_checkpoint(&*ops, &parsed).await?.ok_or_else(|| {
                            Error::new(
                                ErrorCode::Unsupported,
                                "Nucleus path has no checkpoints; create one before requesting the latest version",
                            )
                        })?,
                    };
                    // A version's own address is already its pin.
                    let version_address = checkpoint_address(&address, &parsed, checkpoint);
                    let mut info =
                        checkpoint_pinned_info(&*ops, &version_address, &parsed, checkpoint)
                            .await?;
                    let message = match parsed.checkpoint {
                        Some(_) => pinned_checkpoint_message(&*ops, &parsed, checkpoint).await,
                        None => message,
                    };
                    if let Some(message) = message {
                        info.system_metadata
                            .get_or_insert_with(SystemMetadata::new)
                            .insert(CHECKPOINT_MESSAGE_KEY.into(), message);
                    }
                    self.apply_route_permissions(&mut info);
                    Ok(info)
                }
            },
        )
        .instrument(span)
        .await
    }

    pub async fn watch_directory(
        &self,
        prefix: ResolvedTarget,
        opts: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendChangeStream> {
        let parsed = self.target(&prefix)?;
        let span = tracing::info_span!("nucleus.watch_directory", op = "watch_directory", plugin = "nucleus", "object.address" = %RedactedUrl(&prefix.resolved_address));
        let watched_prefix = directory_path(&parsed.path);
        let handle = race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            async move {
                let ops = self.ops()?;
                let path = PathAtBranch {
                    path: directory_path(&parsed.path),
                    branch: parsed.branch,
                };
                ops.open_subscribe_list(path).await
            }
        })
        .instrument(span)
        .await?;
        Ok(Box::new(WatchIter::new(
            handle,
            prefix.resolved_address,
            watched_prefix,
            opts.recursive,
            opts.include_metadata_changes,
            cancel,
        )))
    }

    pub async fn create_directory(
        &self,
        target: ResolvedTarget,
        _opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "create_directory")?;
        let span = tracing::info_span!("nucleus.create_directory", op = "write", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            async move {
                let ops = self.ops()?;
                // The root always exists and is never created.
                if directory_path(&parsed.path) == "/" {
                    return Ok(BackendItemInfo::default());
                }
                // The requested target is always sent (a set hit would report
                // success on a folder deleted since); its ancestors come from
                // the set. Recursive and idempotent, as the slot contract asks.
                let ensured = self
                    .ensure_directory(&ops, &parsed.branch, &parsed.path, true)
                    .await?;
                // `ALREADY_EXISTS` names a node of any type; idempotent success
                // is for an existing directory only.
                if ensured == Ensured::AlreadyExisted {
                    self.confirm_directory(&ops, &parsed.branch, &parsed.path)
                        .await?;
                }
                Ok(BackendItemInfo::default())
            }
        })
        .instrument(span)
        .await
    }

    pub async fn delete_directory(
        &self,
        target: ResolvedTarget,
        _opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let parsed = self.target(&target)?;
        Self::reject_checkpoint(&parsed, "delete_directory")?;
        let span = tracing::info_span!("nucleus.delete", op = "delete", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            async move {
                let ops = self.ops()?;
                let path = PathAtVersion {
                    path: directory_path(&parsed.path),
                    branch: parsed.branch.clone(),
                    checkpoint: parsed.checkpoint,
                };
                let response = ops.delete2(vec![path]).await?;
                status_to_result(response.status, "delete2 directory")?;
                if let Some(per_path) = response.responses.first() {
                    status_to_result(*per_path, "delete2 directory entry")?;
                }
                // A folder this connection removed must not be asserted afterwards.
                self.forget_subtree(&parsed.branch, &parsed.path)?;
                Ok(())
            }
        })
        .instrument(span)
        .await
    }

    pub async fn copy(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        require_etag_only_if_match(opts.if_source.as_deref())?;
        // omni1 copy2 takes Vec<PathsToCopy>; PathsToCopy has no etag field
        // on the source and no destination conditional, so neither side's
        // precondition is expressible at the protocol level. See the
        // regular `delete` impl.
        if opts.if_source.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus copy: source-side if_match preconditions are not expressible in omni1 copy2",
            ));
        }
        if !matches!(opts.if_dest, IfDestExists::Overwrite) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus copy: destination-side if_dest preconditions are not expressible in omni1 copy2",
            ));
        }
        let span = tracing::info_span!("nucleus.copy", op = "copy", plugin = "nucleus", "object.address" = %RedactedUrl(&src.resolved_address));
        let src_parsed = self.target(&src)?;
        let dst_parsed = self.target(&dest)?;
        // Source MAY carry a checkpoint (copy out of an old version is valid);
        // destination must not (omni1 copy2's dst is PathAtBranch). Server
        // rejects with InvalidArgument anyway; checking here gives a cleaner
        // message and is symmetric with rename.
        Self::reject_checkpoint(&dst_parsed, "copy destination")?;
        let dest_address = dest.resolved_address.clone();
        let message = opts.message.clone().unwrap_or_default();
        race_cancel(cancel.as_ref(), {
            let src_parsed = src_parsed.clone();
            let dst_parsed = dst_parsed.clone();
            let dest_address = dest_address.clone();
            let message = message.clone();
            async move {
                let ops = self.ops()?;
                let request = || {
                    vec![PathsToCopy {
                        src: path_at_version(&src_parsed),
                        dst: PathAtBranch {
                            path: dst_parsed.path.clone(),
                            branch: dst_parsed.branch.clone(),
                        },
                        message: Some(message.clone()),
                    }]
                };
                // No body travels with copy2, so the destination folder is
                // created only after the server reports something missing, and
                // only once the source is known to exist: a copy that fails for
                // another reason leaves no folder behind.
                let response = ops.copy2(request()).await?;
                match batch_status(response.status, &response.responses, "copy2") {
                    Ok(()) => {}
                    Err(err)
                        if err.code() == ErrorCode::NotFound
                            && self.source_exists(&ops, &src_parsed).await =>
                    {
                        if let Err(recovery) = self.recreate_parent(&ops, &dst_parsed).await {
                            Self::note_recovery_failure(&recovery);
                            return Err(err);
                        }
                        let response = ops.copy2(request()).await?;
                        batch_status(response.status, &response.responses, "copy2")?;
                    }
                    Err(err) => return Err(err),
                }
                self.remember_parent(&dst_parsed)?;
                let info = ObjectInfo {
                    etag_strength: Default::default(),
                    address: dest_address,
                    kind: ObjectKind::File,
                    etag: None,
                    version: None,
                    size: None,
                    mtime: None,
                    checksums: Default::default(),
                    effective_permissions: None,
                    system_metadata: None,
                    user_metadata: None,
                    modified_by: None,
                    versioned_address: None,
                };
                Ok(WriteStep::Done(WriteResult { info }))
            }
        })
        .instrument(span)
        .await
    }

    pub async fn rename(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        require_etag_only_if_match(opts.if_source.as_deref())?;
        // omni1 rename2 takes Vec<PathsToRename>; PathsToRename has no etag
        // field on either side and no destination conditional. See the
        // regular `delete` impl.
        if opts.if_source.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus rename: source-side if_match preconditions are not expressible in omni1 rename2",
            ));
        }
        if !matches!(opts.if_dest, IfDestExists::Overwrite) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Nucleus rename: destination-side if_dest preconditions are not expressible in omni1 rename2",
            ));
        }
        let span = tracing::info_span!("nucleus.rename", op = "rename", plugin = "nucleus", "object.address" = %RedactedUrl(&src.resolved_address));
        let src_parsed = self.target(&src)?;
        let dst_parsed = self.target(&dest)?;
        // Nucleus's rename2 takes PathAtBranch on both sides, so a checkpoint
        // suffix on either silently strips and corrupts the head; reject both.
        // (The dest case is also rejected server-side, but checking here gives
        // a clearer error message.)
        Self::reject_checkpoint(&src_parsed, "rename source")?;
        Self::reject_checkpoint(&dst_parsed, "rename destination")?;
        let message = opts.message.clone().unwrap_or_default();
        race_cancel(cancel.as_ref(), {
            let src_parsed = src_parsed.clone();
            let dst_parsed = dst_parsed.clone();
            let message = message.clone();
            async move {
                let ops = self.ops()?;
                let request = || {
                    vec![PathsToRename {
                        src: PathAtBranch {
                            path: src_parsed.path.clone(),
                            branch: src_parsed.branch.clone(),
                        },
                        dst: PathAtBranch {
                            path: dst_parsed.path.clone(),
                            branch: dst_parsed.branch.clone(),
                        },
                        message: Some(message.clone()),
                    }]
                };
                // Same lazy shape as copy: the destination folder is created
                // only after the server reports something missing and the
                // source is known to exist.
                let response = ops.rename2(request()).await?;
                match batch_status(response.status, &response.responses, "rename2") {
                    Ok(()) => {}
                    Err(err)
                        if err.code() == ErrorCode::NotFound
                            && self.source_exists(&ops, &src_parsed).await =>
                    {
                        if let Err(recovery) = self.recreate_parent(&ops, &dst_parsed).await {
                            Self::note_recovery_failure(&recovery);
                            return Err(err);
                        }
                        let response = ops.rename2(request()).await?;
                        batch_status(response.status, &response.responses, "rename2")?;
                    }
                    Err(err) => return Err(err),
                }
                // The source tree moved: nothing beneath its old name is a
                // folder this connection may assert any more.
                self.forget_subtree(&src_parsed.branch, &src_parsed.path)?;
                self.remember_parent(&dst_parsed)?;
                Ok(())
            }
        })
        .instrument(span)
        .await
    }

    pub async fn update_metadata(
        &self,
        target: ResolvedTarget,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        require_etag_only_if_match(opts.if_match.as_deref())?;
        let _ = &cancel; // no async work in this method body; nothing to interrupt.
        // omni1 has set_path_options for created_by/modified_by/timestamps but no free-form user_metadata patch.
        let _ = self.target(&target)?;
        Err(Error::new(
            ErrorCode::Unsupported,
            "Nucleus does not expose a user-metadata patch endpoint via omni1",
        ))
    }

    pub async fn check_access(
        &self,
        target: ResolvedTarget,
        ops_requested: AccessOps,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        let span = tracing::info_span!("nucleus.check_access", op = "stat", plugin = "nucleus", "object.address" = %RedactedUrl(&target.resolved_address));
        let parsed = self.target(&target)?;
        let principal = self
            .shared
            .session
            .lock()
            .map_err(poisoned_state)?
            .as_ref()
            .map(|s| s.principal.clone());
        race_cancel(cancel.as_ref(), {
            let parsed = parsed.clone();
            let ops_requested = ops_requested.clone();
            let principal = principal.clone();
            async move {
                let ops = self.ops()?;
                let response = ops.get_acl_resolved(vec![path_at_version(&parsed)]).await?;
                status_to_result(response.status, "get_acl_resolved")?;
                let resolved = response.responses.into_iter().next().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        "Nucleus get_acl_resolved returned no entries",
                    )
                })?;
                status_to_result(resolved.status, "get_acl_resolved entry")?;
                let principal = match principal.as_ref().filter(|s| !s.is_empty()) {
                    Some(p) => p.clone(),
                    None => {
                        return Ok(AccessDecision {
                            allowed: false,
                            denied_ops: ops_requested.clone(),
                            reason: Some("nucleus principal unknown".into()),
                        });
                    }
                };
                let mut effective = EffectivePermissions::empty();
                if let Some(acl) = resolved.acl
                    && let Some(value) = acl.get(&principal)
                {
                    effective |= acl_to_effective_permissions(&value.acl);
                }
                let mut denied = AccessOps::default();
                if ops_requested.read && !effective.contains(EffectivePermissions::READ) {
                    denied.read = true;
                }
                if ops_requested.write && !effective.contains(EffectivePermissions::WRITE) {
                    denied.write = true;
                }
                if ops_requested.delete && !effective.contains(EffectivePermissions::DELETE) {
                    denied.delete = true;
                }
                if ops_requested.update_metadata
                    && !effective.contains(EffectivePermissions::UPDATE_METADATA)
                {
                    denied.update_metadata = true;
                }
                let allowed =
                    !denied.read && !denied.write && !denied.delete && !denied.update_metadata;
                Ok(AccessDecision {
                    allowed,
                    denied_ops: denied,
                    reason: None,
                })
            }
        })
        .instrument(span)
        .await
    }
}

/// Every checkpoint on `target`'s path and branch that carries an id, as
/// `(id, message)` in the server's order. One `get_checkpoints` round-trip.
async fn checkpoints(
    ops: &dyn NucleusOps,
    target: &NucleusTarget,
) -> Result<Vec<(u64, Option<String>)>> {
    let response = ops
        .get_checkpoints(PathAtBranch {
            path: target.path.clone(),
            branch: target.branch.clone(),
        })
        .await?;
    status_to_result(response.status, "get_checkpoints")?;
    Ok(response
        .checkpoints
        .into_iter()
        .filter_map(|checkpoint| Some((checkpoint.checkpoint_id?, checkpoint.message)))
        .collect())
}

/// The newest checkpoint on `target`'s path and branch with its message, or
/// `None` when the path has none. One `get_checkpoints` round-trip.
async fn latest_checkpoint(
    ops: &dyn NucleusOps,
    target: &NucleusTarget,
) -> Result<Option<(u64, Option<String>)>> {
    // omni1 doesn't document checkpoint ordering; checkpoint_id is monotonic,
    // so the max is the head regardless of how the server sorts the list.
    Ok(checkpoints(ops, target)
        .await?
        .into_iter()
        .max_by_key(|(id, _)| *id))
}

/// `checkpoint`'s message on `target`'s path and branch, or `None` when it has
/// none, is not listed, or the lookup fails. One `get_checkpoints` round-trip.
async fn pinned_checkpoint_message(
    ops: &dyn NucleusOps,
    target: &NucleusTarget,
    checkpoint: u64,
) -> Option<String> {
    match checkpoints(ops, target).await {
        Ok(checkpoints) => checkpoints
            .into_iter()
            .find(|(id, _)| *id == checkpoint)
            .and_then(|(_, message)| message),
        // The message is optional metadata; the pinned stat2 already answered.
        Err(error) => {
            tracing::warn!(
                checkpoint,
                %error,
                "nucleus get_latest_version: checkpoint message lookup failed; returning the version without it"
            );
            None
        }
    }
}

/// The newest checkpoint id on `target`'s path and branch, or `None` when the
/// path has none. One `get_checkpoints` round-trip.
async fn latest_checkpoint_id(ops: &dyn NucleusOps, target: &NucleusTarget) -> Result<Option<u64>> {
    Ok(latest_checkpoint(ops, target).await?.map(|(id, _)| id))
}

/// `address` described by the facts of `target` at `checkpoint`, with the
/// pin beside them as `versioned_address`. One `stat2` round-trip, pinned to
/// the checkpoint rather than the head: reading the facts there keeps them
/// and the pin naming the same bytes even when a save lands between the
/// lookup that chose the checkpoint and this call.
async fn checkpoint_pinned_info(
    ops: &dyn NucleusOps,
    address: &Url,
    target: &NucleusTarget,
    checkpoint: u64,
) -> Result<ObjectInfo> {
    let mut pinned = target.clone();
    pinned.checkpoint = Some(checkpoint);
    let result = ops.stat2(path_at_version(&pinned)).await?;
    status_to_result(result.status, "stat2")?;
    let mut info = stat2_to_object_info(address.clone(), result);
    info.versioned_address = Some(checkpoint_address(address, target, checkpoint));
    Ok(info)
}

/// `base` pinned to one checkpoint, spelled `?&N` (default branch) or
/// `?branch&N`; both spellings parse back through
/// `crate::address::parse_nucleus_address`.
fn checkpoint_address(base: &Url, target: &NucleusTarget, checkpoint: u64) -> Url {
    let mut address = base.clone();
    address.set_fragment(None);
    // Keep the native branch spelling stable across sibling checkpoint pins.
    let selector = match base.query().and_then(|q| q.rsplit_once('&')) {
        Some((branch, _)) => format!("{branch}&{checkpoint}"),
        None => checkpoint_selector(target.branch.as_deref(), checkpoint),
    };
    address.set_query(Some(&selector));
    address
}

// Decode an LFT HTTP status to the typed `ErrorCode`. Lumping all non-2xx
// into Transient triggers useless backoff on deterministic failures.
fn map_lft_http_status(status: u16, context: String) -> Error {
    let code = match status {
        401 => ErrorCode::AuthRequired,
        403 => ErrorCode::PermissionDenied,
        404 | 410 => ErrorCode::NotFound,
        409 => ErrorCode::Conflict,
        412 => ErrorCode::PreconditionFailed,
        416 => ErrorCode::InvalidArgument,
        429 => ErrorCode::ResourceExhausted,
        500..=599 => ErrorCode::Transient,
        _ => ErrorCode::Internal,
    };
    Error::new(code, context)
}

pub(crate) fn native_capabilities() -> Capabilities {
    Capabilities {
        supports_if_match_write: true,
        supports_no_overwrite_write: true,
        // omni1 has no caller-owned user-metadata patch.
        supports_native_metadata_patch: false,
        supports_metadata_rewrite_emulation: false,
        writes_are_atomic: true,
        supports_copy: true,
        supports_rename: true,
        supports_write: true,
        supports_write_stream: true,
        supports_write_redirect: true,
        supports_delete: true,
        supports_if_match_delete: false,
        supports_server_side_copy: true,
        supports_server_side_rename: true,
        supports_atomic_rename: false,
        has_real_directories: true,
        supports_list: true,
        wants_list_backed_stat: true,
        // A `list2` entry carries the etag, the size and the modification
        // time (whole seconds) from the same server record `stat2` reports
        // them from, and `list_entry_to_item` decodes them as
        // `stat2_to_object_info` does. Its `transaction_id` is an integer
        // where `stat2` answers a string, so VERSION is not declared, and
        // its `acl` and `modified_by` are not declared either: they are not
        // checked against `stat2` on a live server, and a cached stat that
        // differs from the backend's is wrong where one that misses only
        // costs a `stat2`.
        list_entry_fields: InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG,
        stat_fields: InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG,
        // omni1 list2 returns a single directory level; recursive walks are host-driven.
        supports_recursive_list: false,
        supports_create_directory: true,
        supports_delete_directory: true,
        populates_subdirectory_metadata: true,
        supports_version_listing: true,
        version_list_order: Some(VersionListOrder::Newest),
        populates_effective_permissions_on_stat: true,
        supports_access_check: true,
        supports_watch_directory: true,
        watch_directory_kinds: ChangeKindSet {
            created: true,
            modified: true,
            deleted: true,
            metadata_changed: true,
        },
        watch_directory_max_lag: None,
        // Patched with the server-advertised value once `LftClient` installs.
        redirect_size_threshold: Some(DEFAULT_LFT_THRESHOLD_BYTES),
    }
}

/// The system-metadata key under which a version item carries its
/// checkpoint's message verbatim.
pub(crate) const CHECKPOINT_MESSAGE_KEY: &str = "checkpoint.message";

/// 16 MiB matches the omni1 buffered-PUT upper bound for typical deployments.
pub(crate) const DEFAULT_LFT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

/// Plugin-controlled ceiling on how much of a streamed body the buffered
/// inline-write path will ever hold in memory, independent of the
/// server-advertised LFT threshold — a hostile or misconfigured server hint
/// must not defeat the local memory bound.
pub(crate) const MAX_BUFFERED_WRITE_BYTES: u64 = 4 * DEFAULT_LFT_THRESHOLD_BYTES;

/// Whether appending `chunk_len` bytes to a `current_len`-byte accumulator
/// would push it past `cap` — evaluated BEFORE the copy so the accumulator is
/// never transiently grown beyond the cap. `saturating_add` keeps the check
/// correct even for a pathologically large `chunk_len` (a `current_len` near
/// `u64::MAX` must report "exceeds" rather than wrap to a small sum and admit
/// the chunk). Extracted so the overflow-safe boundary is unit-testable.
pub(crate) fn would_exceed_cap(current_len: u64, chunk_len: u64, cap: u64) -> bool {
    current_len.saturating_add(chunk_len) > cap
}

#[cfg(test)]
mod read_redirect_tests {
    use super::*;

    #[test]
    fn tls_session_with_http_lft_scopes_read_credentials_by_origin() {
        let lft = crate::net::lft_client(
            "http://lft.invalid:8080".into(),
            0,
            "connection-id".into(),
            Some("signature".into()),
            Some("connlib-token".into()),
            Some("access-token".into()),
            Some("alice".into()),
            1024,
        )
        .unwrap()
        .with_user_agent("Kit/107.1".into());

        for destination in [
            "https://cdn.invalid/asset?signature=example",
            "http://lft.invalid:8081/mount/asset",
        ] {
            let (headers, credential) = read_redirect_credential(&lft, destination).unwrap();
            assert_eq!(headers, [("User-Agent".into(), "Kit/107.1".into())]);
            assert_eq!(credential, RedirectCredential::Unspecified);
        }

        let error = read_redirect_credential(&lft, "http://lft.invalid:8080/content/?token=secret")
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert!(error.message().contains("lft.invalid:8080"));
        assert!(error.message().contains("serve LFT over https"));
        assert!(!error.message().contains("secret"));
    }
}

#[cfg(test)]
mod precondition_tests {
    use super::*;
    use ovstorage_plugin::{
        BackendId, ConfigValue, ConnectionRequest, ErrorContext, EtagStrength, SecretBundle,
    };
    use serde_json::json;

    use crate::address::NUCLEUS_KIND;
    use crate::config::NucleusConfig;
    use crate::ops::RuntimeOps;
    use crate::test_support::{CannedResponse, MockTransport, MockTransportHandle, RawFrame};

    fn backend_with_mock() -> (NucleusBackend, Arc<MockTransport>) {
        let request = ConnectionRequest {
            backend_kind: NUCLEUS_KIND.into(),
            config: [("server".into(), ConfigValue::String("srv.invalid".into()))].into(),
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        };
        let shared = NucleusShared::new(
            NucleusConfig::from_request(&request).unwrap(),
            SecretBundle::default(),
        );
        let mock = Arc::new(MockTransport::new());
        *shared.ops.lock().unwrap() = Some(Arc::new(RuntimeOps::new(MockTransportHandle::new(
            Arc::clone(&mock),
        ))));
        (NucleusBackend::from_shared(shared), mock)
    }

    async fn read(backend: &NucleusBackend, pin: Option<&str>) -> Result<ReadResult> {
        backend
            .read(
                ResolvedTarget {
                    backend_id: BackendId("test".into()),
                    resolved_address: Url::parse("omniverse://srv.invalid/asset.usd").unwrap(),
                },
                ReadOptions {
                    if_match: pin.map(str::to_owned),
                    ..Default::default()
                },
                None,
            )
            .await
    }

    /// The asset's newest history entry as the server sends it: etag `7` and
    /// five inline bytes.
    fn current_entry() -> RawFrame {
        RawFrame::from_json_with_blob(
            &json!({"status": "OK", "etag": "7", "size": 5}),
            b"hello".to_vec(),
        )
    }

    fn assert_sent_no_cursor(mock: &MockTransport) {
        let requests = mock.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "read_asset_version");
        assert_eq!(
            requests[0].params.get("etag"),
            None,
            "a read pin must never travel as the history cursor: {:?}",
            requests[0].params
        );
    }

    /// A read pinned to the asset's current etag returns the whole content.
    /// The server reads the RPC's etag argument as a history cursor, so a pin
    /// sent there would skip the current entry and leave an answer with no
    /// content; the pin is checked on the answer instead.
    #[tokio::test]
    async fn a_read_pinned_to_the_current_etag_returns_the_whole_content() {
        let (backend, mock) = backend_with_mock();
        mock.enqueue_read_answer(current_entry());
        let result = read(&backend, Some("7"))
            .await
            .expect("the pin names the current etag");
        let ReadResult::Bytes { bytes, info } = result else {
            panic!("expected inline bytes, got {result:?}");
        };
        assert_eq!(bytes, b"hello");
        assert_eq!(info.size, Some(5));
        assert_eq!(info.etag.as_deref(), Some("7"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_sent_no_cursor(&mock);
    }

    /// A pin naming another etag is refused before any byte is returned, with
    /// the etag the server reported in `ErrorContext::Identity`, as every
    /// backend reports a refused read precondition. An older pin, a pin the
    /// server would read as a cursor past the asset's history, and an empty
    /// pin are all refused the same way.
    #[tokio::test]
    async fn a_read_pinned_to_another_etag_is_refused_with_the_current_etag() {
        for stale in ["6", "8", ""] {
            let (backend, mock) = backend_with_mock();
            mock.enqueue_read_answer(current_entry());
            let error = read(&backend, Some(stale))
                .await
                .expect_err("a stale pin must refuse the read");
            assert_eq!(error.code(), ErrorCode::PreconditionFailed, "pin {stale:?}");
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some("7".into())
                }),
                "pin {stale:?}"
            );
            assert_sent_no_cursor(&mock);
        }
    }

    /// An entry under a mount carries no etag, so a pin has nothing to be
    /// compared with. The read is served, pinned or not, with no etag and the
    /// strength an absent etag has: a pin is enforced only where the answer
    /// reports an etag.
    #[tokio::test]
    async fn a_pinned_read_of_an_entry_without_an_etag_is_served() {
        let mounted = || {
            RawFrame::from_json_with_blob(&json!({"status": "OK", "size": 5}), b"hello".to_vec())
        };
        for pin in [Some("7"), None] {
            let (backend, mock) = backend_with_mock();
            mock.enqueue_read_answer(mounted());
            let result = read(&backend, pin)
                .await
                .expect("an answer without an etag is served");
            let ReadResult::Bytes { bytes, info } = result else {
                panic!("expected inline bytes, got {result:?}");
            };
            assert_eq!(bytes, b"hello", "pin {pin:?}");
            assert_eq!(info.etag, None, "pin {pin:?}");
            assert_eq!(info.etag_strength, EtagStrength::default(), "pin {pin:?}");
            assert_sent_no_cursor(&mock);
        }
    }

    /// The server closes every successful answer with a `Latest` frame that
    /// carries no etag, size or content, so an answer that opens with it holds
    /// no content frame. That is a retryable failure, never a successful empty
    /// read, whether or not the read is pinned.
    #[tokio::test]
    async fn an_answer_without_a_content_frame_is_an_error() {
        for pin in [None, Some("7")] {
            let (backend, mock) = backend_with_mock();
            mock.enqueue(CannedResponse {
                interface: "Connection".into(),
                method: "read_asset_version".into(),
                frames: vec![RawFrame::read_latest()],
            });
            let error = read(&backend, pin)
                .await
                .expect_err("an answer without a content frame must not read as empty");
            assert_eq!(error.code(), ErrorCode::Transient, "pin {pin:?}");
            assert!(error.code().retryable());
        }
    }

    /// An empty asset is an `OK` frame with its etag and no content: the server
    /// omits a zero size, and sends no blob. It reads as zero bytes, and a pin
    /// on its etag is satisfied.
    #[tokio::test]
    async fn an_empty_asset_is_a_content_frame_without_content() {
        for pin in [None, Some("9")] {
            let (backend, mock) = backend_with_mock();
            mock.enqueue_read_answer(RawFrame::from_json(&json!({"status": "OK", "etag": "9"})));
            let result = read(&backend, pin).await.expect("an empty asset reads");
            let ReadResult::Bytes { bytes, info } = result else {
                panic!("expected inline bytes, got {result:?}");
            };
            assert!(bytes.is_empty());
            assert_eq!(info.size, Some(0));
            assert_eq!(info.etag.as_deref(), Some("9"));
            assert_eq!(info.etag_strength, EtagStrength::Strong);
            assert_sent_no_cursor(&mock);
        }
    }
}
