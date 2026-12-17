// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The hf-xet upload a Storage Bucket write, and a repository write of a
//! stream past its read-ahead, perform, and what one connection owns to
//! perform it.
//!
//! The protocol, as the Hub's own client speaks it. A write asks the Hub for
//! a Xet write token ([`token`]), then hands hf-xet the CAS endpoint and
//! token the answer named and the bytes to upload: a buffer, a local file's
//! path, or a body stream fed chunk by chunk ([`stream`]), with the chunks
//! a read-ahead pulled fed first. hf-xet chunks the bytes, asks the CAS
//! which chunks it already holds (`GET /v1/chunks/default/{hash}`), uploads
//! the new ones as xorbs, and at commit registers the file with one shard
//! (`POST /v2/shards`, falling back to `/v1/shards`). A xorb goes up under
//! a grant when the store issues one, which the Hub's store was observed to
//! do: `POST /v1/xorb-grants/default/{hash}` answers a URL, a method and
//! headers, hf-xet sends the xorb there with those headers and without the
//! CAS token, and `POST /v1/xorb-commits/default/{hash}/grant/{id}` commits
//! it. A store that issues no grant is sent the xorb on `POST
//! /v1/xorbs/default/{hash}`. Every other CAS request carries the CAS token
//! as its bearer, and none carries the Hub bearer; the Hub bearer travels
//! only on the token refresh `GET` hf-xet sends to the Hub when the CAS
//! token nears its expiry, with headers frozen at commit build.
//!
//! The commit report names the file's xet hash, which a bucket write then
//! posts to the Hub's bucket batch endpoint; nothing reaches the bucket
//! before the commit has landed. A repository write asks for the content's
//! SHA-256 as well ([`ContentDigest::Compute`]): hf-xet hashes the bytes as
//! it takes them, the shard entry that registers the file carries the
//! digest, and the repository commit names the file by it as an LFS object;
//! nothing reaches the branch before the Xet commit has landed. The store
//! was observed to refuse a registration without the digest under a
//! repository's token and to take one under a bucket's.
//!
//! Telemetry is disabled in the session's configuration, so no usage
//! document is posted to the CAS, and the client's Unix-socket path is
//! cleared, so an `HF_XET_*` environment override cannot route the CAS
//! requests anywhere but the admitted `casUrl` and the upload URLs that
//! store grants.
//!
//! In memory, a write holds the xorbs hf-xet has cut from it and not yet
//! uploaded: one serialised xorb per upload in flight and one waiting for an
//! upload slot, each at most 64 MiB of new content. hf-xet takes no more of
//! the write's bytes while that last one waits. The slots are the session's
//! upload concurrency for one CAS endpoint, shared by every write the
//! connection sends there, which hf-xet adapts between a floor and a
//! ceiling; the session's configuration caps the ceiling, the floor and the
//! starting value at [`UPLOAD_CONCURRENCY_CEILING`]. The `HF_XET_*`
//! environment can lower the ceiling and cannot raise it past the cap. A
//! write therefore holds at most `(UPLOAD_CONCURRENCY_CEILING + 1) * 64 MiB` of
//! xorb data, besides a streamed write's chunks in the bridge, the chunks a
//! read-ahead pulled until each is fed, and the chunk index hf-xet keeps
//! until a file ends. Writes that run at once share the slots and each has
//! its own xorb waiting for one.
//!
//! On disk, hf-xet stages shards and keeps a shard cache under a directory of
//! the plugin's choosing. Each connection owns one, created with its session
//! on the first write under the process temp directory as
//! `ovstorage-hf-xet-*`, and removed when the connection drops, with a debug
//! event naming the path when the removal fails; without it hf-xet would
//! write under the user's Hugging Face cache. Every upload and commit handle
//! is dropped as soon as the commit has landed, since the staged shard copies
//! live until the last handle goes. The shard cache under the directory is
//! bounded: after each commit the `.mdb` files under its `shard-cache`
//! directories are removed oldest first until they total at most
//! [`SHARD_CACHE_BOUND_BYTES`] (64 MiB); a file trimmed from the cache costs
//! nothing but a dedup probe, since global deduplication against the store
//! still happens through `GET /v1/chunks/default/{hash}`.
//!
//! The session is built lazily inside the plugin task, after the `ring`
//! crypto provider is installed for this image: hf-xet's HTTP client carries
//! no provider of its own and would otherwise panic on its first build. A
//! provider already installed (by this crate's own earlier call, or by a host
//! sharing the image in an in-process test) is the state wanted. On a
//! multi-thread runtime hf-xet wraps the plugin runtime and starts no thread
//! of its own; on a current_thread runtime (an in-process host) it declines
//! the handle and runs its own thread pool, shut down in the background when
//! the connection drops. Only the async API is used: a blocking call on a
//! session wrapped around the plugin runtime fails and poisons its commit.
//! `xet::init_logging` is never called; hf-xet's events reach the plugin's
//! tracing subscriber as they are.

mod stream;
pub(crate) mod token;

pub(crate) use self::stream::{Prefix, Pulled, pull_prefix};

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::SystemTime;

use ovstorage_plugin::*;
use tokio::io::AsyncReadExt as _;
use xet::XetError;
use xet::xet_session::{
    HeaderMap, HeaderValue, Sha256Policy, UniqueId, XetConfig, XetFileMetadata, XetFileUpload,
    XetSessionBuilder, XetStreamUpload, XetUploadCommit, header,
};

use self::token::CasGrant;
use crate::backend::write::local_file_error;

/// The prefix of the directory a connection stages shards in.
const CACHE_DIR_PREFIX: &str = "ovstorage-hf-xet-";

/// The most the `.mdb` files under a connection's shard-cache directories
/// total after a commit, in bytes: 64 MiB.
pub(crate) const SHARD_CACHE_BOUND_BYTES: u64 = 64 * 1024 * 1024;

/// The most xorb and shard uploads one connection's session runs at once
/// against one CAS endpoint: the cap on the ceiling of hf-xet's adaptive
/// upload concurrency. hf-xet's default and the `HF_XET_*` environment
/// choose the ceiling up to this value; a lower one is kept and a higher
/// one is lowered to it. It bounds the xorb data a write holds in memory to
/// at most `(UPLOAD_CONCURRENCY_CEILING + 1) * 64 MiB`: one xorb per upload
/// in flight and the one waiting for a slot.
pub(crate) const UPLOAD_CONCURRENCY_CEILING: usize = 8;

static CRYPTO_PROVIDER: Once = Once::new();

/// Install the `ring` provider as this image's default, once. An `Err` from
/// the install means a provider is already installed, which is the state
/// wanted.
fn install_crypto_provider() {
    CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Where a write's bytes are read from.
pub(crate) enum UploadSource {
    /// The caller's bytes, handed to hf-xet as they are.
    Bytes(Vec<u8>),
    /// The caller's local file, read by hf-xet.
    LocalFile(PathBuf),
    /// The caller's stream, pulled chunk by chunk as hf-xet takes it.
    Stream(BodyStream),
    /// A stream whose leading chunks were pulled ahead of the upload: they
    /// are fed first, in order, and the rest is pulled as hf-xet takes it.
    Resumed(Pulled),
}

/// Whether an upload registers the content's SHA-256 with the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContentDigest {
    /// None is computed and the shard entry carries none: a Storage Bucket
    /// file is named by its xet hash alone.
    Skip,
    /// hf-xet hashes the bytes as it takes them, records the digest in the
    /// shard entry that registers the file, and reports it: what a
    /// repository commit names an LFS file by.
    Compute,
}

impl ContentDigest {
    /// The hf-xet policy the choice stands for.
    fn policy(self) -> Sha256Policy {
        match self {
            Self::Skip => Sha256Policy::Skip,
            Self::Compute => Sha256Policy::Compute,
        }
    }
}

/// A committed upload: the file's xet hash, its byte count and, when one
/// was asked for, its SHA-256. The count is the one hf-xet's ingestion
/// reports; when it reports none, a stream's is the bytes handed to hf-xet
/// and a buffer's or a local file's is absent.
pub(crate) struct Uploaded {
    pub(crate) xet_hash: String,
    pub(crate) size: Option<u64>,
    /// The content's SHA-256 as lowercase hex, under
    /// [`ContentDigest::Compute`]; `None` under `Skip`.
    pub(crate) sha256: Option<String>,
    /// What the Xet commit reported of the upload: the content's bytes the
    /// client did not match to chunks the store holds, those it did, and
    /// the bytes sent to the store, xorbs and shard together. For a debug
    /// event only. `new_bytes` does not say what was sent: a xorb the store
    /// already holds is counted there and not sent again.
    pub(crate) new_bytes: u64,
    pub(crate) deduped_bytes: u64,
    pub(crate) uploaded_bytes: u64,
}

/// A failed upload, and whether the failure can hide the store refusing the
/// write token.
pub(crate) struct UploadFailure {
    pub(crate) error: Error,
    pub(crate) discredits_token: bool,
}

impl UploadFailure {
    /// A failure that says nothing about the store or the token, whatever
    /// its code: the caller's stream failing, a cancellation.
    fn unrelated(error: Error) -> Self {
        Self {
            error,
            discredits_token: false,
        }
    }
}

/// A failure of the session or of an hf-xet call, judged by its class; see
/// [`failure_discredits_token`].
impl From<Error> for UploadFailure {
    fn from(error: Error) -> Self {
        let discredits_token = failure_discredits_token(error.code());
        Self {
            error,
            discredits_token,
        }
    }
}

/// A streamed ingestion's failure, by where it came from. The source's own
/// error is returned as the source gave it and a truncated stream is the
/// source's fault, so neither discredits the token, whatever its code; a
/// cancellation says nothing about the store; only a failure hf-xet reports
/// is mapped and judged by its class.
impl From<stream::StreamFailure> for UploadFailure {
    fn from(failure: stream::StreamFailure) -> Self {
        match failure {
            stream::StreamFailure::Source(error) => Self::unrelated(error),
            stream::StreamFailure::Cancelled => Self::unrelated(Error::new(
                ErrorCode::Cancelled,
                "cancelled during the streamed upload",
            )),
            stream::StreamFailure::Truncated => Self::unrelated(Error::new(
                ErrorCode::Internal,
                "the write's stream ended without its end marker",
            )),
            stream::StreamFailure::Xet(error) => Self::from(map_xet_error(&error)),
        }
    }
}

/// The upload handle of an ingested file, held until the commit has landed:
/// the staged shard copies live until the last handle drops.
enum Kept {
    File(XetFileUpload),
    Stream(XetStreamUpload),
}

impl Kept {
    /// The task the commit report names the file under.
    fn task_id(&self) -> UniqueId {
        match self {
            Self::File(upload) => upload.task_id(),
            Self::Stream(upload) => upload.task_id(),
        }
    }
}

/// The hf-xet state one connection owns: a session and the directory it
/// stages in, both built on the first write and dropped with the connection.
pub(crate) struct XetConnection {
    built: tokio::sync::OnceCell<Built>,
}

/// A built session and its staging directory; the session drops first, then
/// the directory is removed.
struct Built {
    session: xet::xet_session::XetSession,
    staging: Staging,
}

/// The connection's staging directory. Nothing reads it; hf-xet writes under
/// it. Removed when it drops, and a removal that fails is logged at debug
/// level with the path, so a directory left behind is visible.
struct Staging {
    /// Taken by `Drop`, so the removal's outcome is observed.
    dir: Option<tempfile::TempDir>,
    path: PathBuf,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take()
            && let Err(error) = dir.close()
        {
            tracing::debug!(
                plugin = "huggingface",
                staging = %self.path.display(),
                error.kind = ?error.kind(),
                "huggingface: the Xet staging directory was not removed"
            );
        }
    }
}

impl XetConnection {
    pub(crate) fn new() -> Self {
        Self {
            built: tokio::sync::OnceCell::new(),
        }
    }

    /// The connection's session and staging directory, built on first use
    /// inside the current runtime.
    async fn built(&self) -> Result<&Built> {
        self.built
            .get_or_try_init(|| std::future::ready(Built::new()))
            .await
    }

    /// Upload one file to the CAS `grant` names and commit it; answers the
    /// xet hash the commit report records for it or, when the report names
    /// no entry for it, the hash ingestion reported for the same file (a
    /// debug event says so), with the file's byte count and what the commit
    /// reported of the upload (see [`Uploaded`]). `refresh_url` and `bearer`
    /// are what hf-xet refreshes the CAS token with when it nears expiry:
    /// the Hub's token route with the Hub bearer, sent to the Hub alone.
    /// Every upload and commit handle is dropped and the shard cache trimmed
    /// to its bound before the hash is returned. A local I/O failure while a
    /// file is ingested is the file's fault only when the plugin cannot open
    /// and read it either; see [`map_ingest_error`].
    ///
    /// `digest` says whether the content's SHA-256 is computed and
    /// registered. When it is, the digest and the size ingestion reported
    /// are judged by [`checked_identity`] before the commit: an upload
    /// without a real digest, or whose size is not the bytes it was handed,
    /// aborts the commit, so nothing of it is registered with the store.
    ///
    /// A stream is fed through [`stream::ingest`], which pulls its first
    /// chunk only once the session and the commit are built and honours
    /// `cancel` up to the stream's end; the chunks of a
    /// [`UploadSource::Resumed`] stream that were pulled ahead are fed
    /// before the stream is pulled again. A stream that fails or is
    /// cancelled aborts the commit, so nothing is registered with the
    /// store. The commit itself, and the ingestion of bytes or a local file,
    /// are not raced against `cancel`. A failure says whether it can hide
    /// the store refusing the write token; see [`UploadFailure`].
    pub(crate) async fn upload(
        &self,
        grant: &CasGrant,
        refresh_url: &str,
        bearer: &SecretBytes,
        source: UploadSource,
        digest: ContentDigest,
        cancel: Option<&CancellationToken>,
    ) -> std::result::Result<Uploaded, UploadFailure> {
        let built = self.built().await?;
        let access_token = std::str::from_utf8(grant.access_token.as_bytes()).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "Hugging Face answered a Xet write token that is not valid UTF-8",
            )
        })?;
        let map = |error: XetError| map_xet_error(&error);
        let commit = built
            .session
            .new_upload_commit()
            .map_err(map)?
            .with_endpoint(grant.cas_url.as_str())
            .with_token_info(access_token, grant.exp)
            .with_token_refresh_url(refresh_url, refresh_headers(bearer)?)
            .build()
            .await
            .map_err(map)?;
        let policy = digest.policy();
        let (kept, ingested, fed) = match source {
            UploadSource::Stream(body) => {
                ingest_stream(&commit, policy, Vec::new(), body, cancel).await?
            }
            UploadSource::Resumed(pulled) => {
                let (head, rest) = pulled.into_parts();
                ingest_stream(&commit, policy, head, rest, cancel).await?
            }
            UploadSource::Bytes(bytes) => {
                let queued = commit.upload_bytes(bytes, policy, None).await;
                let (upload, ingested) = finalize_file(queued, None).await?;
                (Kept::File(upload), ingested, None)
            }
            UploadSource::LocalFile(file) => {
                let queued = commit.upload_from_path(file.clone(), policy).await;
                let (upload, ingested) = finalize_file(queued, Some(&file)).await?;
                (Kept::File(upload), ingested, None)
            }
        };
        let sha256 = match checked_identity(
            digest,
            ingested.xet_info.sha256(),
            ingested.xet_info.file_size(),
            fed,
        ) {
            Ok(sha256) => sha256,
            Err(error) => {
                // Nothing of an upload without its identity is registered with the store.
                let _ = commit.abort();
                return Err(UploadFailure::unrelated(error));
            }
        };
        let task_id = kept.task_id();
        let report = commit.commit().await.map_err(map)?;
        // The staged shard copies live until the last handle drops.
        drop(kept);
        drop(commit);
        built.trim_shard_cache().await;
        let xet_hash = match report.uploads.get(&task_id) {
            Some(committed) => committed.xet_info.hash().to_string(),
            None => {
                tracing::debug!(
                    plugin = "huggingface",
                    "huggingface: the Xet commit report names no entry for the upload; the \
                     ingestion hash stands"
                );
                ingested.xet_info.hash().to_string()
            }
        };
        Ok(Uploaded {
            xet_hash,
            size: ingested.xet_info.file_size().or(fed),
            sha256,
            new_bytes: report.dedup_metrics.new_bytes,
            deduped_bytes: report.dedup_metrics.deduped_bytes,
            uploaded_bytes: report.dedup_metrics.total_bytes_uploaded,
        })
    }
}

/// The digest an upload under `digest` must have reported, checked with the
/// size it reported against the bytes it was handed. Under
/// [`ContentDigest::Skip`] nothing is judged and no digest is answered.
/// Under `Compute` the digest must be a real SHA-256, 64 lowercase hex
/// digits and not all zeros: hf-xet reports all zeros for content it hashed
/// nothing of. A reported size and a count of bytes fed must agree where
/// both are known, since a repository commit declares the size and the Hub
/// was observed not to check it against the object.
fn checked_identity(
    digest: ContentDigest,
    reported_sha256: Option<&str>,
    reported_size: Option<u64>,
    fed: Option<u64>,
) -> Result<Option<String>> {
    if digest == ContentDigest::Skip {
        return Ok(None);
    }
    let sha256 = reported_sha256
        .filter(|sha256| {
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
                && sha256.bytes().any(|digit| digit != b'0')
        })
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "the Xet client reported no SHA-256 for the upload",
            )
        })?;
    if let (Some(reported), Some(fed)) = (reported_size, fed)
        && reported != fed
    {
        return Err(Error::new(
            ErrorCode::Internal,
            "the Xet client reported a size that differs from the bytes it was handed",
        ));
    }
    Ok(Some(sha256.to_string()))
}

impl Built {
    /// Build a session on the current runtime: the crypto provider, the
    /// staging directory, the configuration of [`session_config`], the
    /// session.
    fn new() -> Result<Self> {
        install_crypto_provider();
        let dir = tempfile::Builder::new()
            .prefix(CACHE_DIR_PREFIX)
            .tempdir()
            .map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    format!(
                        "the Xet staging directory could not be created ({:?})",
                        error.kind()
                    ),
                )
            })?;
        let path = dir.path().to_path_buf();
        let session = XetSessionBuilder::new_with_config(session_config())
            .with_tokio_handle(tokio::runtime::Handle::current())
            .with_cache_dir(&path)
            .build()
            .map_err(|error| map_xet_error(&error))?;
        tracing::debug!(
            plugin = "huggingface",
            staging = %path.display(),
            "huggingface: Xet session built"
        );
        Ok(Self {
            session,
            staging: Staging {
                dir: Some(dir),
                path,
            },
        })
    }

    /// Trim the shard cache under the staging directory to
    /// [`SHARD_CACHE_BOUND_BYTES`], on the blocking pool; see
    /// [`trim_shard_cache`].
    async fn trim_shard_cache(&self) {
        let root = self.staging.path.clone();
        let trimmed =
            tokio::task::spawn_blocking(move || trim_shard_cache(&root, SHARD_CACHE_BOUND_BYTES))
                .await;
        if let Ok(removed) = trimmed
            && removed > 0
        {
            tracing::debug!(
                plugin = "huggingface",
                shard_cache.removed = removed,
                "huggingface: Xet shard cache trimmed to its bound"
            );
        }
    }
}

/// The configuration a connection's session is built with: hf-xet's own, as
/// its defaults and the `HF_XET_*` environment make it, under the pins and
/// the upload concurrency cap of [`pin_session_config`].
fn session_config() -> XetConfig {
    pin_session_config(XetConfig::new())
}

/// `config` with what the plugin decides for itself set over whatever it
/// carried. Telemetry is off. The Unix-socket path is cleared, so every CAS
/// request goes to `casUrl` over TCP. The upload concurrency's ceiling, floor
/// and starting value are each lowered to [`UPLOAD_CONCURRENCY_CEILING`]
/// when they exceed it and kept when they do not, so a configuration can
/// ask for less concurrency and not for more. All three are capped because
/// hf-xet runs with the higher of the ceiling and the floor as its ceiling:
/// a floor above a lower ceiling raises the concurrency to the floor, which
/// the cap keeps at or below [`UPLOAD_CONCURRENCY_CEILING`].
fn pin_session_config(mut config: XetConfig) -> XetConfig {
    config.telemetry.enabled = false;
    config.client.unix_socket_path = None;
    let client = &mut config.client;
    client.ac_max_upload_concurrency = client
        .ac_max_upload_concurrency
        .min(UPLOAD_CONCURRENCY_CEILING);
    client.ac_min_upload_concurrency = client
        .ac_min_upload_concurrency
        .min(UPLOAD_CONCURRENCY_CEILING);
    client.ac_initial_upload_concurrency = client
        .ac_initial_upload_concurrency
        .min(UPLOAD_CONCURRENCY_CEILING);
    config
}

/// Remove the `.mdb` files under `root/*/shard-cache/`, oldest first by
/// modification time, until the ones left total at most `bound` bytes;
/// answers how many were removed. Other files are not candidates, and a
/// directory or file that cannot be read or removed is left as it is.
fn trim_shard_cache(root: &Path, bound: u64) -> usize {
    let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let Ok(tags) = std::fs::read_dir(root) else {
        return 0;
    };
    for tag in tags.flatten() {
        let Ok(cache) = std::fs::read_dir(tag.path().join("shard-cache")) else {
            continue;
        };
        for entry in cache.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|extension| extension == "mdb")
                && let Ok(metadata) = entry.metadata()
                && metadata.is_file()
            {
                let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                files.push((modified, metadata.len(), path));
            }
        }
    }
    files.sort_by_key(|(modified, _, _)| *modified);
    let mut total: u64 = files.iter().map(|(_, len, _)| *len).sum();
    let mut removed = 0;
    for (_, len, path) in files {
        if total <= bound {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
            removed += 1;
        }
    }
    removed
}

/// Feed `head` and then `body` to a streaming upload on `commit`; answers
/// the kept handle, what ingestion reported and the bytes fed. A stream
/// that fails or is cancelled aborts the commit, so nothing of an abandoned
/// stream is registered with the store.
async fn ingest_stream(
    commit: &XetUploadCommit,
    policy: Sha256Policy,
    head: Vec<Vec<u8>>,
    body: BodyStream,
    cancel: Option<&CancellationToken>,
) -> std::result::Result<(Kept, XetFileMetadata, Option<u64>), UploadFailure> {
    match stream::ingest(commit, policy, head, body, cancel).await {
        Ok(ingested) => Ok((
            Kept::Stream(ingested.upload),
            ingested.metadata,
            Some(ingested.fed),
        )),
        Err(failure) => {
            let _ = commit.abort();
            Err(UploadFailure::from(failure))
        }
    }
}

/// Take a file upload hf-xet queued to the end of its ingestion. `local` is
/// the caller's file when the upload reads one; a failure is mapped by
/// [`map_ingest_error`].
async fn finalize_file(
    queued: std::result::Result<XetFileUpload, XetError>,
    local: Option<&Path>,
) -> Result<(XetFileUpload, XetFileMetadata)> {
    let ingestion = async {
        let upload = queued?;
        let ingested = upload.finalize_ingestion().await?;
        Ok::<_, XetError>((upload, ingested))
    };
    match ingestion.await {
        Ok(done) => Ok(done),
        Err(error) => Err(map_ingest_error(&error, local).await),
    }
}

/// The headers hf-xet sends on its token refresh `GET`: the Hub bearer,
/// marked sensitive so it never renders in logs.
fn refresh_headers(bearer: &SecretBytes) -> Result<HeaderMap> {
    let text = std::str::from_utf8(bearer.as_bytes()).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "huggingface live token is not valid UTF-8",
        )
    })?;
    let mut value = HeaderValue::from_str(&format!("Bearer {text}")).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "huggingface live token cannot be carried in a header",
        )
    })?;
    value.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, value);
    Ok(headers)
}

/// The SPI error for an hf-xet failure, with a fixed sentence: never the
/// error's own text, which may carry URLs or a token. Network, timeout and
/// storage-side failures are `Transient`; a storage-side refusal of the CAS
/// token and a Hub refusal of the bearer on hf-xet's own refresh route both
/// arrive from hf-xet as network-class failures, so they are `Transient` too,
/// and that refresh `GET` sits outside the plugin's refusal-epoch
/// bookkeeping. A rate limit is `ResourceExhausted`. `PermissionDenied` is
/// produced only for `XetError::Authentication`, which hf-xet raises for a
/// presigned-URL expiry or a credential-helper failure. A local I/O failure
/// is `Internal` here: hf-xet reports it as text, with neither the I/O error
/// kind nor a path, so [`map_ingest_error`] is what ties one to the caller's
/// file. A cancellation is `Cancelled`; everything else is `Internal`. The
/// failure is logged at debug level by its variant name and the code it maps
/// to; the error's text is never logged. [`failure_discredits_token`] names
/// the classes after which the write token is dropped from the connection's
/// cache.
fn map_xet_error(error: &XetError) -> Error {
    let (code, message) = match error {
        XetError::Network(_) | XetError::Timeout(_) | XetError::ServerError(_) => (
            ErrorCode::Transient,
            "the Xet storage upload failed on the network or at the storage service",
        ),
        XetError::RateLimited(_) => (
            ErrorCode::ResourceExhausted,
            "the Xet storage rate-limited the upload",
        ),
        XetError::Authentication(_) => (
            ErrorCode::PermissionDenied,
            "the Xet storage refused the upload's credential",
        ),
        XetError::Io(_) => (
            ErrorCode::Internal,
            "the Xet client failed on local I/O while staging the upload",
        ),
        XetError::KeyboardInterrupt | XetError::UserCancelled(_) | XetError::Cancelled(_) => {
            (ErrorCode::Cancelled, "the Xet storage upload was cancelled")
        }
        _ => (ErrorCode::Internal, "the Xet client failed the upload"),
    };
    log_xet_error(error, code);
    Error::new(code, message)
}

/// The debug event for an hf-xet failure: its variant name and the code the
/// failure maps to, never its text.
fn log_xet_error(error: &XetError, code: ErrorCode) {
    tracing::debug!(
        plugin = "huggingface",
        xet.error = variant_name(error),
        error.code = ?code,
        "huggingface: Xet client error"
    );
}

/// The SPI error for a failure while hf-xet ingests the write's bytes, the
/// one phase in which it stats, opens and reads the caller's file. A local
/// I/O failure there is the caller's file when `source` cannot be opened and
/// read by the plugin either: `InvalidArgument` through
/// [`local_file_error`], carrying the probe's own I/O error kind. A file the
/// plugin can still read leaves the failure with hf-xet's staging directory
/// or shard cache, and every other failure maps as [`map_xet_error`] maps
/// it. `source` is `None` for a bytes upload. The failure is logged once,
/// under the code returned.
async fn map_ingest_error(error: &XetError, source: Option<&Path>) -> Error {
    if let (XetError::Io(_), Some(file)) = (error, source)
        && let Err(probe) = probe_source(file).await
    {
        let mapped = local_file_error(probe);
        log_xet_error(error, mapped.code());
        return mapped;
    }
    map_xet_error(error)
}

/// Open `file` and read its first byte, as ingestion does: a missing or
/// unreadable file fails the open, a directory fails the read.
async fn probe_source(file: &Path) -> std::io::Result<()> {
    let mut handle = tokio::fs::File::open(file).await?;
    let mut byte = [0u8; 1];
    handle.read(&mut byte).await.map(|_| ())
}

/// Whether an upload failure of class `code` can hide the store refusing the
/// write token, so the token is not handed to the next write. hf-xet reports
/// that refusal as a network-class failure (`Transient`) and restates an
/// earlier task failure without its class (`Internal`); `PermissionDenied`
/// is its own credential class. A rate limit, a local I/O failure tied to
/// the caller's file and a cancellation say nothing about the token.
fn failure_discredits_token(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Transient | ErrorCode::PermissionDenied | ErrorCode::Internal
    )
}

/// The variant of `error`, for a log line that must not carry its text.
fn variant_name(error: &XetError) -> &'static str {
    match error {
        XetError::KeyboardInterrupt => "KeyboardInterrupt",
        XetError::UserCancelled(_) => "UserCancelled",
        XetError::PreviousTaskError(_) => "PreviousTaskError",
        XetError::TaskError(_) => "TaskError",
        XetError::AlreadyCompleted => "AlreadyCompleted",
        XetError::InvalidTaskID(_) => "InvalidTaskID",
        XetError::Authentication(_) => "Authentication",
        XetError::Network(_) => "Network",
        XetError::RateLimited(_) => "RateLimited",
        XetError::ServerError(_) => "ServerError",
        XetError::Timeout(_) => "Timeout",
        XetError::NotFound(_) => "NotFound",
        XetError::DataIntegrity(_) => "DataIntegrity",
        XetError::Configuration(_) => "Configuration",
        XetError::Io(_) => "Io",
        XetError::Cancelled(_) => "Cancelled",
        XetError::Internal(_) => "Internal",
        XetError::WrongRuntimeMode(_) => "WrongRuntimeMode",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use super::*;

    /// Every hf-xet failure maps to a fixed sentence by class, and the
    /// error's own text never reaches the message.
    #[test]
    fn xet_errors_map_by_class_without_their_text() {
        let cases = [
            (
                XetError::Network("connect to http://cas.example failed".into()),
                ErrorCode::Transient,
            ),
            (XetError::Timeout("deadline".into()), ErrorCode::Transient),
            (XetError::ServerError("502".into()), ErrorCode::Transient),
            (
                XetError::RateLimited("429".into()),
                ErrorCode::ResourceExhausted,
            ),
            (
                XetError::Authentication("refresh failed".into()),
                ErrorCode::PermissionDenied,
            ),
            (XetError::Io("no such file".into()), ErrorCode::Internal),
            (
                XetError::Cancelled("semaphore".into()),
                ErrorCode::Cancelled,
            ),
            (
                XetError::UserCancelled("abort".into()),
                ErrorCode::Cancelled,
            ),
            (XetError::AlreadyCompleted, ErrorCode::Internal),
            (XetError::DataIntegrity("hash".into()), ErrorCode::Internal),
            (XetError::Internal("bug".into()), ErrorCode::Internal),
        ];
        for (error, code) in cases {
            let own_text = error.to_string();
            let mapped = map_xet_error(&error);
            assert_eq!(mapped.code(), code, "{own_text}");
            assert!(
                !mapped.message().contains("cas.example")
                    && !mapped.message().contains("no such file")
                    && !mapped.message().contains("429"),
                "{own_text} leaked into {}",
                mapped.message()
            );
        }
    }

    /// The calling thread's events while `f` runs, each as its rendered
    /// fields. The shared subscriber is installed before test threads start,
    /// so a sibling's first event cannot disable the callsite's capture.
    fn capture_events(f: impl FnOnce()) -> Vec<HashMap<String, String>> {
        let logs = ovstorage_test_log::ThreadLogs::start();
        f();
        logs.events()
            .into_iter()
            .map(|event| {
                event
                    .fields()
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), value.clone()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn capture_keeps_the_calling_threads_event_after_a_sibling_logs() {
        let events = capture_events(|| {
            std::thread::spawn(|| {
                map_xet_error(&XetError::Network("sibling failure".into()));
            })
            .join()
            .expect("sibling emits before the captured thread");
            map_xet_error(&XetError::Io("caller failure".into()));
        });
        let logged: Vec<_> = events
            .iter()
            .filter(|event| event.contains_key("xet.error"))
            .collect();
        let [event] = logged.as_slice() else {
            panic!("only the calling thread's failure is captured: {events:?}");
        };
        assert_eq!(event["xet.error"].trim_matches('"'), "Io");
        assert_eq!(event["error.code"], "Internal");
    }

    /// A failure is logged by its variant name and mapped code alone: no
    /// field carries the error's text, whatever token or URL that text holds.
    #[test]
    fn an_hf_xet_failure_is_logged_by_its_variant_and_code_alone() {
        let cases = [
            (
                XetError::Network(
                    "401 from https://cas.example/v1/xorbs/default/abc?X-Amz-Signature=sig-abc \
                     for bearer refreshed-cas-token"
                        .into(),
                ),
                "Network",
                "Transient",
            ),
            (
                XetError::Authentication("Token refresh failed: refreshed-cas-token".into()),
                "Authentication",
                "PermissionDenied",
            ),
            (
                XetError::Internal("Cloned error: bearer refreshed-cas-token".into()),
                "Internal",
                "Internal",
            ),
        ];
        for (error, variant, code) in cases {
            let events = capture_events(|| {
                map_xet_error(&error);
            });
            let logged: Vec<_> = events
                .iter()
                .filter(|event| event.contains_key("xet.error"))
                .collect();
            let [event] = logged.as_slice() else {
                panic!("{variant}: one event names the failure: {events:?}");
            };
            assert_eq!(event["xet.error"].trim_matches('"'), variant);
            assert_eq!(event["error.code"], code, "{variant}");
            assert!(
                !event.contains_key("xet.detail"),
                "{variant}: no detail field: {event:?}"
            );
            let mut names: Vec<&str> = event.keys().map(String::as_str).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["error.code", "message", "plugin", "xet.error"],
                "{variant}: the variant, the code and nothing opaque"
            );
            for (name, value) in event.iter() {
                for text in [
                    "refreshed-cas-token",
                    "sig-abc",
                    "X-Amz-Signature",
                    "cas.example",
                ] {
                    assert!(
                        !value.contains(text),
                        "{name}={value}: the error's text reached the log"
                    );
                }
            }
        }
    }

    /// A local I/O failure during ingestion is `InvalidArgument` with the
    /// local-file sentence when the source cannot be opened and read
    /// (missing, or a directory), and `Internal` when the source reads or the
    /// upload has no source file; a failure of another class is never
    /// re-classified by the probe.
    #[tokio::test]
    async fn a_local_io_failure_is_the_files_fault_only_when_the_file_cannot_be_read() {
        const STAGING: &str = "the Xet client failed on local I/O while staging the upload";
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("a.bin");
        std::fs::write(&present, b"x").unwrap();
        let missing = dir.path().join("gone.bin");
        let io = XetError::Io("No such file or directory (os error 2)".into());

        let gone = map_ingest_error(&io, Some(&missing)).await;
        assert_eq!(gone.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            gone.message(),
            "the local file for the write cannot be read (NotFound)"
        );

        let directory = map_ingest_error(&io, Some(dir.path())).await;
        assert_eq!(directory.code(), ErrorCode::InvalidArgument);
        assert!(
            directory
                .message()
                .starts_with("the local file for the write cannot be read ("),
            "{}",
            directory.message()
        );

        let readable = map_ingest_error(&io, Some(&present)).await;
        assert_eq!(readable.code(), ErrorCode::Internal);
        assert_eq!(readable.message(), STAGING);

        let bytes = map_ingest_error(&io, None).await;
        assert_eq!(bytes.code(), ErrorCode::Internal);
        assert_eq!(bytes.message(), STAGING);

        let network = map_ingest_error(&XetError::Network("reset".into()), Some(&missing)).await;
        assert_eq!(
            network.code(),
            ErrorCode::Transient,
            "the probe judges local I/O failures alone"
        );

        for error in [&gone, &directory, &readable, &bytes, &network] {
            assert!(
                !error.message().contains("os error"),
                "hf-xet's text is never echoed: {}",
                error.message()
            );
        }
    }

    /// A local I/O failure the probe ties to the caller's file is logged
    /// once, under the code the write returns.
    #[test]
    fn a_local_io_failure_tied_to_the_file_is_logged_under_the_code_returned() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("gone.bin");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let events = capture_events(|| {
            let io = XetError::Io("No such file or directory (os error 2)".into());
            let mapped = runtime.block_on(map_ingest_error(&io, Some(&missing)));
            assert_eq!(mapped.code(), ErrorCode::InvalidArgument);
        });
        let logged: Vec<_> = events
            .iter()
            .filter(|event| event.contains_key("xet.error"))
            .collect();
        let [event] = logged.as_slice() else {
            panic!("one event names the failure: {events:?}");
        };
        assert_eq!(event["xet.error"].trim_matches('"'), "Io");
        assert_eq!(event["error.code"], "InvalidArgument");
        for (name, value) in event.iter() {
            assert!(
                !value.contains("os error"),
                "{name}={value}: the error's text reached the log"
            );
        }
    }

    /// The classes a store's refusal of the write token can arrive in
    /// discredit the token; a rate limit, a fault in the caller's file and a
    /// cancellation do not.
    #[test]
    fn the_classes_that_can_hide_a_token_refusal_discredit_the_token() {
        for code in [
            ErrorCode::Transient,
            ErrorCode::PermissionDenied,
            ErrorCode::Internal,
        ] {
            assert!(failure_discredits_token(code), "{code:?}");
        }
        for code in [
            ErrorCode::ResourceExhausted,
            ErrorCode::InvalidArgument,
            ErrorCode::Cancelled,
        ] {
            assert!(!failure_discredits_token(code), "{code:?}");
        }
    }

    /// A failure of the session or of hf-xet is judged by its class, as
    /// [`failure_discredits_token`] says; one built as unrelated to the
    /// store never discredits the token, even in a class that would.
    #[test]
    fn only_hf_xet_failures_can_discredit_the_token() {
        for code in [
            ErrorCode::Transient,
            ErrorCode::PermissionDenied,
            ErrorCode::Internal,
        ] {
            let failure = UploadFailure::from(Error::new(code, "the upload failed"));
            assert!(failure.discredits_token, "{code:?}");
            assert_eq!(failure.error.code(), code);
            assert_eq!(failure.error.message(), "the upload failed");
            let unrelated = UploadFailure::unrelated(Error::new(code, "the source failed"));
            assert!(!unrelated.discredits_token, "{code:?}");
            assert_eq!(unrelated.error.code(), code);
            assert_eq!(unrelated.error.message(), "the source failed");
        }
        for code in [
            ErrorCode::ResourceExhausted,
            ErrorCode::InvalidArgument,
            ErrorCode::Cancelled,
        ] {
            let failure = UploadFailure::from(Error::new(code, "the upload failed"));
            assert!(!failure.discredits_token, "{code:?}");
        }
    }

    /// A streamed ingestion's failure maps by where it came from: an hf-xet
    /// failure through the class table, judged for the token by its class;
    /// the source's own error untouched and never discrediting; a
    /// cancellation and a truncated stream as fixed sentences that never
    /// discredit, although `Internal` does when hf-xet reports it.
    #[test]
    fn a_stream_failure_maps_by_where_it_came_from() {
        use stream::StreamFailure;

        let network = UploadFailure::from(StreamFailure::Xet(XetError::Network(
            "401 from https://cas.example for bearer cas-token".into(),
        )));
        assert_eq!(network.error.code(), ErrorCode::Transient);
        assert_eq!(
            network.error.message(),
            "the Xet storage upload failed on the network or at the storage service"
        );
        assert!(network.discredits_token);

        let limited = UploadFailure::from(StreamFailure::Xet(XetError::RateLimited("429".into())));
        assert_eq!(limited.error.code(), ErrorCode::ResourceExhausted);
        assert!(!limited.discredits_token);

        let aborted =
            UploadFailure::from(StreamFailure::Xet(XetError::UserCancelled("abort".into())));
        assert_eq!(aborted.error.code(), ErrorCode::Cancelled);
        assert!(!aborted.discredits_token);

        let source_error = Error::new(ErrorCode::Transient, "REST request body read error: boom")
            .with_next_action("retry the upload")
            .with_context(ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            });
        let source = UploadFailure::from(StreamFailure::Source(source_error.clone()));
        assert_eq!(
            source.error, source_error,
            "the source's error is returned as the source gave it"
        );
        assert_eq!(source.error.next_action(), Some("retry the upload"));
        assert_eq!(
            source.error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            })
        );
        assert!(
            !source.discredits_token,
            "a source error says nothing about the store"
        );

        let cancelled = UploadFailure::from(StreamFailure::Cancelled);
        assert_eq!(cancelled.error.code(), ErrorCode::Cancelled);
        assert_eq!(
            cancelled.error.message(),
            "cancelled during the streamed upload"
        );
        assert!(!cancelled.discredits_token);

        let truncated = UploadFailure::from(StreamFailure::Truncated);
        assert_eq!(truncated.error.code(), ErrorCode::Internal);
        assert_eq!(
            truncated.error.message(),
            "the write's stream ended without its end marker"
        );
        assert!(
            !truncated.discredits_token,
            "a truncated stream is the source's fault, not the store's"
        );
    }

    /// The session's configuration lowers an upload concurrency ceiling,
    /// floor or starting value above eight to eight and leaves lower ones as
    /// they are, so the ceiling hf-xet runs with, the higher of the ceiling
    /// and the floor, is at most eight.
    #[test]
    fn the_session_configuration_caps_upload_concurrency_at_eight() {
        assert_eq!(UPLOAD_CONCURRENCY_CEILING, 8);

        let plain = pin_session_config(XetConfig::default());
        assert_eq!(plain.client.ac_max_upload_concurrency, 8);
        assert_eq!(plain.client.ac_initial_upload_concurrency, 2);
        assert_eq!(plain.client.ac_min_upload_concurrency, 1);
        assert!(!plain.telemetry.enabled);
        assert_eq!(plain.client.unix_socket_path, None);

        // The preset the environment can switch on asks for 124, 16 and 4.
        let preset = XetConfig::default().with_high_performance();
        assert!(preset.client.ac_max_upload_concurrency > 8);
        assert!(preset.client.ac_initial_upload_concurrency > 8);
        let preset = pin_session_config(preset);
        assert_eq!(preset.client.ac_max_upload_concurrency, 8);
        assert_eq!(preset.client.ac_initial_upload_concurrency, 8);
        assert_eq!(preset.client.ac_min_upload_concurrency, 4);

        let mut raised = XetConfig::default();
        raised.client.ac_max_upload_concurrency = 128;
        raised.client.ac_initial_upload_concurrency = 48;
        raised.client.ac_min_upload_concurrency = 32;
        let raised = pin_session_config(raised);
        assert_eq!(raised.client.ac_max_upload_concurrency, 8);
        assert_eq!(raised.client.ac_initial_upload_concurrency, 8);
        assert_eq!(
            raised.client.ac_min_upload_concurrency, 8,
            "a floor above the cap would raise the ceiling past it"
        );

        let mut lowered = XetConfig::default();
        lowered.client.ac_max_upload_concurrency = 3;
        let lowered = pin_session_config(lowered);
        assert_eq!(
            lowered.client.ac_max_upload_concurrency, 3,
            "a ceiling below the cap is kept, not raised to it"
        );
        assert_eq!(lowered.client.ac_initial_upload_concurrency, 2);
        assert_eq!(lowered.client.ac_min_upload_concurrency, 1);

        // hf-xet runs with the higher of the two as its ceiling: 6 here.
        let mut crossed = XetConfig::default();
        crossed.client.ac_max_upload_concurrency = 3;
        crossed.client.ac_min_upload_concurrency = 6;
        let crossed = pin_session_config(crossed);
        assert_eq!(crossed.client.ac_max_upload_concurrency, 3);
        assert_eq!(
            crossed.client.ac_min_upload_concurrency, 6,
            "a floor at or below the cap is kept"
        );

        // The process's environment may ask for less than the cap.
        let built = session_config();
        assert!(
            built.client.ac_max_upload_concurrency <= 8,
            "the built configuration's ceiling is at most the cap"
        );
        assert!(built.client.ac_initial_upload_concurrency <= 8);
        assert!(built.client.ac_min_upload_concurrency <= 8);
    }

    /// The session a connection builds carries the cap: the configuration
    /// hf-xet reads its upload concurrency from is the pinned one, with a
    /// ceiling at or below [`UPLOAD_CONCURRENCY_CEILING`] (the process's
    /// environment may ask for less).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_built_session_carries_the_upload_concurrency_ceiling() {
        let built = Built::new().expect("the session builds");
        let client = &built.session.config().client;
        assert!(
            client.ac_max_upload_concurrency <= UPLOAD_CONCURRENCY_CEILING,
            "the session's ceiling is at most the cap"
        );
        assert!(client.ac_initial_upload_concurrency <= UPLOAD_CONCURRENCY_CEILING);
        assert!(client.ac_min_upload_concurrency <= UPLOAD_CONCURRENCY_CEILING);
        assert_eq!(client.unix_socket_path, None);
        assert!(!built.session.config().telemetry.enabled);
    }

    /// The refresh headers carry exactly the Hub bearer, marked sensitive.
    #[test]
    fn refresh_headers_carry_the_sensitive_hub_bearer() {
        let headers = refresh_headers(&SecretBytes(b"hf_tok".to_vec())).unwrap();
        assert_eq!(headers.len(), 1);
        let value = headers.get(header::AUTHORIZATION).unwrap();
        assert_eq!(value.as_bytes(), b"Bearer hf_tok");
        assert!(value.is_sensitive());
        let err = refresh_headers(&SecretBytes(b"hf\nbad".to_vec())).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    /// Installing the provider twice is fine: the second call sees it
    /// installed and keeps it.
    #[test]
    fn the_crypto_provider_install_is_idempotent() {
        install_crypto_provider();
        install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    /// The shard cache is trimmed oldest first to the bound: at the bound
    /// nothing goes, over it the oldest `.mdb` files go until the rest fit,
    /// and files that are not shard-cache `.mdb` files are never candidates.
    #[test]
    fn the_shard_cache_is_trimmed_oldest_first_to_the_bound() {
        let root = tempfile::tempdir().unwrap();
        let tag = root.path().join("http___127_0_0_1-tag");
        let cache = tag.join("shard-cache");
        let staging = tag.join("staging");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("staged.mdb"), [0u8; 100]).unwrap();
        std::fs::write(cache.join("notes.txt"), [0u8; 100]).unwrap();
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for (name, age_secs) in [("oldest.mdb", 30), ("middle.mdb", 20), ("newest.mdb", 10)] {
            let path = cache.join(name);
            std::fs::write(&path, [0u8; 100]).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(base - Duration::from_secs(age_secs))
                .unwrap();
        }

        assert_eq!(
            trim_shard_cache(root.path(), 300),
            0,
            "at the bound nothing goes"
        );
        assert_eq!(trim_shard_cache(root.path(), 250), 1, "the oldest goes");
        assert!(!cache.join("oldest.mdb").exists());
        assert!(cache.join("middle.mdb").exists());
        assert!(cache.join("newest.mdb").exists());
        assert_eq!(
            trim_shard_cache(root.path(), 0),
            2,
            "over an empty bound all go"
        );
        assert!(
            cache.join("notes.txt").exists(),
            "only .mdb files are candidates"
        );
        assert!(
            staging.join("staged.mdb").exists(),
            "only shard-cache directories are candidates"
        );
        assert_eq!(trim_shard_cache(&root.path().join("missing"), 0), 0);
    }

    /// Under `Compute` an upload is identified only by a real SHA-256 and a
    /// size that agrees with the bytes it was handed: no digest, a digest
    /// of another shape and the all-zero digest hf-xet reports for content
    /// it hashed nothing of are each refused in the same words, a size that
    /// differs from the bytes fed in its own, and a size known on one side
    /// alone is not judged.
    #[test]
    fn a_computed_identity_must_be_a_real_sha256_and_a_size_that_agrees() {
        let digest = "948138f08171f9285263e7fa29ba60cc0e9483b7deb825054d0b10f6c1f5506c";
        let zeros = "0".repeat(64);
        let upper = digest.to_ascii_uppercase();
        for reported in [
            None,
            Some(""),
            Some(&digest[..63]),
            Some(upper.as_str()),
            Some("zz8138f08171f9285263e7fa29ba60cc0e9483b7deb825054d0b10f6c1f5506c"),
            Some(zeros.as_str()),
        ] {
            let error = checked_identity(ContentDigest::Compute, reported, Some(7), Some(7))
                .expect_err("an upload without a real digest is refused");
            assert_eq!(error.code(), ErrorCode::Internal, "{reported:?}");
            assert_eq!(
                error.message(),
                "the Xet client reported no SHA-256 for the upload",
                "{reported:?}"
            );
        }
        let error = checked_identity(ContentDigest::Compute, Some(digest), Some(8), Some(7))
            .expect_err("a size that differs from the bytes fed is refused");
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            error.message(),
            "the Xet client reported a size that differs from the bytes it was handed"
        );
        for (reported_size, fed) in [
            (Some(7), Some(7)),
            (None, Some(7)),
            (Some(7), None),
            (None, None),
        ] {
            assert_eq!(
                checked_identity(ContentDigest::Compute, Some(digest), reported_size, fed)
                    .expect("a real digest with sizes that agree is the identity")
                    .as_deref(),
                Some(digest),
                "{reported_size:?} {fed:?}"
            );
        }
    }

    /// Under `Skip` nothing is judged and no digest is answered, whatever
    /// the client reported: a bucket upload is named by its xet hash alone.
    #[test]
    fn skip_reports_no_digest_and_judges_nothing() {
        let digest = "948138f08171f9285263e7fa29ba60cc0e9483b7deb825054d0b10f6c1f5506c";
        for (reported, reported_size, fed) in [
            (None, None, None),
            (None, Some(7), Some(8)),
            (Some(digest), Some(7), Some(7)),
            (Some("not a digest"), Some(7), Some(8)),
        ] {
            assert_eq!(
                checked_identity(ContentDigest::Skip, reported, reported_size, fed)
                    .expect("a skipped digest is never refused"),
                None,
                "{reported:?}"
            );
        }
    }

    /// The plugin's choice names hf-xet's policy one to one.
    #[test]
    fn the_digest_choice_maps_to_hf_xets_policy() {
        assert!(matches!(ContentDigest::Skip.policy(), Sha256Policy::Skip));
        assert!(matches!(
            ContentDigest::Compute.policy(),
            Sha256Policy::Compute
        ));
    }
}
