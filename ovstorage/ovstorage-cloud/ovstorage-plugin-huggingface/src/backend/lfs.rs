// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Git LFS upload a `write` performs for a file the Hub classifies as
//! `lfs`, and for one whose inline commit the Hub refuses as binary content:
//! the digest pass over the bytes, then the batch, the upload, the multipart
//! completion and the verify, all before the commit names the object.
//!
//! The protocol, as the Hub's own client speaks it. One `POST` to the
//! repository's batch endpoint (`application/vnd.git-lfs+json` both ways,
//! the connection's bearer) names the object by sha256 and size and asks for
//! an `upload` with the `basic` and `multipart` transfers. The answer carries
//! the object back with either no `actions` (the store already holds the
//! bytes, so nothing is uploaded), an `error` (the store refuses it), or an
//! `upload` action and sometimes a `verify` action. The upload action's
//! `header` map is read for one thing: a `chunk_size` key beside all-digit
//! part-number keys (`00001`, `00002`, … as the Hub pads them) spells a
//! multipart upload, one `PUT` per `chunk_size` slice to the numbered URL,
//! each answered with an `ETag`, then a `POST` of the
//! `{oid, parts: [{partNumber, etag}]}` completion to the upload `href`.
//! Without `chunk_size` the upload is one `PUT` of the whole object to that
//! `href`. A `verify` action, when offered, takes a `POST` of `{oid, size}`.
//! Every `PUT` carries an explicit `Content-Length`, and no upload-side
//! request carries a total deadline.
//!
//! Two choices are deliberate. The `header` map's entries are never forwarded
//! as HTTP headers on the `PUT`s or `POST`s: the Hub's client does not, the
//! targets are presigned URLs whose authorisation rides in their query, and a
//! map the server composes must not be able to set the headers of a request
//! this plugin sends. And the bearer travels only to the connection's own
//! origin: every target a batch answer names is checked, before any request
//! is made to it, against a scheme rule (`offorigin_target_allowed`), with
//! the rule's loopback-`http` arm admitted only when the endpoint is
//! itself cleartext loopback, and a target carrying credentials of its own
//! is refused, so an off-origin target gets no credential of any kind: a
//! completion or verify URL on the Hub carries the bearer while a store's
//! upload URL never does. A store's refusal is judged by its status alone,
//! never by headers that carry Hub meaning only from the Hub.
//!
//! A local file is read twice: once for the digest, once for the upload. The
//! upload pass feeds a second sha256 as the bytes leave, and a digest or size
//! that differs from the first pass fails the write as `ObjectModified`
//! before any commit is sent.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::Stream;
use ovstorage_plugin::*;
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

use super::HfBackend;
use super::commit::LfsArrival;
use super::write::local_file_error;
use crate::api;
use crate::config::url_host_is_loopback;
use crate::http::{
    API_REQUEST_TIMEOUT, MutationSend, endpoint_is_cleartext_loopback, is_same_origin,
};

/// How much of a local file is read at a time, on the digest pass and on the
/// upload pass alike.
const FILE_READ_BYTES: usize = 256 * 1024;

/// Where an LFS object's bytes are read from on the upload pass.
#[derive(Debug)]
pub(super) enum LfsSource {
    /// The caller's bytes, held once and sliced per part without copying.
    Inline(Bytes),
    /// The caller's local file, re-read per part.
    OnDisk(PathBuf),
}

/// One LFS object as the digest pass settled it: its sha256 hex, its size,
/// and where its bytes are.
#[derive(Debug)]
pub(super) struct LfsDigest {
    pub(super) sha256: String,
    pub(super) size: u64,
    pub(super) source: LfsSource,
}

/// One pass over the bytes a write was given, computing the sha256 the LFS
/// store names them by. A local file is streamed through the hash with a
/// bounded buffer, never loaded whole, and must still be the file
/// `preupload` classified: the same `size` and the same leading `sample`,
/// or the write fails as `ObjectModified`.
pub(super) async fn digest(source: LfsSource, size: u64, sample: &[u8]) -> Result<LfsDigest> {
    let sha256 = match &source {
        LfsSource::Inline(bytes) => hex_lower(&Sha256::digest(bytes)),
        LfsSource::OnDisk(file) => digest_local_file(file, size, sample).await?,
    };
    Ok(LfsDigest {
        sha256,
        size,
        source,
    })
}

/// The sha256 of a local file, read once in bounded chunks, with the size
/// and leading bytes held to what `preupload` classified.
async fn digest_local_file(file: &Path, size: u64, sample: &[u8]) -> Result<String> {
    let mut handle = tokio::fs::File::open(file)
        .await
        .map_err(local_file_error)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; FILE_READ_BYTES];
    let mut head = Vec::with_capacity(sample.len());
    let mut total = 0u64;
    loop {
        let read = handle.read(&mut buffer).await.map_err(local_file_error)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        if head.len() < sample.len() {
            let want = (sample.len() - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..want]);
        }
        hasher.update(chunk);
        total += chunk.len() as u64;
        if total > size {
            return Err(changed_before_upload());
        }
    }
    if total != size || head != sample {
        return Err(changed_before_upload());
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// The upload the batch answer calls for.
enum Transfer {
    /// One `PUT` of the whole object.
    Basic(Url),
    /// One `PUT` per `chunk_size` slice to the part URLs in order, then the
    /// completion.
    Multipart { chunk_size: u64, parts: Vec<Url> },
}

impl HfBackend {
    /// Put one object into the repository's LFS store, for the commit on
    /// `revision` that will name it: the batch, then the upload the answer
    /// calls for (none, one `PUT`, or the parts and their completion), then
    /// the verify when one is offered. Every target the answer names is
    /// admitted before the first request to any of them. Nothing here is a
    /// commit: the batch and the uploads are idempotent on the object's
    /// sha256, so a lost answer is the plain transport error it looks like.
    /// Answers whether the batch offered an upload, for the event a commit
    /// refused for this object records.
    pub(super) async fn upload_lfs(
        &self,
        digest: &LfsDigest,
        revision: &str,
    ) -> Result<LfsArrival> {
        let Some(actions) = self.lfs_batch(digest, revision).await? else {
            // The store already holds the bytes.
            return Ok(LfsArrival::AlreadyHeld);
        };
        let api::LfsActions { upload, verify } = actions;
        let upload = upload.ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "Hugging Face LFS batch answered without an upload action",
            )
        })?;
        let endpoint_origin = self.endpoint_origin()?;
        // The loopback-http arm of the scheme rule holds only on the test seam.
        let seam = endpoint_is_cleartext_loopback(&self.config.endpoint);
        let upload_url = admit_target(upload.href.as_deref(), &endpoint_origin, seam)?;
        let verify_url = match verify {
            Some(verify) => Some(admit_target(
                verify.href.as_deref(),
                &endpoint_origin,
                seam,
            )?),
            None => None,
        };
        let transfer = match api::multipart_plan(&upload.header, digest.size)? {
            None => Transfer::Basic(upload_url.clone()),
            Some(plan) => Transfer::Multipart {
                chunk_size: plan.chunk_size,
                parts: plan
                    .part_urls
                    .iter()
                    .map(|url| admit_target(Some(url), &endpoint_origin, seam))
                    .collect::<Result<_>>()?,
            },
        };
        let etags = self.put_parts(digest, &transfer).await?;
        if matches!(transfer, Transfer::Multipart { .. }) {
            self.lfs_post(
                upload_url,
                &api::lfs_completion_body(&digest.sha256, &etags),
            )
            .await?;
        }
        if let Some(verify_url) = verify_url {
            self.lfs_post(
                verify_url,
                &api::lfs_verify_body(&digest.sha256, digest.size),
            )
            .await?;
        }
        Ok(LfsArrival::Uploaded)
    }

    /// The batch for one object: `None` when the store already holds it, its
    /// actions otherwise. The answer must name the object asked about; one
    /// carrying an `error` for it is a refusal of the object, reported with
    /// the error's code and never with the store's own words.
    async fn lfs_batch(
        &self,
        digest: &LfsDigest,
        revision: &str,
    ) -> Result<Option<api::LfsActions>> {
        let request = self
            .direct
            .post(api::lfs_batch_url(&self.config))
            .header(reqwest::header::ACCEPT, api::LFS_CONTENT_TYPE)
            .header(reqwest::header::CONTENT_TYPE, api::LFS_CONTENT_TYPE)
            .json(&api::lfs_batch_body(&digest.sha256, digest.size, revision));
        let response = match self.send_mutation(request, API_REQUEST_TIMEOUT).await {
            MutationSend::Answered(response) => response,
            MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error),
        };
        let answer: api::LfsBatchResponse = self.decode_json(response).await?;
        let object = answer
            .objects
            .into_iter()
            .find(|object| object.oid.as_deref() == Some(digest.sha256.as_str()))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "Hugging Face LFS batch answer names no object for the upload",
                )
            })?;
        if let Some(error) = object.error {
            let detail = error
                .code
                .map(|code| format!(" (code {code})"))
                .unwrap_or_default();
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("Hugging Face LFS store refused the object{detail}"),
            ));
        }
        Ok(object.actions)
    }

    /// The upload itself: one `PUT` per part, in order, each a slice of the
    /// object with an explicit `Content-Length`. For a multipart transfer the
    /// `ETag` each answer carries is returned verbatim, in part order, for
    /// the completion. A local file's size is checked once more before the
    /// first byte leaves, and its bytes are hashed and counted again as they
    /// leave: a slice the file ended before, or a digest that differs from
    /// the digest pass once the last byte has left, is `ObjectModified`
    /// whatever the store answered, since the changed file is the cause of
    /// that answer; a read error on the file is the local file's error
    /// before it is the transport's; and a success that arrives before the
    /// part's bytes have all left is `Internal`, since the store cannot have
    /// judged bytes it never read, while a refusal that arrives early is the
    /// store's verdict on the request itself and maps by status like any
    /// other. The file's faults are settled before the status is read.
    async fn put_parts(&self, digest: &LfsDigest, transfer: &Transfer) -> Result<Vec<String>> {
        let (chunk_size, parts, etags_wanted) = match transfer {
            Transfer::Basic(url) => (digest.size, std::slice::from_ref(url), false),
            Transfer::Multipart { chunk_size, parts } => (*chunk_size, parts.as_slice(), true),
        };
        // The parts cover the object: one whole part, or a validated plan.
        debug_assert!(chunk_size > 0 && parts.len() as u64 == digest.size.div_ceil(chunk_size));
        let source = match &digest.source {
            LfsSource::Inline(bytes) => PartSource::Inline(bytes),
            LfsSource::OnDisk(file) => {
                let now = tokio::fs::metadata(file)
                    .await
                    .map_err(local_file_error)?
                    .len();
                if now != digest.size {
                    return Err(changed_before_upload());
                }
                PartSource::OnDisk {
                    file,
                    tally: Arc::new(Mutex::new(Tally::default())),
                }
            }
        };
        let mut etags = Vec::with_capacity(parts.len());
        for (index, url) in parts.iter().enumerate() {
            let offset = index as u64 * chunk_size;
            let len = chunk_size.min(digest.size - offset);
            let body = part_body(&source, offset, len).await?;
            let request = self
                .direct
                .put(url.clone())
                .header(
                    reqwest::header::CONTENT_LENGTH,
                    reqwest::header::HeaderValue::from(len),
                )
                .body(body);
            let sent = self.send_upload(request).await;
            if let PartSource::OnDisk { tally, .. } = &source {
                let tally = tally.lock();
                if tally.short {
                    return Err(changed_during_upload());
                }
                if let Some(kind) = tally.io_error {
                    return Err(local_file_error(std::io::Error::from(kind)));
                }
            }
            let response = match sent {
                MutationSend::Answered(response) => response,
                MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error),
            };
            if let PartSource::OnDisk { tally, .. } = &source {
                let mut tally = tally.lock();
                if tally.streamed != offset + len {
                    // The store answered before the part had left in full.
                    // A refusal is its verdict on the request itself (an
                    // expired URL, a throttle, a size limit) and maps by
                    // status like any other; a success cannot have judged
                    // bytes it never read.
                    return Err(match self.upload_answer(&response) {
                        Err(refusal) => refusal,
                        Ok(()) => Error::new(
                            ErrorCode::Internal,
                            "Hugging Face upload target answered before the part left in full",
                        ),
                    });
                }
                let last = index + 1 == parts.len();
                if last && hex_lower(&std::mem::take(&mut tally.hasher).finalize()) != digest.sha256
                {
                    return Err(changed_during_upload());
                }
            }
            self.upload_answer(&response)?;
            if etags_wanted {
                let etag = response
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| {
                        Error::new(
                            ErrorCode::Internal,
                            "Hugging Face upload target answered a part without an ETag",
                        )
                    })?;
                etags.push(etag.to_string());
            }
        }
        Ok(etags)
    }

    /// One LFS-typed `POST` (the multipart completion, the verify) to a
    /// target already admitted; the answer is judged and its body unread.
    async fn lfs_post(&self, url: Url, body: &serde_json::Value) -> Result<()> {
        let request = self
            .direct
            .post(url)
            .header(reqwest::header::ACCEPT, api::LFS_CONTENT_TYPE)
            .header(reqwest::header::CONTENT_TYPE, api::LFS_CONTENT_TYPE)
            .json(body);
        let response = match self.send_upload(request).await {
            MutationSend::Answered(response) => response,
            MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error),
        };
        self.upload_answer(&response)
    }

    /// Judge a store's or the Hub's answer to an upload-side request. A
    /// redirect is refused rather than followed: the body would go to a
    /// target no batch answer named. A failure from the connection's own
    /// origin maps as the commit endpoints' do, headers included; one from
    /// an off-origin target maps by its status alone, since headers it
    /// composed carry no Hub meaning, and its `401` is `PermissionDenied`
    /// with no auth context, since no bearer was sent for it to refuse.
    fn upload_answer(&self, response: &reqwest::Response) -> Result<()> {
        let status = response.status();
        if status.is_redirection() {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face upload target answered a redirect, which this plugin does not follow",
            ));
        }
        if status.is_success() {
            return Ok(());
        }
        if is_same_origin(response.url(), &self.endpoint_origin()?) {
            return Err(self.map_response(status.as_u16(), Some(response.headers())));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "Hugging Face upload target refused the request (HTTP 401)",
            ));
        }
        Err(self.map_response(status.as_u16(), None))
    }

    /// The connection's endpoint as a parsed origin: what a target is held
    /// against for the bearer and for admission.
    fn endpoint_origin(&self) -> Result<Url> {
        Url::parse(&self.config.endpoint).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "huggingface endpoint is not an absolute URL",
            )
        })
    }
}

/// Whether an off-origin upload target an LFS batch answer named may be sent
/// to. Only `https` URLs qualify, plus the loopback-`http` test seam; every
/// other scheme (notably `file://`) and any cleartext `http` to a host that
/// is not loopback is refused, so a hostile endpoint cannot steer an upload,
/// whose body is the caller's data, at a local file or an internal/link-local
/// service.
fn offorigin_target_allowed(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => url_host_is_loopback(url),
        _ => false,
    }
}

/// A target a batch answer named, parsed and admitted before any request to
/// it: the connection's own origin, an `https` target, or, when `seam`
/// holds (the endpoint is itself cleartext loopback), `http` to loopback. A
/// target carrying credentials in its userinfo is refused whatever its
/// origin, since the transport would compose a Basic `Authorization` from
/// them. A refused target is never sent a byte, and the refusal names only
/// the scheme.
fn admit_target(href: Option<&str>, endpoint_origin: &Url, seam: bool) -> Result<Url> {
    let href = href.ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            "Hugging Face LFS batch answered an action without a target",
        )
    })?;
    let url = Url::parse(href).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "Hugging Face LFS batch answered an unparsable upload target",
        )
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::new(
            ErrorCode::Internal,
            "Hugging Face LFS batch answered an upload target carrying credentials",
        ));
    }
    // The rule's loopback-http arm is the test seam, admitted only on one.
    let admitted = is_same_origin(&url, endpoint_origin)
        || (offorigin_target_allowed(&url) && (url.scheme() == "https" || seam));
    if !admitted {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "Hugging Face LFS batch answered an untrusted upload target (scheme '{}'); \
                 only https or same-origin targets are used",
                url.scheme()
            ),
        ));
    }
    Ok(url)
}

/// Where part bodies come from on the upload pass.
enum PartSource<'a> {
    /// The caller's bytes, sliced without copying.
    Inline(&'a Bytes),
    /// The local file, each part streamed through the shared tally.
    OnDisk {
        file: &'a Path,
        tally: Arc<Mutex<Tally>>,
    },
}

/// The second sha256 and byte count of a local file, fed by every part's
/// body as it leaves and read back after each `PUT`.
#[derive(Default)]
struct Tally {
    hasher: Sha256,
    streamed: u64,
    /// Set when a part's body reached the end of the file before its slice
    /// was complete: the file shrank.
    short: bool,
    /// The kind of the read error that ended a part's body, when one did.
    io_error: Option<std::io::ErrorKind>,
}

/// The body of one part: `len` bytes from `offset`, as a zero-copy slice of
/// the caller's bytes or as the local file streamed through the tally.
async fn part_body(source: &PartSource<'_>, offset: u64, len: u64) -> Result<reqwest::Body> {
    match source {
        PartSource::Inline(bytes) => {
            // Both bounds lie within `bytes`, whose length fits a `usize`.
            let start = offset as usize;
            let end = (offset + len) as usize;
            Ok(reqwest::Body::from(bytes.slice(start..end)))
        }
        PartSource::OnDisk { file, tally } => Ok(reqwest::Body::wrap_stream(
            tallied_part(file, offset, len, Arc::clone(tally)).await?,
        )),
    }
}

/// `len` bytes of the local file from `offset`, streamed in reads of at most
/// `FILE_READ_BYTES` through the shared tally: the file is opened here and
/// read only as the transport pulls the part, never loaded whole.
async fn tallied_part(
    file: &Path,
    offset: u64,
    len: u64,
    tally: Arc<Mutex<Tally>>,
) -> Result<Tallied> {
    let mut handle = tokio::fs::File::open(file)
        .await
        .map_err(local_file_error)?;
    if offset > 0 {
        handle
            .seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(local_file_error)?;
    }
    let inner = tokio_util::io::ReaderStream::with_capacity(handle.take(len), FILE_READ_BYTES);
    Ok(Tallied {
        inner,
        tally,
        expected: len,
        produced: 0,
    })
}

/// A part's body as the transport pulls it from the local file, feeding the
/// shared tally with every chunk, marking the tally short when the file
/// ends before the slice does, and recording the kind of a read error.
struct Tallied {
    inner: tokio_util::io::ReaderStream<tokio::io::Take<tokio::fs::File>>,
    tally: Arc<Mutex<Tally>>,
    expected: u64,
    produced: u64,
}

impl Stream for Tallied {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.produced += chunk.len() as u64;
                let mut tally = this.tally.lock();
                tally.hasher.update(&chunk);
                tally.streamed += chunk.len() as u64;
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(None) => {
                if this.produced < this.expected {
                    this.tally.lock().short = true;
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.tally.lock().io_error = Some(error.kind());
                Poll::Ready(Some(Err(error)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// The refusal when the local file is not the file `preupload` classified:
/// found on the digest pass, or by the size check before the upload pass.
fn changed_before_upload() -> Error {
    Error::new(
        ErrorCode::ObjectModified,
        "the local file changed while it was being written",
    )
}

/// The refusal when the bytes the upload pass read are not the bytes the
/// digest pass hashed.
fn changed_during_upload() -> Error {
    Error::new(
        ErrorCode::ObjectModified,
        "the local file changed while it was being uploaded",
    )
}

/// Lowercase hex of a digest.
fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offorigin_upload_target_is_https_or_the_loopback_seam() {
        let allow = |url: &str| offorigin_target_allowed(&Url::parse(url).unwrap());
        assert!(allow("https://cdn-lfs.huggingface.co/blob"));
        // The loopback-http test seam only.
        assert!(allow("http://127.0.0.1:9099/blob"));
        assert!(allow("http://[::1]:9099/blob"));
        // Refused: file disclosure, and cleartext to non-loopback / internal.
        assert!(!allow("file:///etc/passwd"));
        assert!(!allow("http://169.254.169.254/latest/meta-data"));
        assert!(!allow("http://cdn.example/blob"));
        assert!(!allow("ftp://cdn.example/blob"));
    }

    /// Every target a batch answer names is admitted by origin or by scheme
    /// before it is sent to. On a loopback-http endpoint (the seam) the
    /// endpoint itself, an https store and loopback http pass; on the https
    /// endpoint loopback http is refused like any cleartext target while the
    /// endpoint itself and an https store still pass. Cleartext to a
    /// non-loopback host, a local file, an unparsable target and an absent
    /// one are refused on either, and a target carrying credentials in its
    /// userinfo is refused whatever its origin.
    #[test]
    fn upload_targets_are_admitted_by_origin_or_scheme_before_any_request() {
        let seam = Url::parse("http://127.0.0.1:8080").unwrap();
        assert!(admit_target(Some("http://127.0.0.1:8080/api/complete"), &seam, true).is_ok());
        assert!(admit_target(Some("https://store.example/blob?sig=1"), &seam, true).is_ok());
        assert!(admit_target(Some("http://[::1]:9099/part/1"), &seam, true).is_ok());
        assert!(admit_target(Some("http://127.0.0.1:9/x"), &seam, true).is_ok());
        let refused = |href: &str| admit_target(Some(href), &seam, true).unwrap_err();
        assert_eq!(
            refused("http://169.254.169.254/x").code(),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            refused("file:///etc/passwd").code(),
            ErrorCode::PermissionDenied
        );
        assert_eq!(refused("not a url").code(), ErrorCode::Internal);
        assert_eq!(
            admit_target(None, &seam, true).unwrap_err().code(),
            ErrorCode::Internal
        );

        let production = Url::parse("https://huggingface.co").unwrap();
        assert!(
            admit_target(
                Some("https://huggingface.co/api/complete"),
                &production,
                false
            )
            .is_ok()
        );
        assert!(admit_target(Some("https://store.example/blob?sig=1"), &production, false).is_ok());
        let refused = |href: &str| admit_target(Some(href), &production, false).unwrap_err();
        let loopback = refused("http://127.0.0.1:9/x");
        assert_eq!(loopback.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            loopback.message(),
            "Hugging Face LFS batch answered an untrusted upload target (scheme 'http'); \
             only https or same-origin targets are used"
        );
        assert_eq!(
            refused("http://169.254.169.254/x").code(),
            ErrorCode::PermissionDenied
        );

        for href in [
            "https://user:secret@store.example/blob",
            "https://user@store.example/blob",
            "http://user:secret@127.0.0.1:8080/api/complete",
            "https://user:secret@huggingface.co/api/complete",
        ] {
            for (endpoint, seam_flag) in [(&seam, true), (&production, false)] {
                let error = admit_target(Some(href), endpoint, seam_flag).unwrap_err();
                assert_eq!(error.code(), ErrorCode::Internal, "{href}");
                assert_eq!(
                    error.message(),
                    "Hugging Face LFS batch answered an upload target carrying credentials",
                    "{href}"
                );
            }
        }
    }

    /// A part of the caller's bytes is a slice of them, not a copy: the body
    /// handed to the transport points into the same allocation.
    #[tokio::test]
    async fn an_inline_part_is_a_zero_copy_slice_of_the_callers_bytes() {
        let bytes = Bytes::from(b"0123456789".to_vec());
        let body = part_body(&PartSource::Inline(&bytes), 4, 4).await.unwrap();
        let part = body.as_bytes().expect("an inline part is a whole body");
        assert_eq!(part, b"4567");
        assert_eq!(part.as_ptr(), bytes[4..].as_ptr());
    }

    /// A part of a local file is streamed, not loaded: the body handed to
    /// the transport is a stream, the reads behind it are bounded by
    /// `FILE_READ_BYTES` and cover exactly the slice, and the tally counts
    /// and hashes what left. A slice the file ends before marks the tally
    /// short.
    #[tokio::test]
    async fn an_on_disk_part_streams_its_slice_in_bounded_reads_through_the_tally() {
        use futures::StreamExt as _;
        let dir =
            std::env::temp_dir().join(format!("ovstorage-hf-lfs-part-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tensor.bin");
        let content: Vec<u8> = (0..3 * FILE_READ_BYTES + 100)
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(&path, &content).unwrap();
        let (offset, len) = (FILE_READ_BYTES as u64, (2 * FILE_READ_BYTES + 100) as u64);
        let slice = &content[offset as usize..(offset + len) as usize];

        let untouched = Arc::new(Mutex::new(Tally::default()));
        let body = part_body(
            &PartSource::OnDisk {
                file: &path,
                tally: Arc::clone(&untouched),
            },
            offset,
            len,
        )
        .await
        .unwrap();
        assert!(
            body.as_bytes().is_none(),
            "a local-file part is a stream, not a loaded buffer"
        );
        assert_eq!(
            untouched.lock().streamed,
            0,
            "nothing is read until the transport pulls"
        );

        let tally = Arc::new(Mutex::new(Tally::default()));
        let mut part = tallied_part(&path, offset, len, Arc::clone(&tally))
            .await
            .unwrap();
        let mut produced = Vec::new();
        let mut reads = 0usize;
        while let Some(chunk) = part.next().await {
            let chunk = chunk.unwrap();
            assert!(
                chunk.len() <= FILE_READ_BYTES,
                "a read of {} bytes exceeds the bound",
                chunk.len()
            );
            produced.extend_from_slice(&chunk);
            reads += 1;
        }
        assert_eq!(produced, slice);
        assert!(
            reads >= 3,
            "{reads} reads for a slice longer than two bounds"
        );
        {
            let mut tally = tally.lock();
            assert_eq!(tally.streamed, len);
            assert!(!tally.short);
            assert_eq!(tally.io_error, None);
            assert_eq!(
                hex_lower(&std::mem::take(&mut tally.hasher).finalize()),
                hex_lower(&Sha256::digest(slice))
            );
        }

        // A slice that runs past the end of the file: the file shrank.
        let short = Arc::new(Mutex::new(Tally::default()));
        let mut part = tallied_part(&path, offset, content.len() as u64, Arc::clone(&short))
            .await
            .unwrap();
        while let Some(chunk) = part.next().await {
            chunk.unwrap();
        }
        assert!(short.lock().short);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The digest pass hashes a local file in bounded reads and holds it to
    /// the size and leading bytes `preupload` classified; the caller's bytes
    /// hash to the same value.
    #[tokio::test]
    async fn the_digest_pass_hashes_the_file_and_holds_it_to_its_sample() {
        let dir =
            std::env::temp_dir().join(format!("ovstorage-hf-lfs-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hello.bin");
        std::fs::write(&path, b"hello world").unwrap();
        let on_disk = digest(LfsSource::OnDisk(path.clone()), 11, b"hello")
            .await
            .unwrap();
        assert_eq!(
            on_disk.sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(on_disk.size, 11);
        let changed = digest(LfsSource::OnDisk(path.clone()), 11, b"jello")
            .await
            .unwrap_err();
        assert_eq!(changed.code(), ErrorCode::ObjectModified);
        let resized = digest(LfsSource::OnDisk(path.clone()), 12, b"hello")
            .await
            .unwrap_err();
        assert_eq!(resized.code(), ErrorCode::ObjectModified);
        let inline = digest(
            LfsSource::Inline(Bytes::from_static(b"hello world")),
            11,
            b"hello",
        )
        .await
        .unwrap();
        assert_eq!(inline.sha256, on_disk.sha256);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
