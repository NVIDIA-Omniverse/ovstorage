// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket `write` and `delete`. A write uploads its bytes to the
//! Hub's Xet storage through hf-xet and then posts one `addFile` line to the
//! bucket's batch endpoint; a delete inspects the destination first and posts
//! one `deleteFile` line when an object is there. Neither takes a
//! precondition: the Hub's batch endpoint judges none, so `Fail`, `MatchEtag`
//! and a delete's `if_match` are refused before any request rather than
//! checked and raced. A bucket keeps no history, so nothing here takes a
//! revision and no result carries a version. Copy and rename, which post
//! through the same batch endpoint, live in `bucket_copy`.
//!
//! Refusals come in the order that spends the least: the address pin, the
//! address shape, the options and the connection's write gate are judged
//! before any request, any file I/O and any pull of a streamed body. The
//! write token is then taken from the connection's cache or fetched, the
//! bytes uploaded and committed, and the batch posted; the object exists in
//! the bucket only once the batch is accepted, so a failure before it leaves
//! the bucket as it was. A body is bytes, a local file, or a stream: a stream
//! is pulled chunk by chunk as hf-xet takes it, and its size is the byte
//! count hf-xet reports when the stream ends.
//! An upload failure that can hide the store refusing the token drops the
//! cached token, so the next write fetches one; a streamed body's own error
//! is returned as the stream gave it and never does.
//! A batch line the Hub lists as failed is logged with what the Hub said
//! of it, at `warn` when the operation fails `Internal` and at `debug` when
//! the refusal is the caller's argument or is retryable, and the error
//! names the class of the refusal without the Hub's text. A write refused
//! because the Hub did not find the uploaded content in its Xet store is
//! `Transient`: one attempt is made here, and the write is the caller's or
//! a retry layer's to repeat. A copy line refused because the Hub did not
//! find the content in the bucket is `Transient` too, and `bucket_copy`
//! settles it against the source.
//! An accepted `addFile` line is not the end of a write. The Hub was seen
//! to accept one and then not serve the content it bound: the path is
//! listed with the hash and a read of it answers `404`. So each write asks
//! the Xet store for the hash it bound, with one request, before it reports
//! the object ([`HfBackend::bucket_content_served`]). The store's `404` for
//! that hash is that state once the store has shown, by refusing a segment
//! that is no hash, that the `404` is the route's answer for a file and not
//! an answer for the route; every other answer, and a check that fails,
//! leaves the write as landed. When the object is unserved, bytes and a
//! local file are uploaded and bound again, at most
//! [`UNSERVED_REPEATS_MAX`] times; a stream cannot be sent again, and a
//! repeat whose own check gives no verdict is not reported as landed. A
//! write that ends without served content removes the object it bound,
//! after the store has answered `404` for it once more, and fails,
//! `Transient` unless a repeat failed with another code. So a stream
//! write the store confirms as unserved fails; one whose first check gives
//! no verdict stays `Ok` with its readability unverified.
//! Cancellation is honoured before the token fetch, before the upload and
//! before the batch is sent; a streamed upload honours it up to its commit
//! as well. The commit, an upload of bytes or a local file, and a batch in
//! flight are settled and their outcome reported. After an accepted batch a
//! cancellation ends the first check, which leaves the write as landed;
//! once that check has found the content unserved, a repeat, the checks
//! that follow and the removal are settled.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ovstorage_plugin::*;
use tracing::Instrument;

use super::HfBackend;
use super::write::local_file_error;
use crate::config::PINNED_VERSION_KEYS;
use crate::errors::map_reqwest_error;
use crate::http::{API_REQUEST_TIMEOUT, MutationSend, bearer_header, parse_json};
use crate::xet::token::CasGrant;
use crate::xet::{ContentDigest, UploadSource};
use crate::{api, parse};

/// A bucket write past its refusals: where its bytes are, and the facts the
/// batch line and the fallback result carry.
struct BucketWritePlan {
    path: String,
    source: UploadSource,
    /// The byte count known before the upload: the buffer's or the local
    /// file's. `None` for a stream, whose size hf-xet reports at its end.
    size: Option<u64>,
    /// The object's modification time as epoch milliseconds: the local
    /// file's for `Body::LocalFile`, the time the write began for
    /// `Body::Bytes` and `Body::Stream`.
    mtime_ms: u64,
    /// What the write can upload again when the Hub does not serve what it
    /// bound.
    resend: Resend,
}

/// The body of a write, kept so that it can be uploaded again. Bytes are
/// kept as a second copy, since hf-xet takes the buffer it uploads; a local
/// file is read again from its path; a stream is consumed by its upload.
enum Resend {
    Bytes(Vec<u8>),
    LocalFile(PathBuf),
    Never,
}

impl Resend {
    /// The source of one more upload, or `None` for a stream. `last` says
    /// no upload follows this one, so the kept bytes are handed over
    /// instead of copied.
    fn source(&mut self, last: bool) -> Option<UploadSource> {
        match self {
            Resend::Bytes(bytes) if last => Some(UploadSource::Bytes(std::mem::take(bytes))),
            Resend::Bytes(bytes) => Some(UploadSource::Bytes(bytes.clone())),
            Resend::LocalFile(file) => Some(UploadSource::LocalFile(file.clone())),
            Resend::Never => None,
        }
    }

    /// The modification time one more upload's line carries. A local file
    /// is read again by that upload, so the time is the file's as it is
    /// now; bytes keep `first`, the time the write began with.
    async fn mtime_ms(&self, first: u64) -> Result<u64> {
        let Resend::LocalFile(file) = self else {
            return Ok(first);
        };
        let metadata = tokio::fs::metadata(file).await.map_err(local_file_error)?;
        Ok(metadata.modified().map(epoch_millis).unwrap_or(first))
    }
}

/// What an accepted `addFile` line bound: the hash and the size the upload
/// reported.
struct Bound {
    xet_hash: String,
    size: Option<u64>,
}

/// What the Xet store answered when asked for the content a batch line
/// bound.
enum Served {
    /// The store holds the content: `2xx`, or the `416` it gives the first
    /// byte of an empty object.
    Yes,
    /// The store said neither: it answered something else, the request
    /// failed or was not answered in time, no grant was at hand to ask
    /// with, or its `404` could not be told from one for the route itself.
    /// Alone it leaves the write as landed.
    NoVerdict,
    /// The store answered `404` for the bound hash on a route it then
    /// showed it serves: the status, and that answer's request id as
    /// [`api::hub_header_for_log`] renders it.
    No {
        status: u16,
        request_id: Option<String>,
    },
}

/// What a write that ended without served content left at its path.
#[derive(Clone, Copy, Debug)]
enum Left {
    /// The object the write bound was deleted.
    Removed,
    /// The path no longer showed the content the write last bound: nothing,
    /// or other content, which is left as it is.
    NotThisWrite,
    /// The object could not be shown gone: the lookup or the delete
    /// failed, the delete was accepted without its line counted as
    /// succeeded and the path was not then shown without the content, the
    /// store gave no verdict when asked before the delete, or a repeat was
    /// bound and its check gave no verdict.
    MaybeBound,
}

/// The most times a write of bytes or a local file is uploaded and bound
/// again after the Hub does not serve what it bound. One repeat sufficed
/// every time the state was produced against the live Hub.
const UNSERVED_REPEATS_MAX: u32 = 2;

/// The deadline of one check: the fetch of a token when the write's own
/// has expired, the ask, and the ask of the route that follows a `404`,
/// together. The check runs on every write after its batch is accepted, so
/// a store or a token route that does not answer must not hold a landed
/// write for the 30 seconds an API call is given. The live store usually
/// answered in 0.11 to 0.19 seconds on a connection already open and in
/// 0.37 to 0.46 seconds on a new one; the slowest answer seen was 1.6
/// seconds, a third of this. A check that reaches the deadline is no
/// verdict.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// The most bytes of the check answer's body that are read before the
/// answer is dropped: several times the 1.1 KB the live store answered, so
/// the connection is kept for the next request.
const CHECK_BODY_READ_MAX: usize = 16 * 1024;

/// The error of a write whose bound content the Hub does not serve. It
/// names what was found and no cause, and says what the write left at the
/// path. It is `Transient`: repeating the write uploads the content again.
/// When a repeat was made and failed, the error carries that failure's
/// code, message, typed context and next action instead of hiding them, so
/// a retry layer and the connection treat a rate-limited or refused repeat
/// as they would the same failure of a first upload.
fn unserved(left: Left, repeat_failure: Option<Error>) -> Error {
    let found = match left {
        Left::Removed => {
            "Hugging Face accepted the Storage Bucket write but does not serve the content it \
             bound; the write left no object at the path, and repeating it uploads the content \
             again"
        }
        Left::NotThisWrite => {
            "Hugging Face accepted the Storage Bucket write but does not serve the content it \
             bound; the path no longer shows that content and was left as it is, and repeating \
             the write uploads the content again"
        }
        Left::MaybeBound => {
            "Hugging Face accepted the Storage Bucket write but does not serve the content it \
             bound; the path may still list that content, and repeating the write uploads it \
             again"
        }
    };
    let Some(failure) = repeat_failure else {
        return Error::new(ErrorCode::Transient, found);
    };
    let mut error = Error::new(
        failure.code(),
        format!(
            "{found}; the repeat this write made failed: {}",
            failure.message()
        ),
    );
    if let Some(context) = failure.context() {
        error = error.with_context(context.clone());
    }
    if let Some(next_action) = failure.next_action() {
        error = error.with_next_action(next_action);
    }
    error
}

/// The log target of the events a batch answer's `failed` entries are
/// reported on.
const BACKEND_LOG_TARGET: &str = "ovstorage.huggingface.backend";

/// The most `failed` entries of one batch answer that are logged. A batch
/// here carries one line, so an answer lists one entry at most; the bound
/// is for an answer that lists more.
const LOGGED_FAILURES_MAX: usize = 4;

/// Which operation a batch line carries, for the class its refusal maps to.
#[derive(Clone, Copy)]
pub(super) enum BatchOp {
    Write,
    Delete,
    Copy,
}

impl BatchOp {
    /// The operation's name as a log event's `op` field carries it.
    fn name(self) -> &'static str {
        match self {
            BatchOp::Write => "write",
            BatchOp::Delete => "delete",
            BatchOp::Copy => "copy",
        }
    }

    /// The error for a `failed` entry naming the operation's path. The Hub
    /// sends free text and no code, and none of its text is part of the
    /// error. A write is the caller's argument when the Hub refused the
    /// path under its file path rules. A write whose content the Hub did
    /// not find in its Xet store is `Transient`. The upload succeeded, so
    /// the case this stands for is the one seen live: another writer
    /// deleted the bucket's last object holding the same content between
    /// the upload and the line, after which the line was refused however
    /// often it was posted and a second upload made it succeed. Nothing was
    /// bound, so the retryable code asks for the whole write to be
    /// repeated: the line binds the same hash to the same path however
    /// many times it is sent. The Hub sends the same text for content that
    /// was never uploaded, which a repeat does not cure, so the message
    /// says what the Hub reported and not why.
    /// A copy whose content the Hub did not find in the bucket is
    /// `Transient` as well. Nothing was bound, and a repeat of the copy
    /// looks the source up again, so it binds what the source holds then
    /// or reports the source as it finds it. The line was seen refused this
    /// way for a source deleted after its lookup and for a source still
    /// listed whose content the Hub no longer served, which a repeat does
    /// not cure by itself, so this message names no cause either.
    /// Every other failed write and copy, and every failed delete whatever
    /// its class, fails closed.
    pub(super) fn refused(self, class: api::BucketBatchFailureClass) -> Error {
        match (self, class) {
            (BatchOp::Write, api::BucketBatchFailureClass::InvalidPath) => Error::new(
                ErrorCode::InvalidArgument,
                "Hugging Face refused the Storage Bucket write of this path as an invalid file \
                 path",
            ),
            (BatchOp::Write, api::BucketBatchFailureClass::ContentNotInStore) => Error::new(
                ErrorCode::Transient,
                "Hugging Face did not find the uploaded content in its Xet store and did not \
                 bind this path; repeating the write uploads it again",
            ),
            (BatchOp::Write, _) => Error::new(
                ErrorCode::Internal,
                "Hugging Face reported the Storage Bucket write of this path as failed",
            ),
            (BatchOp::Delete, _) => Error::new(
                ErrorCode::Internal,
                "Hugging Face reported the Storage Bucket delete of this path as failed",
            ),
            (BatchOp::Copy, api::BucketBatchFailureClass::ContentNotInSource) => Error::new(
                ErrorCode::Transient,
                "Hugging Face did not find the content to copy in the Storage Bucket and did \
                 not bind the destination; repeating the operation looks the source up again",
            ),
            (BatchOp::Copy, _) => Error::new(
                ErrorCode::Internal,
                "Hugging Face reported the Storage Bucket copy of this path as failed",
            ),
        }
    }
}

/// Why a batch did not go through.
pub(super) enum BatchFailure {
    /// The answer lists the operation's path as failed: the class its
    /// `error` falls in, for a caller that settles the refusal itself.
    Refused(api::BucketBatchFailureClass),
    /// Every other failure, as the error the operation reports.
    Failed(Error),
}

impl From<Error> for BatchFailure {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// What the Hub's answer to an accepted batch says of its lines.
pub(super) struct BatchAccepted {
    /// The answer's `succeeded` count, the operations the Hub reports as
    /// applied; zero when the answer carries none.
    pub(super) succeeded: u64,
}

/// What one paths-info lookup of a path shows after a `deleteFile` batch
/// the Hub accepted while counting no line as succeeded.
pub(super) enum AfterUncountedDelete {
    /// The answer is empty. paths-info names files only, so no file is at
    /// the path, which is what the delete was sent for.
    Gone,
    /// The answer lists the path: the hash it carries there.
    Listed(Option<String>),
    /// The answer names some other path and not the one asked.
    OtherPath,
    /// The Hub refused the lookup or its answer was lost.
    LookupFailed(Error),
}

impl HfBackend {
    /// One object write: the refusals, the write token, the hf-xet upload
    /// and commit, the `addFile` batch, the check that the store holds what
    /// the batch bound ([`Self::bucket_content_served`]), then the
    /// read-back. The token fetch and the refusals run under the caller's
    /// cancellation; the upload and the batch are each preceded by a
    /// cancellation check and then settled, except that a streamed upload
    /// also honours the cancellation until its commit. The first check
    /// ends on a cancellation and the write stands; what follows an
    /// unserved answer is settled. A local file that is uploaded again is
    /// read again, so the repeated line carries the modification time the
    /// file has then, and the result of a repeated write reports that time
    /// and the size its last upload counted. A streamed body is first
    /// pulled inside the upload, after the refusals and the token. An
    /// upload failure that can hide the store refusing the token drops that
    /// token from the connection's cache, so the next write fetches one.
    pub(super) async fn bucket_write(
        &self,
        target: ResolvedTarget,
        body: Body,
        options: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::debug_span!(
            "huggingface.write",
            op = "write",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        async move {
            let address = target.resolved_address;
            let (plan, grant, bearer) = race_cancel(cancel.as_ref(), async {
                let plan = self.prepare_bucket_write(&address, body, options).await?;
                let bearer = self.live_bearer()?;
                let grant = self.cas_grant(&bearer).await?;
                Ok::<_, Error>((plan, grant, bearer))
            })
            .await?;
            refuse_if_cancelled(cancel.as_ref(), "before the upload")?;
            let BucketWritePlan {
                path,
                source,
                size,
                mut mtime_ms,
                mut resend,
            } = plan;
            let mut bound = self
                .bucket_upload_and_bind(&grant, &bearer, source, &path, mtime_ms, cancel.as_ref())
                .await?;
            // The batch is accepted. Only the first check is raced against
            // the caller's cancellation, and it ends as no verdict;
            // everything after it is settled.
            let mut repeats = 0u32;
            let mut first_check_cancel = cancel.as_ref();
            loop {
                let (status, request_id) = match self
                    .bucket_content_served(
                        &grant,
                        &bearer,
                        &bound.xet_hash,
                        first_check_cancel.take(),
                    )
                    .await
                {
                    Served::No { status, request_id } => (status, request_id),
                    Served::Yes => break,
                    // A check that could not be made is no evidence against
                    // an accepted batch.
                    Served::NoVerdict if repeats == 0 => break,
                    // The store answered `404` for this hash before the
                    // repeat, so a repeat that cannot be checked is not
                    // reported as landed. Nothing is removed: the repeat
                    // may well have bound served content.
                    Served::NoVerdict => {
                        log_unserved_failure(repeats, Left::MaybeBound);
                        return Err(unserved(Left::MaybeBound, None));
                    }
                };
                tracing::debug!(
                    target: BACKEND_LOG_TARGET,
                    plugin = "huggingface",
                    served.status = status,
                    served.request_id = %request_id.as_deref().unwrap_or(""),
                    served.repeat = repeats,
                    "huggingface bucket write: the Hub does not serve the content the batch bound"
                );
                let again = if repeats < UNSERVED_REPEATS_MAX {
                    resend.source(repeats + 1 == UNSERVED_REPEATS_MAX)
                } else {
                    None
                };
                let mut repeat_failure = None;
                if let Some(source) = again {
                    repeats += 1;
                    let repeated = match resend.mtime_ms(mtime_ms).await {
                        Ok(repeat_mtime_ms) => self
                            .bucket_upload_and_bind(
                                &grant,
                                &bearer,
                                source,
                                &path,
                                repeat_mtime_ms,
                                None,
                            )
                            .await
                            .map(|again| (again, repeat_mtime_ms)),
                        Err(error) => Err(error),
                    };
                    match repeated {
                        // The time moves with the line that bound it: a
                        // repeat that fails leaves the earlier line's.
                        Ok((again, repeat_mtime_ms)) => {
                            bound = again;
                            mtime_ms = repeat_mtime_ms;
                            continue;
                        }
                        Err(error) => {
                            tracing::debug!(
                                target: BACKEND_LOG_TARGET,
                                plugin = "huggingface",
                                served.repeat = repeats,
                                error.code = ?error.code(),
                                "huggingface bucket write: the repeated upload or batch failed"
                            );
                            repeat_failure = Some(error);
                        }
                    }
                }
                // `Ok` here is the store holding the content when asked
                // before the removal: the write stands.
                self.bucket_unserved_write_end(
                    &grant,
                    &bearer,
                    &path,
                    &bound.xet_hash,
                    repeats,
                    repeat_failure,
                )
                .await?;
                break;
            }
            // A repeat reads a local file again, so its upload's count is the
            // size of what is bound; a first upload reports the planned size.
            let size = if repeats > 0 {
                bound.size.or(size)
            } else {
                size.or(bound.size)
            };
            Ok(self
                .bucket_written_info(&address, &path, &bound.xet_hash, size, mtime_ms, "write")
                .await)
        }
        .instrument(span)
        .await
    }

    /// One upload and commit of `source` through hf-xet, then the `addFile`
    /// line binding `path` to the hash the commit reported. An upload
    /// failure that can hide the store refusing the token drops that token
    /// from the connection's cache. `cancel` is honoured by a streamed
    /// upload and checked before the batch is sent; a repeat passes none.
    async fn bucket_upload_and_bind(
        &self,
        grant: &CasGrant,
        bearer: &SecretBytes,
        source: UploadSource,
        path: &str,
        mtime_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> Result<Bound> {
        let uploaded = self
            .xet
            .upload(
                grant,
                &api::bucket_write_token_url(&self.config),
                bearer,
                source,
                ContentDigest::Skip,
                cancel,
            )
            .await;
        let uploaded = match uploaded {
            Ok(uploaded) => uploaded,
            Err(failure) => return Err(self.forget_discredited(grant, failure).await),
        };
        tracing::debug!(
            plugin = "huggingface",
            size = uploaded.size,
            "huggingface bucket write: the Xet commit landed"
        );
        refuse_if_cancelled(cancel, "before the batch was sent")?;
        self.bucket_batch(
            api::bucket_add_file_line(path, &uploaded.xet_hash, mtime_ms),
            path,
            BatchOp::Write,
        )
        .await?;
        Ok(Bound {
            xet_hash: uploaded.xet_hash,
            size: uploaded.size,
        })
    }

    /// Whether the Hub serves the content a batch line bound, as its Xet
    /// store tells it: one ask ([`Self::xet_store_holds`]) for `xet_hash`,
    /// the hash the upload reported and the line named. `cancel` is
    /// honoured by the first check of a write alone, and a cancellation
    /// ends it as no verdict, since the batch is accepted and the write has
    /// landed.
    ///
    /// The store is asked, and not the content read as a reader reads it,
    /// because the address a read is redirected to was seen to go on
    /// answering for content the store had dropped when the same bytes had
    /// been read shortly before, and so to pass an object no later read was
    /// served. The store answered `404` for every object found unserved and
    /// `2xx` for every served one, from the first ask after the batch, and
    /// was not seen to change its answer without a new upload, so one `404`
    /// on a route the store serves is the verdict and the hash is not asked
    /// twice here. A `404` the store
    /// would no longer give, because another writer has since uploaded the
    /// same bytes, costs a write of bytes or a local file one repeat it did
    /// not need and a stream nothing: the store is asked again before
    /// anything is removed. The store also answers `404` for a hash no path
    /// of the bucket holds, so an object another writer deleted or replaced
    /// between the batch and the check is treated as unserved as well.
    async fn bucket_content_served(
        &self,
        grant: &CasGrant,
        bearer: &SecretBytes,
        xet_hash: &str,
        cancel: Option<&CancellationToken>,
    ) -> Served {
        let asked = race_cancel(cancel, async {
            Ok(self.xet_store_holds(grant, bearer, xet_hash).await)
        })
        .await;
        asked.unwrap_or_else(|_| {
            tracing::debug!(
                target: BACKEND_LOG_TARGET,
                plugin = "huggingface",
                served.stage = "cancelled",
                "huggingface bucket write: the served check was cancelled; the write stands"
            );
            Served::NoVerdict
        })
    }

    /// What the Xet store says of the file `xet_hash` names:
    /// `GET {casUrl}/v1/reconstructions/{xet_hash}` with the connection's
    /// Xet write token as its bearer and `Range: bytes=0-0`, so the answer
    /// describes the first byte alone whatever the file's size. The token
    /// is `held`, the one the write's upload began under, or the
    /// connection's when that one has expired during a long upload
    /// ([`Self::unexpired_cas_grant`]); either way its `casUrl` passed the
    /// admission every upload target passes. The token fetch and the
    /// requests share one deadline, [`CHECK_TIMEOUT`].
    ///
    /// `2xx` is the store holding the file, and so is `416`, which it
    /// answers for the first byte of an empty file it holds. `404` is what
    /// it answered for every object the Hub listed and did not serve, and
    /// for a hash that was never uploaded. A store that had stopped serving
    /// this route, or a gateway in front of it, would answer `404` for
    /// every hash, and every write would then repeat its upload and remove
    /// a healthy object. So a `404` is followed by one ask of the same
    /// route for a segment that is no hash
    /// ([`api::xet_reconstruction_route_url`]), which a store serving the
    /// route refuses with `400` and anything else answers as it does an
    /// unknown path. Only `404` for the hash and `400` for that segment
    /// together are the store not holding the file.
    ///
    /// Nothing else is read as either: `401` and `403` (a token the store
    /// refuses), `429`, `5xx`, any other status, a token that cannot be
    /// fetched, a request that fails, a deadline reached, and a `404` the
    /// route's ask does not confirm. Each is logged as no verdict, at
    /// `debug` because the batch was accepted and a check that could not be
    /// made is no evidence against it, and at `warn` for the unconfirmed
    /// `404`, since a store that goes on answering so checks nothing.
    async fn xet_store_holds(
        &self,
        held: &CasGrant,
        bearer: &SecretBytes,
        xet_hash: &str,
    ) -> Served {
        const NO_VERDICT: &str = "huggingface bucket write: the served check gave no verdict";
        let no_verdict = |stage: &'static str, status: Option<u16>| {
            let status = status.unwrap_or(0);
            if stage == "route" {
                tracing::warn!(
                    target: BACKEND_LOG_TARGET,
                    plugin = "huggingface",
                    served.stage = stage,
                    served.status = status,
                    "{NO_VERDICT}"
                );
            } else {
                tracing::debug!(
                    target: BACKEND_LOG_TARGET,
                    plugin = "huggingface",
                    served.stage = stage,
                    served.status = status,
                    "{NO_VERDICT}"
                );
            }
            Served::NoVerdict
        };
        let deadline = tokio::time::Instant::now() + CHECK_TIMEOUT;
        let grant = tokio::time::timeout_at(deadline, self.unexpired_cas_grant(held, bearer)).await;
        let Ok(Ok(grant)) = grant else {
            return no_verdict("grant", None);
        };
        let Ok(authorization) = bearer_header(&grant.access_token) else {
            return no_verdict("grant", None);
        };
        let file = api::xet_reconstruction_url(&grant.cas_url, xet_hash);
        let Some((status, request_id)) = self.xet_store_ask(file, &authorization, deadline).await
        else {
            return no_verdict("store", None);
        };
        match status {
            404 => {}
            416 => return Served::Yes,
            200..=299 => return Served::Yes,
            other => return no_verdict("store", Some(other)),
        }
        let route = api::xet_reconstruction_route_url(&grant.cas_url);
        match self.xet_store_ask(route, &authorization, deadline).await {
            Some((400, _)) => Served::No {
                status: 404,
                request_id,
            },
            Some((other, _)) => no_verdict("route", Some(other)),
            None => no_verdict("route", None),
        }
    }

    /// One `GET` of `url` on the Xet store with `authorization` and
    /// `Range: bytes=0-0`, answered by `deadline`: the status and the
    /// answer's request id as [`api::hub_header_for_log`] renders it, or
    /// `None` for a request that failed or was not answered in time. The
    /// request goes direct to the store, as the upload does, and its
    /// `Authorization` value is marked sensitive. It is sent on the direct
    /// client itself and not through the write-side sender, which on a
    /// store sharing the endpoint's origin would replace the store's token
    /// with the Hub bearer and judge the store's answer as the Hub's
    /// verdict on that bearer.
    async fn xet_store_ask(
        &self,
        url: String,
        authorization: &reqwest::header::HeaderValue,
        deadline: tokio::time::Instant,
    ) -> Option<(u16, Option<String>)> {
        let request = self
            .direct
            .get(url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .header(reqwest::header::RANGE, "bytes=0-0");
        let response = tokio::time::timeout_at(deadline, request.send())
            .await
            .ok()?
            .ok()?;
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("x-request-id")
            .map(|value| api::hub_header_for_log(value.as_bytes()));
        // The status is the answer; the body is read only so that the
        // connection serves the next request.
        let _ = tokio::time::timeout_at(deadline, read_and_drop(response)).await;
        Some((status, request_id))
    }

    /// The end of a write whose bound content the Hub does not serve and
    /// that cannot be, or was not, repaired: the object is removed, so that
    /// no path lists content no read serves, and the write's error is
    /// returned. Two things are established first, and the delete is sent
    /// only when both hold. The path still shows `xet_hash`, so other
    /// content a writer bound since is left alone. And the store, asked
    /// once more, still answers `404`: the hash does not tell this write's
    /// object from one another writer bound with the same bytes, and that
    /// writer's upload is what makes the content served again. Content the
    /// store holds by then is not removed and the write stands, which is
    /// the `Ok` returned here; an ask that gives no verdict leaves the
    /// object where it is and reports it as possibly listed. The lookup and
    /// the ask are sent together, so that neither answer is older than the
    /// other request took when the delete is sent. A writer that binds the
    /// path after the lookup's answer, or uploads the same bytes after the
    /// store's, and before the delete loses its object, as it does to any
    /// delete, since a bucket delete takes no precondition. The delete is
    /// taken as applied only when its answer counts the line as succeeded.
    /// An accepted answer that counts none is settled as a rename's is, by
    /// one more lookup of the path ([`Self::bucket_after_uncounted_delete`]):
    /// nothing there is the object removed, another hash there is other
    /// content and is left as it is, and the write's hash still there, a
    /// file listed with no hash, or a lookup that settles nothing, is the
    /// object possibly listed. What the path
    /// held before the write is not restored: the accepted batch replaced
    /// it and a bucket keeps no history. `repeat_failure` is the error of a
    /// repeat that failed, which the write's error then carries.
    async fn bucket_unserved_write_end(
        &self,
        grant: &CasGrant,
        bearer: &SecretBytes,
        path: &str,
        xet_hash: &str,
        repeats: u32,
        repeat_failure: Option<Error>,
    ) -> Result<()> {
        let (listed, store) = tokio::join!(
            self.bucket_paths_info(path),
            self.xet_store_holds(grant, bearer, xet_hash)
        );
        // `None` is a path listed with no hash: it shows a file and not
        // whose, so nothing is deleted and nothing is said about its content.
        let shows_this_write =
            listed.map(
                |entries| match entries.iter().find(|entry| entry.path == path) {
                    Some(entry) => entry.xet_hash.as_deref().map(|hash| hash == xet_hash),
                    None => Some(false),
                },
            );
        let left = match (shows_this_write, store) {
            (Ok(Some(true)), Served::Yes) => {
                tracing::debug!(
                    target: BACKEND_LOG_TARGET,
                    plugin = "huggingface",
                    served.repeats = repeats,
                    "huggingface bucket write: the store holds the content at the check \
                     before the removal; the write stands"
                );
                return Ok(());
            }
            (Ok(Some(true)), Served::No { .. }) => {
                let deleted = self
                    .bucket_batch(api::bucket_delete_file_line(path), path, BatchOp::Delete)
                    .await;
                match deleted {
                    Ok(deleted) if deleted.succeeded > 0 => Left::Removed,
                    Ok(_) => match self.bucket_after_uncounted_delete(path).await {
                        AfterUncountedDelete::Gone => Left::Removed,
                        // Only a hash that differs shows other content. An
                        // entry with no hash shows a file and not whose.
                        AfterUncountedDelete::Listed(Some(hash)) if hash != xet_hash => {
                            Left::NotThisWrite
                        }
                        AfterUncountedDelete::Listed(_)
                        | AfterUncountedDelete::OtherPath
                        | AfterUncountedDelete::LookupFailed(_) => Left::MaybeBound,
                    },
                    Err(_) => Left::MaybeBound,
                }
            }
            (Ok(Some(true)), Served::NoVerdict) => Left::MaybeBound,
            (Ok(Some(false)), _) => Left::NotThisWrite,
            (Ok(None), _) | (Err(_), _) => Left::MaybeBound,
        };
        log_unserved_failure(repeats, left);
        Err(unserved(left, repeat_failure))
    }

    /// Everything before the token: the refusals, in the order that spends
    /// the least, and the facts of the bytes. A local file is read only for
    /// its metadata here; hf-xet reads its bytes. A stream is not pulled
    /// here, and `options.size_hint` is not read: the size a streamed write
    /// reports is the one hf-xet counted.
    async fn prepare_bucket_write(
        &self,
        address: &Url,
        body: Body,
        options: WriteOptions,
    ) -> Result<BucketWritePlan> {
        reject_pinned_for_mutation(address, "write", PINNED_VERSION_KEYS)?;
        let path = self.mutation_path(address, "write")?;
        if options
            .user_metadata
            .as_ref()
            .is_some_and(|metadata| !metadata.is_empty())
        {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the Hugging Face Hub stores no per-object user metadata",
            ));
        }
        // `options.message` is dropped: a bucket batch has no annotation slot.
        self.require_mutations()?;
        if !matches!(options.if_dest, IfDestExists::Overwrite) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Hugging Face Storage Buckets take no write precondition",
            ));
        }
        let now_ms = epoch_millis(SystemTime::now());
        match body {
            // A stream is moved, not pulled: its first chunk is taken only once the
            // refusals, the token and the upload commit are behind it.
            Body::Stream(stream) => Ok(BucketWritePlan {
                path,
                size: None,
                mtime_ms: now_ms,
                source: UploadSource::Stream(stream),
                resend: Resend::Never,
            }),
            Body::Bytes(bytes) => Ok(BucketWritePlan {
                path,
                size: Some(bytes.len() as u64),
                mtime_ms: now_ms,
                resend: Resend::Bytes(bytes.clone()),
                source: UploadSource::Bytes(bytes),
            }),
            Body::LocalFile(file) => {
                let metadata = tokio::fs::metadata(&file).await.map_err(local_file_error)?;
                let mtime_ms = metadata.modified().map(epoch_millis).unwrap_or(now_ms);
                Ok(BucketWritePlan {
                    path,
                    size: Some(metadata.len()),
                    mtime_ms,
                    resend: Resend::LocalFile(file.clone()),
                    source: UploadSource::LocalFile(file),
                })
            }
        }
    }

    /// [`Self::bucket_batch_line`], with a refused line as the error
    /// [`BatchOp::refused`] gives its class.
    pub(super) async fn bucket_batch(
        &self,
        line: String,
        path: &str,
        op: BatchOp,
    ) -> Result<BatchAccepted> {
        self.bucket_batch_line(line, path, op)
            .await
            .map_err(|failure| match failure {
                BatchFailure::Refused(class) => op.refused(class),
                BatchFailure::Failed(error) => error,
            })
    }

    /// One batch of one line. The Hub answers `200` and `422` with the same
    /// body, `{success, processed, succeeded, failed}`, so both are read
    /// before any status mapping: a `failed` entry for `path` is the
    /// operation's refusal, returned as its class, and a body that
    /// reports failure without naming the path, or a `422` whose body cannot
    /// be read, fails closed. Any other status maps through the shared table,
    /// so a redirect is `NotFound` with the repo-id hint and the body is
    /// never re-posted: the direct client follows nothing. A `2xx` body of
    /// another shape is `Internal`. A lost answer, one that never arrives or
    /// a `2xx` whose body ends or stalls before its length, is the plain
    /// transport error (`Transient`), with no read-back and never
    /// `CommitAmbiguous`: a one-line `addFile`, `copyFile` or `deleteFile`
    /// batch is idempotent, the same line re-posted lands the same state, so
    /// a retry wrapper may replay it.
    ///
    /// Every `failed` entry the answer lists, up to
    /// [`LOGGED_FAILURES_MAX`], is logged on [`BACKEND_LOG_TARGET`] with
    /// what the Hub said of it: the entry's path as
    /// [`api::hub_text_for_log`] renders it, its `error` as
    /// [`api::hub_reason_for_log`] does, the class the `error` falls in,
    /// the answer's status and the Hub's id for the request as
    /// [`api::hub_header_for_log`] renders it. The event is
    /// `debug` for an entry naming `path` that makes the operation
    /// `InvalidArgument` or `Transient`, an outcome the caller acts on,
    /// and `warn` for an entry naming `path` that makes it `Internal` and
    /// for an entry naming any other path. The failure returned names the
    /// class and carries none of that text.
    ///
    /// An answer is accepted on `success` and on no `failed` entry for
    /// `path`; its `processed` and `succeeded` counts are not judged here.
    /// The accepted answer's `succeeded` count is returned for a caller
    /// that acts on the line being applied: a rename before it deletes the
    /// source and before it reports the source as deleted, a copy before it
    /// reports the destination as bound.
    pub(super) async fn bucket_batch_line(
        &self,
        line: String,
        path: &str,
        op: BatchOp,
    ) -> std::result::Result<BatchAccepted, BatchFailure> {
        let request = self
            .direct
            .post(api::bucket_batch_url(&self.config))
            .header(reqwest::header::CONTENT_TYPE, api::NDJSON_CONTENT_TYPE)
            .body(line);
        let response = match self.send_mutation(request, API_REQUEST_TIMEOUT).await {
            MutationSend::Answered(response) => response,
            MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error.into()),
        };
        let status = response.status().as_u16();
        // The Hub's id for the request, kept for the event a refused line
        // logs: it is what the Hub's operators look an answer up by.
        let request_id = response
            .headers()
            .get("x-request-id")
            .map(|value| api::hub_header_for_log(value.as_bytes()));
        let answer: api::BucketBatchResponse = if status == 422 {
            let headers = response.headers().clone();
            let decoded = match response.text().await {
                Ok(body) => serde_json::from_str(&body).ok(),
                Err(_) => None,
            };
            match decoded {
                Some(answer) => answer,
                None => return Err(self.map_response(status, Some(&headers)).into()),
            }
        } else {
            // The status has arrived; a body that ends or stalls before its
            // length is the answer lost on the wire, not an answer of the
            // wrong shape.
            let response = self.ensure_success(response).await?;
            let body = response.text().await.map_err(map_reqwest_error)?;
            parse_json(&body)?
        };
        // The error says only which class the refusal falls in; what the
        // Hub said of each refused line is in these events and nowhere else.
        for failure in answer.failed.iter().take(LOGGED_FAILURES_MAX) {
            // The three Hub-supplied values are recorded with `%`: a
            // formatter writes a string field as `Debug` does, which
            // doubles the backslash of an escape, `\\u{202e}`.
            macro_rules! failed_line_event {
                ($level:ident) => {
                    tracing::$level!(
                        target: BACKEND_LOG_TARGET,
                        plugin = "huggingface",
                        batch.op = op.name(),
                        batch.status = status,
                        batch.request_id = %request_id.as_deref().unwrap_or(""),
                        batch.failed = answer.failed.len(),
                        batch.failure.path = %api::hub_text_for_log(&failure.path),
                        batch.failure.class = ?failure.reason.class(),
                        batch.failure.reason = %failure.reason.for_log().as_deref().unwrap_or(""),
                        "huggingface bucket batch: the Hub listed a line as failed"
                    )
                };
            }
            // An entry for this path is `debug` when its class makes the
            // operation `InvalidArgument` or `Transient`. An entry for
            // another path is no answer to this operation's line, so it is
            // `warn` whatever its class.
            let internal = failure.path != path
                || op.refused(failure.reason.class()).code() == ErrorCode::Internal;
            if internal {
                failed_line_event!(warn);
            } else {
                failed_line_event!(debug);
            }
        }
        if let Some(failure) = answer.failed.iter().find(|failure| failure.path == path) {
            return Err(BatchFailure::Refused(failure.reason.class()));
        }
        if status == 422 || !answer.success {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face reported the Storage Bucket batch as failed without naming this \
                 path",
            )
            .into());
        }
        tracing::debug!(
            plugin = "huggingface",
            batch.processed = answer.processed,
            batch.succeeded = answer.succeeded,
            "huggingface bucket batch accepted"
        );
        Ok(BatchAccepted {
            succeeded: answer.succeeded,
        })
    }

    /// The object a batch bound at `path`, as the bucket shows it when it
    /// does ([`Self::bucket_read_back`]), with the facts the Hub adds (its
    /// timestamps, its content type). The batch is accepted by the time
    /// this runs, so the lookup cannot fail the operation: a lookup the Hub
    /// refuses, that comes back empty, or that shows other content at the
    /// path (another writer's) is logged under `op`, and the result is built
    /// from the committed facts: the xet hash as the etag, the size when one
    /// is known, and the time the batch line carried.
    pub(super) async fn bucket_written_info(
        &self,
        address: &Url,
        path: &str,
        xet_hash: &str,
        size: Option<u64>,
        mtime_ms: u64,
        op: &'static str,
    ) -> WriteResult {
        match self.bucket_read_back(address, path, xet_hash).await {
            Ok(info) => WriteResult { info },
            Err(error) => {
                tracing::debug!(
                    plugin = "huggingface",
                    op,
                    error.code = ?error.code(),
                    "huggingface bucket {op}: the post-batch lookup failed; reporting the \
                     committed facts"
                );
                WriteResult {
                    info: committed_bucket_info(address, xet_hash, size, mtime_ms),
                }
            }
        }
    }

    /// The paths-info entry for `path` when it carries `xet_hash`, as the
    /// object at `address`: the bucket showing the path bound to the content
    /// a batch line named. Every other answer is an error saying what the
    /// lookup showed instead: one the Hub refuses, one that names no entry
    /// for the path, one whose entry carries another hash (another writer's
    /// content, or what the path held before), and an entry of a type this
    /// plugin does not report.
    pub(super) async fn bucket_read_back(
        &self,
        address: &Url,
        path: &str,
        xet_hash: &str,
    ) -> Result<ObjectInfo> {
        let entries = self.bucket_paths_info(path).await?;
        match entries.into_iter().find(|entry| entry.path == path) {
            Some(entry) if entry.xet_hash.as_deref() == Some(xet_hash) => {
                parse::bucket_entry_info(address, &entry)
            }
            Some(_) => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info shows other content at the path than the batch bound",
            )),
            None => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face accepted the batch but paths-info does not show the path",
            )),
        }
    }

    /// What settles a `deleteFile` batch the Hub accepted while counting no
    /// line as succeeded: one paths-info lookup of `path`, the path the
    /// line named. The lookup's own error is returned for the caller to
    /// log and is never quoted.
    pub(super) async fn bucket_after_uncounted_delete(&self, path: &str) -> AfterUncountedDelete {
        let entries = match self.bucket_paths_info(path).await {
            Ok(entries) => entries,
            Err(error) => return AfterUncountedDelete::LookupFailed(error),
        };
        if entries.is_empty() {
            return AfterUncountedDelete::Gone;
        }
        match entries.into_iter().find(|entry| entry.path == path) {
            Some(entry) => AfterUncountedDelete::Listed(entry.xet_hash),
            None => AfterUncountedDelete::OtherPath,
        }
    }

    /// One object delete. The destination is read first: paths-info names a
    /// file, and on an empty answer the bounded tree probe `stat` uses tells
    /// a directory prefix from a missing path. A missing path is an
    /// idempotent success without a batch (the post-condition holds), a
    /// directory prefix is refused, and an `if_match` is refused before any
    /// request, since the batch judges none.
    pub(super) async fn bucket_delete(
        &self,
        target: ResolvedTarget,
        options: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "huggingface.delete",
            op = "delete",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        async move {
            let address = target.resolved_address;
            let Some(path) = race_cancel(
                cancel.as_ref(),
                self.prepare_bucket_delete(&address, options),
            )
            .await?
            else {
                return Ok(());
            };
            refuse_if_cancelled(cancel.as_ref(), "before the batch was sent")?;
            self.bucket_batch(api::bucket_delete_file_line(&path), &path, BatchOp::Delete)
                .await?;
            Ok(())
        }
        .instrument(span)
        .await
    }

    /// Everything before a delete's batch; `None` when neither a file nor a
    /// directory prefix is at the path. paths-info names files only, so its
    /// empty answer is settled by the prefix probe: a populated prefix is
    /// refused as a directory. An entry for some other path is refused rather
    /// than used, and only a `file` entry is deleted.
    async fn prepare_bucket_delete(
        &self,
        address: &Url,
        options: DeleteOptions,
    ) -> Result<Option<String>> {
        reject_pinned_for_mutation(address, "delete", PINNED_VERSION_KEYS)?;
        let path = self.mutation_path(address, "delete")?;
        self.require_mutations()?;
        if options.if_match.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "Hugging Face Storage Buckets take no delete precondition",
            ));
        }
        self.live_bearer()?;
        let entries = self.bucket_paths_info(&path).await?;
        let directory = || Error::new(ErrorCode::InvalidArgument, "delete target is a directory");
        let Some(entry) = entries.into_iter().next() else {
            // paths-info names files only: an empty answer is a directory
            // prefix or nothing at all, and the probe `stat` runs tells the
            // two apart.
            if self.bucket_prefix_exists(&path).await? {
                return Err(directory());
            }
            return Ok(None);
        };
        if entry.path != path {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info answered for a different path than the one asked",
            ));
        }
        match entry.entry_type.as_str() {
            "file" => Ok(Some(path)),
            "directory" => Err(directory()),
            _ => Err(Error::new(
                ErrorCode::Internal,
                "delete target has an entry type this plugin does not recognise",
            )),
        }
    }
}

/// The object a batch bound, from what the operation knows: the xet hash as
/// its etag (strong, as paths-info reports it) and under `hf.xet-hash`, the
/// size when one is known, the modification time the batch line carried, and
/// no version.
fn committed_bucket_info(
    address: &Url,
    xet_hash: &str,
    size: Option<u64>,
    mtime_ms: u64,
) -> ObjectInfo {
    let mut system_metadata = SystemMetadata::new();
    system_metadata.insert("hf.xet-hash".into(), xet_hash.to_string());
    ObjectInfo {
        etag_strength: EtagStrength::Strong,
        address: address.clone(),
        kind: ObjectKind::File,
        etag: Some(xet_hash.to_string()),
        version: None,
        size,
        mtime: Some(UNIX_EPOCH + Duration::from_millis(mtime_ms)),
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: Some(system_metadata),
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// The closing event of a write that fails because the Hub does not serve
/// what it bound: `warn` when a repeat was made or the object may still be
/// listed, and `debug` for the one attempt of a write that cannot be sent
/// again.
fn log_unserved_failure(repeats: u32, left: Left) {
    macro_rules! failed_event {
        ($level:ident) => {
            tracing::$level!(
                target: BACKEND_LOG_TARGET,
                plugin = "huggingface",
                served.repeats = repeats,
                served.left = ?left,
                "huggingface bucket write: failed, the Hub does not serve the content"
            )
        };
    }
    if repeats > 0 || matches!(left, Left::MaybeBound) {
        failed_event!(warn);
    } else {
        failed_event!(debug);
    }
}

/// Read at most [`CHECK_BODY_READ_MAX`] bytes of the check answer's body and
/// drop the answer. A failure to read is ignored: the status is what the
/// check judges.
async fn read_and_drop(mut response: reqwest::Response) {
    let mut read = 0usize;
    while read < CHECK_BODY_READ_MAX {
        match response.chunk().await {
            Ok(Some(chunk)) => read += chunk.len(),
            Ok(None) | Err(_) => break,
        }
    }
}

/// `time` as integer epoch milliseconds; a time before the epoch is zero.
pub(super) fn epoch_millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The refusal for a caller that cancelled before a send, naming the moment.
pub(super) fn refuse_if_cancelled(cancel: Option<&CancellationToken>, moment: &str) -> Result<()> {
    if cancel.is_some_and(|token| token.is_cancelled()) {
        return Err(Error::new(
            ErrorCode::Cancelled,
            format!("cancelled {moment}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_millis_is_integer_milliseconds_and_never_before_the_epoch() {
        assert_eq!(epoch_millis(UNIX_EPOCH), 0);
        assert_eq!(
            epoch_millis(UNIX_EPOCH + Duration::from_millis(1_500)),
            1_500
        );
        assert_eq!(epoch_millis(UNIX_EPOCH - Duration::from_secs(1)), 0);
    }

    /// A `failed` entry naming the operation's path maps by the operation
    /// and the class of its `error`: a write is the caller's argument for a
    /// path the Hub's rules refuse, retryable for content the Hub's store
    /// does not hold and fails closed otherwise, a copy is retryable for
    /// content the bucket does not hold and fails closed otherwise, a
    /// delete fails closed whatever the class, and each says which
    /// operation the Hub reported, in its own sentence.
    #[test]
    fn a_refused_batch_line_maps_by_operation_and_failure_class() {
        use api::BucketBatchFailureClass::{
            ContentNotInSource, ContentNotInStore, InvalidPath, Unclassified,
        };
        let write = BatchOp::Write.refused(InvalidPath);
        assert_eq!(write.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            write.message(),
            "Hugging Face refused the Storage Bucket write of this path as an invalid file path"
        );
        let write = BatchOp::Write.refused(ContentNotInStore);
        assert_eq!(write.code(), ErrorCode::Transient);
        assert!(write.code().retryable(), "a retry layer repeats the write");
        assert_eq!(
            write.message(),
            "Hugging Face did not find the uploaded content in its Xet store and did not bind \
             this path; repeating the write uploads it again"
        );
        for class in [Unclassified, ContentNotInSource] {
            let write = BatchOp::Write.refused(class);
            assert_eq!(write.code(), ErrorCode::Internal, "{class:?}");
            assert!(!write.code().retryable(), "{class:?}");
            assert_eq!(
                write.message(),
                "Hugging Face reported the Storage Bucket write of this path as failed"
            );
        }
        let copy = BatchOp::Copy.refused(ContentNotInSource);
        assert_eq!(copy.code(), ErrorCode::Transient);
        assert!(copy.code().retryable(), "a retry layer repeats the copy");
        assert_eq!(
            copy.message(),
            "Hugging Face did not find the content to copy in the Storage Bucket and did not \
             bind the destination; repeating the operation looks the source up again"
        );
        for class in [
            InvalidPath,
            Unclassified,
            ContentNotInStore,
            ContentNotInSource,
        ] {
            let delete = BatchOp::Delete.refused(class);
            assert_eq!(delete.code(), ErrorCode::Internal, "{class:?}");
            assert!(!delete.code().retryable(), "{class:?}");
            assert_eq!(
                delete.message(),
                "Hugging Face reported the Storage Bucket delete of this path as failed"
            );
        }
        for class in [InvalidPath, Unclassified, ContentNotInStore] {
            let copy = BatchOp::Copy.refused(class);
            assert_eq!(copy.code(), ErrorCode::Internal, "{class:?}");
            assert!(!copy.code().retryable(), "{class:?}");
            assert_eq!(
                copy.message(),
                "Hugging Face reported the Storage Bucket copy of this path as failed"
            );
        }
    }

    /// The fallback result carries the committed facts and nothing invented:
    /// the hash as a strong etag and as `hf.xet-hash`, the size and time
    /// sent, no version and no checksum. A size that is not known is
    /// reported as unknown, never as zero.
    #[test]
    fn the_committed_facts_shape_the_fallback_result() {
        let address = address::parse("hf://buckets/acme/demo/data/a.bin").unwrap();
        let unsized_info = committed_bucket_info(&address, "abc123", None, 1_500);
        assert_eq!(unsized_info.size, None);
        assert_eq!(unsized_info.etag.as_deref(), Some("abc123"));
        assert_eq!(
            unsized_info.mtime,
            Some(UNIX_EPOCH + Duration::from_millis(1_500))
        );
        let info = committed_bucket_info(&address, "abc123", Some(7), 1_500);
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(info.etag.as_deref(), Some("abc123"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_eq!(info.size, Some(7));
        assert_eq!(info.mtime, Some(UNIX_EPOCH + Duration::from_millis(1_500)));
        assert_eq!(info.version, None);
        assert_eq!(info.versioned_address, None);
        assert!(info.checksums.is_empty());
        assert_eq!(
            info.system_metadata
                .as_ref()
                .and_then(|metadata| metadata.get("hf.xet-hash"))
                .map(String::as_str),
            Some("abc123")
        );
    }

    #[test]
    fn a_cancelled_token_refuses_before_a_send() {
        assert!(refuse_if_cancelled(None, "before the upload").is_ok());
        let token = CancellationToken::new();
        assert!(refuse_if_cancelled(Some(&token), "before the upload").is_ok());
        token.cancel();
        let err = refuse_if_cancelled(Some(&token), "before the upload").unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    /// A failed repeat's error is carried whole: its code, its message
    /// after the sentence saying what the write left, its typed context
    /// and its next action. A write with no failed repeat is `Transient`
    /// with neither.
    #[test]
    fn a_failed_repeat_gives_the_unserved_error_its_code_context_and_next_action() {
        let context = ErrorContext::Auth {
            connection_id: ConnectionId("conn".into()),
            reason: Some("hf_unauthorized".into()),
            expired_at: None,
        };
        let failure = Error::new(ErrorCode::AuthRequired, "the repeat's own sentence")
            .with_context(context.clone())
            .with_next_action("sign in again");
        let error = unserved(Left::Removed, Some(failure));
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert!(
            error
                .message()
                .ends_with("; the repeat this write made failed: the repeat's own sentence"),
            "{}",
            error.message()
        );
        assert_eq!(error.context(), Some(&context));
        assert_eq!(error.next_action(), Some("sign in again"));

        let plain = unserved(Left::Removed, None);
        assert_eq!(plain.code(), ErrorCode::Transient);
        assert_eq!(plain.context(), None);
        assert_eq!(plain.next_action(), None);
    }

    /// A Xet store on the endpoint's own origin is asked with the store's
    /// token, not the Hub bearer the write-side sender puts on every
    /// request to that origin, and its answer is not read as the Hub's
    /// verdict on the bearer. The token route, the batch route and the
    /// reconstruction route are served by one listener: the token fetch and
    /// the batch carry the Hub bearer, the check carries the store's token,
    /// and the store's `401` is no verdict that bumps no refusal epoch and
    /// leaves the cached write token in place.
    #[tokio::test]
    async fn a_store_on_the_endpoints_own_origin_is_asked_with_the_stores_token() {
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};

        const TOKEN_ROUTE: &str = "/api/buckets/acme/demo/xet-write-token";
        const BATCH_ROUTE: &str = "/api/buckets/acme/demo/batch";
        const HASH: &str = "abababababababababababababababababababababababababababababababab";
        let json = |status: u16, body: serde_json::Value| ScriptedResponse {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.to_string().into_bytes(),
        };
        let responder = Responder::start(Vec::new()).expect("a loopback listener");
        let origin = responder.base_url().trim_end_matches('/').to_string();
        responder.set_routes(vec![
            Route::new(
                "GET",
                TOKEN_ROUTE,
                json(
                    200,
                    serde_json::json!({
                        "casUrl": origin,
                        "exp": epoch_millis(SystemTime::now()) / 1000 + 3600,
                        "accessToken": "cas-secret-token",
                    }),
                ),
            ),
            Route::new(
                "POST",
                BATCH_ROUTE,
                json(
                    200,
                    serde_json::json!({
                        "success": true, "processed": 1, "succeeded": 1, "failed": [],
                    }),
                ),
            ),
            Route::new(
                "GET",
                "/v1/reconstructions/",
                json(401, serde_json::json!({ "error": "unauthorized" })),
            ),
        ]);
        let config = std::collections::HashMap::from([
            (
                "repo_id".to_string(),
                ConfigValue::String("acme/demo".into()),
            ),
            (
                "repo_type".to_string(),
                ConfigValue::String("bucket".into()),
            ),
            ("endpoint".to_string(), ConfigValue::String(origin.clone())),
        ]);
        let backend = crate::__test_only_backend(
            crate::__test_only_parse_config(&config).unwrap(),
            Some(b"hf_tok".to_vec()),
        )
        .unwrap();
        let bearer = backend.live_bearer().unwrap();
        let grant = backend.cas_grant(&bearer).await.unwrap();
        assert_eq!(
            grant.cas_url, origin,
            "the store shares the endpoint's origin"
        );
        backend
            .bucket_batch(
                api::bucket_add_file_line("data/a.bin", HASH, 0),
                "data/a.bin",
                BatchOp::Write,
            )
            .await
            .unwrap();
        let epoch = backend.refusal_epoch();

        let served = backend.xet_store_holds(&grant, &bearer, HASH).await;

        assert!(matches!(served, Served::NoVerdict), "a `401` is no verdict");
        assert_eq!(
            backend.refusal_epoch(),
            epoch,
            "the store's `401` is not the Hub refusing the bearer"
        );
        backend.cas_grant(&bearer).await.unwrap();
        let captures = responder.captures();
        let sent: Vec<_> = captures
            .iter()
            .map(|capture| {
                (
                    format!("{} {}", capture.method, capture.path),
                    capture.header("authorization").unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                (format!("GET {TOKEN_ROUTE}"), "Bearer hf_tok"),
                (format!("POST {BATCH_ROUTE}"), "Bearer hf_tok"),
                (
                    format!("GET /v1/reconstructions/{HASH}"),
                    "Bearer cas-secret-token"
                ),
            ],
            "the Hub bearer on the Hub's routes, the store's token on the check, and no second \
             token fetch: the cached one is kept"
        );
    }
}
