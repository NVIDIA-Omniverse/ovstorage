// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository `write` and `delete`: every mutation is one Hub commit on the
//! connection's branch. A write is classified by `preupload`, then committed
//! as an inline regular file or, for a file the Hub classifies as `lfs`, as
//! the name of an object uploaded to the LFS store first; a delete inspects the
//! destination at the branch head first so a missing file is an idempotent
//! success without a commit. Preconditions are judged at the branch head the
//! commit then names as `parentCommit`, and a delete names that head whether
//! or not it has one. A repository write takes bytes, a local file or a
//! stream. A streamed body is read ahead a bounded prefix: one that ends
//! within it is written as its bytes are; a longer one is uploaded to the
//! Hub's Xet store as it is read and committed as an LFS file named by the
//! SHA-256 the upload computed (`repo_stream`). A regular file's inline
//! commit the Hub refuses as binary content is answered once by the LFS
//! path: the bytes in hand are uploaded and committed as an `lfsFile` line,
//! under the same precondition judged again at the branch head. A Storage
//! Bucket connection branches to the bucket path (`bucket_write`) at the
//! top of `write` and `delete`, before anything here runs.
//!
//! Each mutation runs in two phases, and a stream past its prefix in
//! three: its upload honours cancellation itself, since an hf-xet call is
//! never abandoned part-way. Everything up to the commit is cancellable and
//! changes nothing on the branch: refusals, classification, loading or
//! uploading the bytes, judging the precondition. It is replayable for
//! bytes and a local file; a stream that was pulled is consumed, and a
//! repeat needs a fresh one. The commit phase is not raced against the
//! caller's cancellation: a commit, once sent, is settled, its answer read
//! or reconciled, and its outcome reported, because a commit abandoned
//! mid-flight would be the one thing a retry turns into a duplicate.
//! Cancellation is honoured between sends. An inline commit the Hub refuses
//! as binary content applied nothing, so the LFS upload that follows it is
//! preparation again and is raced the same way.
//!
//! Once a stream has been pulled, no answer of this plugin's own to its
//! write is `Unsupported` ([`after_the_pull`]): that code says the write
//! was not performed here, and a layer that emulates copies and renames acts
//! on it. An error the stream itself yields is returned as the source gave
//! it, whatever its code.

use ovstorage_plugin::*;
use tokio::io::AsyncReadExt as _;
use tracing::Instrument;

use super::HfBackend;
use super::commit::{
    AbsentAtRearm, CommitLoop, LfsArrival, LfsNamed, Precondition, Rearm, binary_content_refused,
    commit_ambiguous, guarded_commit_ambiguous,
};
use super::lfs;
use super::repo_stream::{self, REPOSITORY_STREAM_PREFIX_BYTES, StreamUpload};
use crate::config::PINNED_VERSION_KEYS;
use crate::errors::not_found_error;
use crate::http::{API_REQUEST_TIMEOUT, MutationSend};
use crate::xet::{self, Prefix};
use crate::{api, parse};

/// Where a write's bytes are until the commit needs them.
enum Content {
    Loaded(Vec<u8>),
    OnDisk(std::path::PathBuf),
}

/// A write past its refusals, its size and leading bytes known, before the
/// Hub has classified it: bytes, a local file, or a stream that ended
/// within its read-ahead.
struct Offered {
    path: String,
    size: u64,
    sample: Vec<u8>,
    content: Content,
    precondition: Precondition,
    message: Option<String>,
}

/// A write past its refusals and its classification, before its bytes are
/// settled: what the inline and the LFS preparations both start from.
struct Staged {
    path: String,
    size: u64,
    sample: Vec<u8>,
    content: Content,
    classified: api::PreuploadFile,
    precondition: Precondition,
    message: Option<String>,
}

/// A write bound for the LFS store: what the LFS preparation starts from,
/// whether `preupload` classified the file `lfs` or the Hub refused its
/// inline commit as binary content.
struct LfsWrite {
    path: String,
    size: u64,
    /// The leading bytes `preupload` classified, which a local file is held
    /// to; not read for bytes in memory, and empty when the bytes come from a
    /// refused inline commit.
    sample: Vec<u8>,
    source: lfs::LfsSource,
    /// The content `preupload` reported at the path, for the elision.
    reported_oid: Option<String>,
    precondition: Precondition,
    summary: String,
    description: Option<String>,
}

/// The destination as a guarded write's precondition read it: the head the
/// commit will name, and the entry there.
pub(super) struct Checked {
    pub(super) head: String,
    pub(super) entry: Option<api::TreeEntry>,
}

/// What a write's commit carries for the file.
pub(super) enum Payload {
    /// A regular file: its bytes, inline in the commit.
    Inline(Vec<u8>),
    /// An LFS file: nothing but its name; the object is in the store by the
    /// time the commit is sent, by the route named here.
    Lfs(LfsArrival),
}

/// A write ready to commit: everything the commit phase needs, settled
/// before the first commit is sent.
pub(super) struct WritePlan {
    pub(super) path: String,
    pub(super) payload: Payload,
    /// What the Hub reports as the entry's etag once the commit lands: the
    /// git blob id of an inline file, the content sha256 of an LFS object.
    /// The read-back and the reconciliation recognise the write by it.
    pub(super) local_oid: String,
    pub(super) size: u64,
    pub(super) precondition: Precondition,
    /// The branch head the precondition was judged at, named as
    /// `parentCommit`; `None` for an unguarded write.
    pub(super) parent: Option<String>,
    /// The content `preupload` reported at the path; the LFS path that
    /// answers a refused inline commit reads it for its elision.
    pub(super) reported_oid: Option<String>,
    pub(super) summary: String,
    pub(super) description: Option<String>,
}

/// What the preparation phase of a write decided.
pub(super) enum Prepared {
    /// Nothing to commit: the result is already known.
    Done(Box<WriteResult>),
    Commit(WritePlan),
}

/// How a write's first preparation ended: settled, or a stream past its
/// prefix whose upload is a phase of its own.
enum Opened {
    Prepared(Prepared),
    Upload(Box<StreamUpload>),
}

/// How a write's commit phase ended.
enum WriteCommit {
    Done(Box<WriteResult>),
    /// The Hub refused the inline `file` line as binary content and
    /// committed nothing: the same bytes, bound for the LFS store.
    InlineRefused(Box<LfsWrite>),
}

/// A delete ready to commit.
struct DeletePlan {
    path: String,
    precondition: Precondition,
    /// The branch head the destination was read at, which every delete
    /// names as `parentCommit`, guarded or not: a `deletedFile` line at a
    /// path a concurrent writer has since turned into a directory would
    /// delete that tree, so the commit is pinned to the head whose entry
    /// was judged.
    parent: String,
    summary: String,
}

impl HfBackend {
    /// One file write as a single commit. Refusals come in the order that
    /// spends the least: the address pin, the address shape, the options and
    /// the connection's write gate are judged before any request, any file
    /// I/O and any pull of a streamed body; `preupload` then classifies the
    /// file before its bytes are read. A regular file is then loaded and its
    /// precondition judged at the branch head the commit names; an LFS file
    /// has its precondition judged first, then is digested and uploaded to
    /// the LFS store. Only then is the commit sent. An inline commit the Hub
    /// refuses as binary content committed nothing, and is answered once by
    /// the LFS preparation over the bytes already loaded and a second
    /// commit; a refusal no LFS upload can answer is `Unsupported`.
    ///
    /// A stream is read ahead [`REPOSITORY_STREAM_PREFIX_BYTES`] once the
    /// refusals have passed. One that ends within them is the bytes in hand
    /// and is written as those bytes are, request for request. A longer one
    /// is classified, has its destination read at the branch head and its
    /// write token taken, and is then uploaded to the Xet store as it is
    /// read; that upload is a phase of its own, not raced against `cancel`
    /// but honouring it. Its commit is one `lfsFile` line. Once the stream
    /// has been pulled no answer of the plugin's own is `Unsupported`: one
    /// the status table or the commit engine codes that way is `Internal`.
    /// A Storage Bucket takes the bucket path instead.
    pub async fn write(
        &self,
        target: ResolvedTarget,
        body: Body,
        options: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        if self.config.repo_type.is_bucket() {
            return self.bucket_write(target, body, options, cancel).await;
        }
        let span = tracing::debug_span!(
            "huggingface.write",
            op = "write",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        async move {
            let address = target.resolved_address;
            // Past the preparation a streamed body has been pulled.
            let streamed = matches!(body, Body::Stream(_));
            let settle = |error: Error| {
                if streamed {
                    after_the_pull(error)
                } else {
                    error
                }
            };
            let opened =
                race_cancel(cancel.as_ref(), self.prepare_write(&address, body, options)).await?;
            let prepared = match opened {
                Opened::Prepared(prepared) => prepared,
                // A streamed upload is its own phase: hf-xet's calls are
                // never dropped, so it honours `cancel` itself and is not
                // raced.
                Opened::Upload(staged) => {
                    self.upload_stream_write(&address, *staged, cancel.as_ref())
                        .await?
                }
            };
            let plan = match prepared {
                Prepared::Done(result) => return Ok(*result),
                Prepared::Commit(plan) => plan,
            };
            let refused = match self
                .commit_write(&address, plan, cancel.as_ref())
                .await
                .map_err(settle)?
            {
                WriteCommit::Done(result) => return Ok(*result),
                WriteCommit::InlineRefused(refused) => *refused,
            };
            tracing::debug!(
                plugin = "huggingface",
                "huggingface write: the Hub refused the inline commit as binary content; \
                 uploading the bytes through LFS"
            );
            let prepared = race_cancel(cancel.as_ref(), self.prepare_lfs_commit(&address, refused))
                .await
                .map_err(settle)?;
            let plan = match prepared {
                Prepared::Done(result) => return Ok(*result),
                Prepared::Commit(plan) => plan,
            };
            match self
                .commit_write(&address, plan, cancel.as_ref())
                .await
                .map_err(settle)?
            {
                WriteCommit::Done(result) => Ok(*result),
                WriteCommit::InlineRefused(_) => Err(settle(binary_content_refused("write"))),
            }
        }
        .instrument(span)
        .await
    }

    /// Everything before the commit or, for a stream that outran its
    /// read-ahead, before the upload: refusals, the read-ahead of a stream,
    /// classification, the bytes, the precondition at the branch head, and
    /// the no-op elision. The refusals precede the first pull of a stream.
    /// An error the read-ahead answers is the stream's own, or its reader's
    /// death, and is returned as it is; every answer of the plugin's own
    /// that follows a pull goes through [`after_the_pull`].
    async fn prepare_write(
        &self,
        address: &Url,
        body: Body,
        options: WriteOptions,
    ) -> Result<Opened> {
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
        self.require_mutations()?;
        let precondition = match &options.if_dest {
            IfDestExists::Overwrite => Precondition::None,
            IfDestExists::Fail => Precondition::Absent,
            IfDestExists::MatchEtag(etag) => Precondition::Etag(validator(etag, "if_dest")?),
        };
        let streamed = matches!(body, Body::Stream(_));
        let (size, sample, content) = match body {
            // A stream is read ahead a bounded prefix, on the blocking pool:
            // one that ends within it is a file whose bytes are in hand and
            // is written as those bytes are; a longer one is uploaded as it
            // is read.
            Body::Stream(stream) => {
                match xet::pull_prefix(stream, REPOSITORY_STREAM_PREFIX_BYTES).await? {
                    Prefix::Whole(chunks) => {
                        let bytes = repo_stream::whole_content(chunks);
                        let sample = bytes[..bytes.len().min(api::PREUPLOAD_SAMPLE_BYTES)].to_vec();
                        (bytes.len() as u64, sample, Content::Loaded(bytes))
                    }
                    Prefix::Outran(pulled) => {
                        return self
                            .prepare_stream_write(
                                path,
                                precondition,
                                options.message,
                                options.size_hint,
                                pulled,
                            )
                            .await
                            .map(|staged| Opened::Upload(Box::new(staged)))
                            .map_err(after_the_pull);
                    }
                }
            }
            Body::Bytes(bytes) => {
                let sample = bytes[..bytes.len().min(api::PREUPLOAD_SAMPLE_BYTES)].to_vec();
                (bytes.len() as u64, sample, Content::Loaded(bytes))
            }
            Body::LocalFile(file) => {
                let (size, sample) = sample_local_file(&file).await?;
                (size, sample, Content::OnDisk(file))
            }
        };
        let prepared = self
            .prepare_sized(
                address,
                Offered {
                    path,
                    size,
                    sample,
                    content,
                    precondition,
                    message: options.message,
                },
            )
            .await;
        // A stream has been pulled at this point.
        let prepared = if streamed {
            prepared.map_err(after_the_pull)
        } else {
            prepared
        };
        prepared.map(Opened::Prepared)
    }

    /// The preparation of a write whose size and leading bytes are known:
    /// `preupload` classifies it, an ignored path is refused, and the bytes
    /// go the way the Hub classified them. Bytes, a local file and a stream
    /// that ended within its read-ahead all run these statements, so such a
    /// stream sends what a write of the same bytes sends.
    async fn prepare_sized(&self, address: &Url, offered: Offered) -> Result<Prepared> {
        let Offered {
            path,
            size,
            sample,
            content,
            precondition,
            message,
        } = offered;
        let revision = self.config.revision.as_str();
        let classified = self.preupload(revision, &path, size, &sample).await?;
        refuse_ignored(&classified)?;
        // An empty file is inline, its upload mode never read; anything else
        // goes the way the Hub classified it.
        let lfs = size > 0 && classed_as_lfs(&classified)?;
        let staged = Staged {
            path,
            size,
            sample,
            content,
            classified,
            precondition,
            message,
        };
        if lfs {
            self.prepare_lfs_write(address, staged).await
        } else {
            self.prepare_inline_write(address, staged).await
        }
    }

    /// The inline preparation: the bytes are loaded, their git blob id is
    /// the identity, the precondition is judged at the branch head, and a
    /// path already holding the bytes is elided.
    async fn prepare_inline_write(&self, address: &Url, staged: Staged) -> Result<Prepared> {
        let Staged {
            path,
            size,
            sample,
            content,
            classified,
            precondition,
            message,
        } = staged;
        let revision = self.config.revision.as_str();
        let content = match content {
            Content::Loaded(bytes) => bytes,
            Content::OnDisk(file) => {
                // The classification was asked for the sampled bytes; the
                // bytes committed must be the same file, size and leading
                // bytes alike, or the Hub classified something else.
                let bytes = tokio::fs::read(&file).await.map_err(local_file_error)?;
                if !content_matches_sample(&bytes, size, &sample) {
                    return Err(Error::new(
                        ErrorCode::ObjectModified,
                        "the local file changed while it was being written",
                    ));
                }
                bytes
            }
        };
        let local_oid = api::git_blob_oid(&content);
        let (parent, checked) = self.guard_at_head(revision, &path, &precondition).await?;
        if let Some(done) = self
            .already_committed(
                address,
                revision,
                &path,
                checked,
                classified.oid.as_deref(),
                &local_oid,
            )
            .await?
        {
            return Ok(Prepared::Done(Box::new(done)));
        }
        let (summary, description) =
            api::commit_message(message.as_deref(), &format!("Upload {path} with ovstorage"));
        Ok(Prepared::Commit(WritePlan {
            path,
            payload: Payload::Inline(content),
            local_oid,
            size,
            precondition,
            parent,
            reported_oid: classified.oid,
            summary,
            description,
        }))
    }

    /// The LFS preparation of a file `preupload` classified `lfs`: its bytes
    /// where the caller left them, and the commit message it asked for.
    async fn prepare_lfs_write(&self, address: &Url, staged: Staged) -> Result<Prepared> {
        let Staged {
            path,
            size,
            sample,
            content,
            classified,
            precondition,
            message,
        } = staged;
        let source = match content {
            Content::Loaded(bytes) => lfs::LfsSource::Inline(bytes::Bytes::from(bytes)),
            Content::OnDisk(file) => lfs::LfsSource::OnDisk(file),
        };
        let (summary, description) =
            api::commit_message(message.as_deref(), &format!("Upload {path} with ovstorage"));
        self.prepare_lfs_commit(
            address,
            LfsWrite {
                path,
                size,
                sample,
                source,
                reported_oid: classified.oid,
                precondition,
                summary,
                description,
            },
        )
        .await
    }

    /// The LFS preparation, ordered so a refused precondition costs no pass
    /// over the bytes and an object already at the path costs no upload: the
    /// precondition at the branch head first, then the digest pass, then the
    /// elision, then the upload. The plan names the object by its sha256,
    /// which is the etag the Hub reports for an LFS entry.
    async fn prepare_lfs_commit(&self, address: &Url, write: LfsWrite) -> Result<Prepared> {
        let LfsWrite {
            path,
            size,
            sample,
            source,
            reported_oid,
            precondition,
            summary,
            description,
        } = write;
        let revision = self.config.revision.as_str();
        let (parent, checked) = self.guard_at_head(revision, &path, &precondition).await?;
        let digest = lfs::digest(source, size, &sample).await?;
        if let Some(done) = self
            .already_committed(
                address,
                revision,
                &path,
                checked,
                reported_oid.as_deref(),
                &digest.sha256,
            )
            .await?
        {
            return Ok(Prepared::Done(Box::new(done)));
        }
        let arrival = self.upload_lfs(&digest, revision).await?;
        Ok(Prepared::Commit(WritePlan {
            path,
            payload: Payload::Lfs(arrival),
            local_oid: digest.sha256,
            size,
            precondition,
            parent,
            reported_oid,
            summary,
            description,
        }))
    }

    /// The guarded precondition, judged at the head the commit will name, so
    /// a commit that lands has applied on exactly the state that was
    /// checked. Answers that head as the `parentCommit`, and the entry read
    /// there for the elision to reuse; an unguarded write reads nothing.
    pub(super) async fn guard_at_head(
        &self,
        revision: &str,
        path: &str,
        precondition: &Precondition,
    ) -> Result<(Option<String>, Option<Checked>)> {
        if !precondition.guards() {
            return Ok((None, None));
        }
        let head = self.head_sha(revision).await?;
        let entry = self.destination(&head, path).await?;
        self.check_precondition(entry.as_ref(), precondition, "write")?;
        Ok((Some(head.clone()), Some(Checked { head, entry })))
    }

    /// The byte-identical elision: when `preupload` reports `local_oid` at
    /// the path already, the entry is read at a head of record and the write
    /// is done without a commit if the entry still carries that id, as the
    /// Hub's own client answers. Reading at a head of record means a change
    /// that landed after `preupload` answered falls through to a real
    /// commit; a guarded write reuses the read its precondition made.
    pub(super) async fn already_committed(
        &self,
        address: &Url,
        revision: &str,
        path: &str,
        checked: Option<Checked>,
        reported_oid: Option<&str>,
        local_oid: &str,
    ) -> Result<Option<WriteResult>> {
        if reported_oid != Some(local_oid) {
            return Ok(None);
        }
        let Checked { head, entry } = match checked {
            Some(checked) => checked,
            None => {
                let head = self.head_sha(revision).await?;
                let entry = self.destination(&head, path).await?;
                Checked { head, entry }
            }
        };
        match entry {
            Some(entry) if parse::entry_etag(&entry).as_deref() == Some(local_oid) => {
                Ok(Some(entry_result(address, head, &entry)?))
            }
            _ => Ok(None),
        }
    }

    /// The commit phase of a write: the shared loop with the `file` or
    /// `lfsFile` line, then the read-back or the reconciliation. The loop's
    /// builder only spells the body, so a re-arm never repeats an upload. A
    /// `file` line the Hub refuses as binary content hands its bytes back
    /// for the LFS path; a refusal of any other line, or of an empty file,
    /// has no LFS upload to stand in for it and is `Unsupported`.
    async fn commit_write(
        &self,
        address: &Url,
        plan: WritePlan,
        cancel: Option<&CancellationToken>,
    ) -> Result<WriteCommit> {
        let revision = self.config.revision.as_str();
        let outcome = self
            .commit_with_rearm(
                Rearm {
                    op: "write",
                    revision,
                    path: &plan.path,
                    precondition: &plan.precondition,
                    parent: plan.parent.clone(),
                    absent: AbsentAtRearm::Judge,
                    lfs: match plan.payload {
                        Payload::Inline(_) => None,
                        Payload::Lfs(arrival) => Some(LfsNamed {
                            oid: &plan.local_oid,
                            size: plan.size,
                            arrival,
                        }),
                    },
                    cancel,
                },
                |parent| {
                    let commit =
                        api::NdjsonCommit::new(&plan.summary, plan.description.as_deref(), parent);
                    match &plan.payload {
                        Payload::Inline(content) => commit.file(&plan.path, content),
                        Payload::Lfs(_) => commit.lfs_file(&plan.path, &plan.local_oid, plan.size),
                    }
                    .into_body()
                },
            )
            .await?;
        match outcome {
            CommitLoop::Committed(response) => Ok(WriteCommit::Done(Box::new(
                self.committed_info(address, &response.commit_oid, &plan)
                    .await,
            ))),
            CommitLoop::EntryMissing => {
                Err(not_found_error(self.is_anonymous(), Some("EntryNotFound")))
            }
            CommitLoop::Lost(lost) => self
                .reconcile_write(
                    address,
                    revision,
                    &plan.path,
                    &plan.local_oid,
                    &plan.precondition,
                    lost,
                )
                .await
                .map(|result| WriteCommit::Done(Box::new(result))),
            CommitLoop::InlineRefused => match plan.payload {
                Payload::Inline(content) if plan.size > 0 => {
                    Ok(WriteCommit::InlineRefused(Box::new(LfsWrite {
                        path: plan.path,
                        size: plan.size,
                        sample: Vec::new(),
                        source: lfs::LfsSource::Inline(bytes::Bytes::from(content)),
                        reported_oid: plan.reported_oid,
                        precondition: plan.precondition,
                        summary: plan.summary,
                        description: plan.description,
                    })))
                }
                _ => Err(binary_content_refused("write")),
            },
            // A write judges an absent destination against its precondition
            // rather than stopping, so the loop never answers this.
            CommitLoop::Gone => Err(Error::new(
                ErrorCode::Internal,
                "huggingface write loop stopped on an absent destination",
            )),
        }
    }

    /// One file delete as a single commit. The branch head is read first and
    /// the destination at it: a missing file is an idempotent success
    /// without a commit (under `if_match` too, since the post-condition
    /// already holds), a directory is refused, and an `if_match` is judged
    /// there. The commit names that head as `parentCommit`, guarded or not.
    /// A Storage Bucket takes the bucket path instead.
    pub async fn delete(
        &self,
        target: ResolvedTarget,
        options: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if self.config.repo_type.is_bucket() {
            return self.bucket_delete(target, options, cancel).await;
        }
        let span = tracing::debug_span!(
            "huggingface.delete",
            op = "delete",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        async move {
            let address = target.resolved_address;
            let Some(plan) =
                race_cancel(cancel.as_ref(), self.prepare_delete(&address, options)).await?
            else {
                return Ok(());
            };
            self.commit_delete(plan, cancel.as_ref()).await
        }
        .instrument(span)
        .await
    }

    /// Everything before a delete's commit, judged at the branch head the
    /// commit then names; `None` when the destination is already absent and
    /// nothing needs committing. The head is read for every delete, guarded
    /// or not: a `deletedFile` line at a path a concurrent writer has since
    /// turned into a directory would delete that tree, and naming the head
    /// makes that race a `412` whose re-arm judges the entry's kind again.
    async fn prepare_delete(
        &self,
        address: &Url,
        options: DeleteOptions,
    ) -> Result<Option<DeletePlan>> {
        reject_pinned_for_mutation(address, "delete", PINNED_VERSION_KEYS)?;
        let path = self.mutation_path(address, "delete")?;
        self.require_mutations()?;
        let revision = self.config.revision.as_str();
        let precondition = match options.if_match.as_deref() {
            Some(etag) => Precondition::Etag(validator(etag, "if_match")?),
            None => Precondition::None,
        };
        let head = self.head_sha(revision).await?;
        let entry = self.destination(&head, &path).await?;
        if entry.is_none() {
            return Ok(None);
        }
        self.check_precondition(entry.as_ref(), &precondition, "delete")?;
        let (summary, _) = api::commit_message(None, &format!("Delete {path} with ovstorage"));
        Ok(Some(DeletePlan {
            path,
            precondition,
            parent: head,
            summary,
        }))
    }

    /// The commit phase of a delete: the shared loop with the `deletedFile`
    /// line, naming the head the delete judged; a destination found gone at
    /// a re-arm is the post-condition, a directory found there is refused.
    async fn commit_delete(
        &self,
        plan: DeletePlan,
        cancel: Option<&CancellationToken>,
    ) -> Result<()> {
        let revision = self.config.revision.as_str();
        let outcome = self
            .commit_with_rearm(
                Rearm {
                    op: "delete",
                    revision,
                    path: &plan.path,
                    precondition: &plan.precondition,
                    parent: Some(plan.parent.clone()),
                    absent: AbsentAtRearm::Done,
                    lfs: None,
                    cancel,
                },
                |parent| {
                    api::NdjsonCommit::new(&plan.summary, None, parent)
                        .deleted_file(&plan.path)
                        .into_body()
                },
            )
            .await?;
        match outcome {
            CommitLoop::Committed(_) | CommitLoop::EntryMissing | CommitLoop::Gone => Ok(()),
            CommitLoop::Lost(lost) => self.reconcile_delete(revision, &plan.path, lost).await,
            // A delete carries no content for the Hub to judge.
            CommitLoop::InlineRefused => Err(binary_content_refused("delete")),
        }
    }

    /// The repo-relative file path a mutation names, or the refusal for an
    /// address that names the repository root or a directory. The same rule
    /// serves a Storage Bucket, whose address parser refuses every modifier.
    pub(super) fn mutation_path(&self, address: &Url, op: &str) -> Result<String> {
        let entry_ref = self.config.parse_hf_address(address)?;
        if entry_ref.path.is_empty() || entry_ref.path.ends_with('/') {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{op} target is a directory"),
            ));
        }
        Ok(entry_ref.path)
    }

    /// The connection-level write gate, from configuration alone: the one
    /// predicate `capabilities_for` lowered the advertised set on, answered
    /// `Unsupported` before any request.
    pub(super) fn require_mutations(&self) -> Result<()> {
        match self.config.mutation_refusal() {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// Ask the Hub how it would take `path`: a regular blob or an LFS object,
    /// and whether its ignore rules exclude the path. Idempotent, so a lost
    /// answer is the plain transport error it looks like. A copy and a
    /// rename ask it for their destination's ignore classification alone.
    pub(super) async fn preupload(
        &self,
        revision: &str,
        path: &str,
        size: u64,
        sample: &[u8],
    ) -> Result<api::PreuploadFile> {
        let request = self
            .direct
            .post(api::preupload_url(&self.config, revision))
            .json(&api::preupload_body(path, size, sample));
        let response = match self.send_mutation(request, API_REQUEST_TIMEOUT).await {
            MutationSend::Answered(response) => response,
            MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error),
        };
        let classified: api::PreuploadResponse = self.decode_json(response).await?;
        classified
            .files
            .into_iter()
            .find(|file| file.path == path)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "Hugging Face preupload answer names no classification for the path",
                )
            })
    }

    /// The written object as the commit left it: the entry at `commit_oid`
    /// with the Hub's last-commit facts, so the result carries the `mtime`
    /// and `hf.last-commit.*` metadata of that entry, with the commit as
    /// its `version`. The commit has landed by the time
    /// this runs, so the read-back cannot fail the write: a lookup the Hub
    /// refuses or that comes back empty is logged, and the result is built
    /// from what the plugin already knows about the file it committed (its
    /// identity, its size, its commit), shaped as the entry's own facts would
    /// be: a regular file's blob id is its `hf.oid`, an LFS object's sha256
    /// is its checksum. Surfacing the lookup's error would hand a retry
    /// wrapper a retryable code for a write that succeeded.
    async fn committed_info(
        &self,
        address: &Url,
        commit_oid: &str,
        plan: &WritePlan,
    ) -> WriteResult {
        let read_back = match self.committed_entry(commit_oid, &plan.path).await {
            Ok(Some(entry)) => entry_result(address, commit_oid.to_string(), &entry),
            Ok(None) => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face commit landed but the entry is not visible at that commit",
            )),
            Err(error) => Err(error),
        };
        match read_back {
            Ok(result) => result,
            Err(error) => {
                tracing::debug!(
                    plugin = "huggingface",
                    error.code = ?error.code(),
                    "huggingface write: the post-commit lookup failed; reporting the committed \
                     facts"
                );
                committed_facts(
                    address,
                    commit_oid,
                    &plan.local_oid,
                    plan.size,
                    matches!(plan.payload, Payload::Lfs(_)),
                )
            }
        }
    }

    /// A write whose commit answer was lost. An unguarded write reads the
    /// branch head once and is a success only if the head shows the
    /// committed content at the path, by the identity the plan named: its
    /// post-condition is that content, whichever commit put it there. A
    /// guarded write is not credited by content: a competing writer of the
    /// same bytes under the same precondition leaves the head identical
    /// whether this commit or theirs applied, and the loser's `412` is
    /// exactly the answer that was lost, so its fate is reported unknown
    /// without a read.
    async fn reconcile_write(
        &self,
        address: &Url,
        revision: &str,
        path: &str,
        local_oid: &str,
        precondition: &Precondition,
        lost: Error,
    ) -> Result<WriteResult> {
        if precondition.guards() {
            return Err(guarded_commit_ambiguous("write", path, &lost));
        }
        let landed = async {
            let head = self.head_sha(revision).await?;
            let entry = self.destination(&head, path).await?;
            Ok::<_, Error>(
                entry
                    .filter(|entry| parse::entry_etag(entry).as_deref() == Some(local_oid))
                    .map(|entry| (head, entry)),
            )
        }
        .await;
        match landed {
            Ok(Some((head, entry))) => entry_result(address, head, &entry),
            Ok(None) | Err(_) => Err(commit_ambiguous("write", path, &lost)),
        }
    }

    /// A delete whose commit answer was lost: a success only if the branch
    /// head no longer has the path.
    async fn reconcile_delete(&self, revision: &str, path: &str, lost: Error) -> Result<()> {
        let landed = async {
            let head = self.head_sha(revision).await?;
            Ok::<_, Error>(self.destination(&head, path).await?.is_none())
        }
        .await;
        match landed {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(commit_ambiguous("delete", path, &lost)),
        }
    }
}

/// The write result for `entry` as the commit `version` left it: the entry's
/// own facts, versioned by that commit, never pinned (a write names the
/// branch, not a commit). An entry read without commit facts yields no
/// `mtime` and no `hf.last-commit.*`.
pub(super) fn entry_result(
    address: &Url,
    version: String,
    entry: &api::TreeEntry,
) -> Result<WriteResult> {
    let mut info = parse::entry_info(address, entry)?;
    info.version = Some(version);
    info.versioned_address = None;
    Ok(WriteResult { info })
}

/// The result for a file a commit placed, from what the plugin holds about
/// it: `identity` as its etag, `size`, and `commit_oid` as its version,
/// shaped as the entry's own facts would be. A regular file's identity is
/// its git blob id, reported as `hf.oid`; an LFS file's is its content
/// sha256, reported as the checksum, since an LFS entry's `oid` is its
/// pointer blob, which this plugin never sees. No `mtime` and no
/// `hf.last-commit.*`: those are the Hub's to state.
pub(super) fn committed_facts(
    address: &Url,
    commit_oid: &str,
    identity: &str,
    size: u64,
    lfs: bool,
) -> WriteResult {
    let mut checksums = ChecksumSet::new();
    let mut system_metadata = SystemMetadata::new();
    if lfs {
        if let Some(sha256) = parse::decode_hex_sha256(identity) {
            checksums.insert(ChecksumAlgorithm::sha256(), sha256);
        }
    } else {
        system_metadata.insert("hf.oid".into(), identity.to_string());
    }
    WriteResult {
        info: ObjectInfo {
            etag_strength: EtagStrength::Strong,
            address: address.clone(),
            kind: ObjectKind::File,
            etag: Some(identity.to_string()),
            version: Some(commit_oid.to_string()),
            size: Some(size),
            mtime: None,
            checksums,
            effective_permissions: None,
            system_metadata: (!system_metadata.is_empty()).then_some(system_metadata),
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        },
    }
}

/// The refusal for a path the repository's ignore rules exclude, or for an
/// answer that does not say. The Hub's own client leaves an ignored path
/// out of its commit, so the write refuses one and does not create a file
/// that client would never create. The classification is required: an
/// answer without it is not read as permission.
pub(super) fn refuse_ignored(classified: &api::PreuploadFile) -> Result<()> {
    match classified.should_ignore {
        Some(false) => Ok(()),
        Some(true) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "the repository's ignore rules exclude this path",
        )),
        None => Err(Error::new(
            ErrorCode::Internal,
            "Hugging Face preupload answered without an ignore classification",
        )),
    }
}

/// Whether the Hub classes the path as LFS; an answer that is neither
/// `regular` nor `lfs` is refused.
pub(super) fn classed_as_lfs(classified: &api::PreuploadFile) -> Result<bool> {
    match classified.upload_mode.as_deref() {
        Some("regular") => Ok(false),
        Some("lfs") => Ok(true),
        _ => Err(Error::new(
            ErrorCode::Internal,
            "Hugging Face preupload answered an unrecognised upload mode",
        )),
    }
}

/// An answer of the plugin's own to a streamed write whose stream has been
/// pulled. `Unsupported` says the write was not performed here, and a layer
/// that emulates copies and renames acts on it, so the plugin does not say
/// it once it has read the source: an answer the status table or the commit
/// engine codes that way is `Internal`, carrying its sentence and its next
/// action; every other answer is returned as it is. Never applied to an
/// error the stream itself yielded, which is the source's statement and
/// passes with the code the source gave it.
pub(super) fn after_the_pull(error: Error) -> Error {
    if error.code() != ErrorCode::Unsupported {
        return error;
    }
    let recoded = Error::new(
        ErrorCode::Internal,
        format!(
            "Hugging Face answered a streamed write, after its stream was read, with a refusal \
             this plugin does not expect there ({})",
            error.message()
        ),
    );
    match error.next_action() {
        Some(next_action) => recoded.with_next_action(next_action),
        None => recoded,
    }
}

/// The etag a mutation's precondition names, or the refusal for an empty
/// one: an empty string is no validator a caller can have copied from an
/// answer, and reading it as "any content" would pass on a present path and
/// fail on an absent one.
pub(super) fn validator(etag: &str, option: &str) -> Result<String> {
    if etag.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{option} names an empty etag; supply the etag a stat or write returned"),
        ));
    }
    Ok(etag.to_string())
}

/// Whether `content` is the file `preupload` classified: the same size and
/// the same leading bytes as the sample the Hub judged.
fn content_matches_sample(content: &[u8], size: u64, sample: &[u8]) -> bool {
    content.len() as u64 == size
        && content.len() >= sample.len()
        && content[..sample.len()] == *sample
}

/// The size and leading bytes of a local file, read ahead of `preupload`
/// without loading the rest.
async fn sample_local_file(file: &std::path::Path) -> Result<(u64, Vec<u8>)> {
    let mut handle = tokio::fs::File::open(file)
        .await
        .map_err(local_file_error)?;
    let size = handle.metadata().await.map_err(local_file_error)?.len();
    let want = usize::try_from(size.min(api::PREUPLOAD_SAMPLE_BYTES as u64)).unwrap_or(0);
    let mut sample = vec![0u8; want];
    handle
        .read_exact(&mut sample)
        .await
        .map_err(local_file_error)?;
    Ok((size, sample))
}

/// A local file the write could not read: the caller's argument is at
/// fault, never the Hub.
pub(crate) fn local_file_error(error: std::io::Error) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "the local file for the write cannot be read ({:?})",
            error.kind()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes committed must be the bytes classified: a changed length
    /// and a same-length change inside the sampled prefix are both caught; a
    /// change past the sample is invisible to the classification and passes.
    #[test]
    fn content_matches_sample_catches_a_changed_prefix_and_a_changed_length() {
        let sample = b"head".to_vec();
        assert!(content_matches_sample(b"head and tail", 13, &sample));
        assert!(!content_matches_sample(b"HEAD and tail", 13, &sample));
        assert!(!content_matches_sample(b"head and tai", 13, &sample));
        assert!(!content_matches_sample(b"he", 2, &sample));
        assert!(content_matches_sample(b"", 0, &[]));
    }

    fn classified(upload_mode: Option<&str>, should_ignore: Option<bool>) -> api::PreuploadFile {
        api::PreuploadFile {
            path: "data/a.bin".into(),
            upload_mode: upload_mode.map(str::to_string),
            should_ignore,
            oid: None,
        }
    }

    /// A path the ignore rules exclude is the caller's argument; an answer
    /// that does not say is not read as permission; only an explicit "not
    /// ignored" passes.
    #[test]
    fn an_ignored_or_unclassified_path_is_refused() {
        assert!(refuse_ignored(&classified(Some("lfs"), Some(false))).is_ok());
        let ignored = refuse_ignored(&classified(Some("lfs"), Some(true))).unwrap_err();
        assert_eq!(ignored.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            ignored.message(),
            "the repository's ignore rules exclude this path"
        );
        let unsaid = refuse_ignored(&classified(Some("lfs"), None)).unwrap_err();
        assert_eq!(unsaid.code(), ErrorCode::Internal);
        assert_eq!(
            unsaid.message(),
            "Hugging Face preupload answered without an ignore classification"
        );
    }

    /// `regular` and `lfs` are the two upload modes; any other value, and
    /// none, is refused.
    #[test]
    fn only_regular_and_lfs_are_upload_modes() {
        assert!(!classed_as_lfs(&classified(Some("regular"), Some(false))).unwrap());
        assert!(classed_as_lfs(&classified(Some("lfs"), Some(false))).unwrap());
        for mode in [None, Some(""), Some("LFS"), Some("xet")] {
            let error = classed_as_lfs(&classified(mode, Some(false))).unwrap_err();
            assert_eq!(error.code(), ErrorCode::Internal, "{mode:?}");
            assert_eq!(
                error.message(),
                "Hugging Face preupload answered an unrecognised upload mode",
                "{mode:?}"
            );
        }
    }

    /// An `Unsupported` of the plugin's own becomes `Internal` once a stream
    /// was pulled: the new sentence wraps the original one and the next
    /// action is kept. An answer of any other code is returned as the same
    /// error.
    #[test]
    fn after_the_pull_recodes_unsupported_and_nothing_else() {
        let too_large = crate::map_status(413, None, false);
        assert_eq!(too_large.code(), ErrorCode::Unsupported);
        let recoded = after_the_pull(too_large.clone());
        assert_eq!(recoded.code(), ErrorCode::Internal);
        assert_eq!(
            recoded.message(),
            format!(
                "Hugging Face answered a streamed write, after its stream was read, with a \
                 refusal this plugin does not expect there ({})",
                too_large.message()
            )
        );
        assert_eq!(recoded.next_action(), None);

        let binary = binary_content_refused("write");
        let recoded = after_the_pull(binary.clone());
        assert_eq!(recoded.code(), ErrorCode::Internal);
        assert!(recoded.message().contains(binary.message()));
        assert_eq!(recoded.next_action(), binary.next_action());

        for error in [
            Error::new(ErrorCode::Cancelled, "cancelled by host"),
            Error::new(ErrorCode::AlreadyExists, "exists").with_next_action("pick another path"),
            Error::new(ErrorCode::PreconditionFailed, "changed").with_context(
                ErrorContext::Identity {
                    new_etag: Some("etag".into()),
                },
            ),
            Error::new(ErrorCode::Internal, "internal"),
            Error::new(ErrorCode::InvalidArgument, "malformed"),
            crate::map_status(403, None, false),
            crate::map_status(404, None, false),
            crate::map_status(409, None, false),
        ] {
            assert_eq!(after_the_pull(error.clone()), error);
        }
    }
}
