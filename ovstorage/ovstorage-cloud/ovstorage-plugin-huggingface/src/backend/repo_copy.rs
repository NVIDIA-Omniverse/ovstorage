// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository `copy` and `rename` within one connection: each is one Hub
//! commit on the connection's branch, and no byte of the object passes
//! through the plugin.
//!
//! A rename is a `file` line carrying the destination as `path` and the
//! source as `oldPath`, with no content; the Hub moves a regular file and an
//! LFS file alike. When a file is at the destination, a `deletedFile` line
//! for it precedes the rename line in the same commit: the Hub applies a
//! commit's lines in order and refuses a rename line onto an existing file.
//!
//! A copy is native for an LFS source: one `lfsFile` line naming the
//! destination path and the source object's sha256 and size. The object is in
//! the repository's LFS store already, so there is no batch call and no
//! upload, and the line replaces a file at the destination without a
//! `deletedFile` line. A regular source is declined with `Unsupported` after
//! the head read and the source lookup, both reads: a commit can place a
//! regular file at a second path only by carrying its bytes, which a host
//! layer that emulates copies does through `read` and `write`. A copy whose
//! destination already holds the object commits nothing. A copy source may
//! carry a revision pin, and is then read at that revision: an LFS object is
//! named by its sha256, whichever revision's entry supplied it.
//!
//! Both operations judge everything at one branch head and name that head as
//! `parentCommit` on every commit, whatever the options. The judgement reads
//! the head, the source, then the destination together with every directory
//! path above it in one paths-info call, then asks `preupload` whether the
//! repository's ignore rules exclude the destination, the refusal a `write`
//! to that path answers. Naming the head is what makes the judgement hold:
//! the Hub checks a commit against the parent it names and answers `412`,
//! applying nothing, when the branch has moved past that parent. The Hub
//! itself guards neither line. A rename line whose destination is a
//! directory replaces the directory's whole tree with the file, and an
//! `lfsFile` line replaces a file at its path. So a rename line is sent only
//! for a destination judged absent, or a file the same commit deletes first,
//! and an `lfsFile` line only for a destination judged absent, or a file the
//! caller's `if_dest` lets it replace.
//!
//! Refusals come in the order that spends the least: the address pins, the
//! address shapes, the same object at both ends and the options before any
//! request; then the source, so a missing source is `NotFound` whatever the
//! destination holds; then the destination; the ignore classification last.
//! `IfDestExists::Fail` is judged before the destination's kind, so a
//! destination that exists is `AlreadyExists` whether it is a file or a
//! directory.
//!
//! The commit loop is bounded like a write's. A `412` runs the whole
//! judgement again at the new head and rebuilds the commit's lines from it;
//! the bound reports `Conflict`. A `409` in the Hub's occupied-path words and
//! a `404` naming `EntryNotFound` applied nothing: the head is read once, a
//! moved head is judged again like a `412`, and an unmoved one is reported,
//! never answered with a second commit. Preparation is raced against the
//! caller's cancellation; a commit in flight is settled, and cancellation is
//! honoured before each send.
//!
//! Two rules hold once a commit was sent. A commit the Hub refused, and one
//! whose fate is unknown, is never answered `Unsupported`: a host layer that
//! emulates copies and renames reads that code as "not performed here" and
//! would turn a rename the Hub refused into a copy and a delete. And no
//! answer is a retryable code while the commit's fate is unknown: a commit
//! answered `408` or `5xx`, or not answered, is a lost answer, settled
//! against the branch head for an operation without a precondition and
//! reported `CommitAmbiguous` otherwise, because a replayed rename that
//! landed would report its own source as missing.
//!
//! `Unsupported` has one meaning here, the decline of a copy whose source is
//! a regular file, and a rename answers it on no path. A lookup the Hub
//! answers with a status the status table reads as `Unsupported` is reported
//! as `Internal`, at the first judgement and at every later one. The decline
//! follows a commit in one case: the commit applied nothing (a `412`, or a
//! `409` or `404` on a moved head) and the judgement at the new head finds
//! the source replaced by a regular file. Emulating that copy is then
//! correct, since no commit of this operation changed the branch.

use std::collections::HashSet;

use ovstorage_plugin::*;
use tracing::Instrument;

use super::HfBackend;
use super::bucket_copy::Transfer;
use super::commit::{
    CommitSend, LfsArrival, LfsNamed, MAX_PARENT_COMMIT_ATTEMPTS, Precondition, branch_busy,
    log_lfs_object_missing, refuse_if_cancelled,
};
use super::write::{committed_facts, entry_result, validator};
use crate::config::PINNED_VERSION_KEYS;
use crate::errors::not_found_error;
use crate::{api, parse};

/// A copy or rename past the refusals that need no request.
struct TransferRequest {
    transfer: Transfer,
    source_path: String,
    /// The revision a pinned copy source is read at; `None` reads the source
    /// at the judged head. A rename source is never pinned.
    source_pin: Option<String>,
    dest_path: String,
    if_source: Option<String>,
    if_dest: Precondition,
    summary: String,
    description: Option<String>,
}

impl TransferRequest {
    fn op(&self) -> &'static str {
        self.transfer.name()
    }

    /// Whether a lost commit answer is reported without a read: a copy under
    /// `Fail` or `MatchEtag`, a rename under those or under `if_source`.
    /// Every transfer commit names its head; this is about the precondition,
    /// under which a head showing the outcome is equally the work of a
    /// concurrent operation with the same outcome. A copy's `if_source` does
    /// not count: its line names the content that was compared, so the
    /// destination carrying that content is the copy's post-condition
    /// whichever commit put it there.
    fn guarded(&self) -> bool {
        self.if_dest.guards()
            || (matches!(self.transfer, Transfer::Rename) && self.if_source.is_some())
    }

    /// The NDJSON body for `judged`, always naming `judged.head` as
    /// `parentCommit`. A copy is one `lfsFile` line, which replaces a file at
    /// the destination by itself. A rename spells a `deletedFile` line for a
    /// destination judged to be a file ahead of its rename line, the order
    /// the Hub requires.
    fn commit_body(&self, judged: &Judged) -> Vec<u8> {
        let commit = api::NdjsonCommit::new(
            &self.summary,
            self.description.as_deref(),
            Some(&judged.head),
        );
        match self.transfer {
            Transfer::Copy => {
                commit.lfs_file(&self.dest_path, &judged.source_etag, judged.source_size)
            }
            Transfer::Rename => {
                let commit = if judged.dest_is_file {
                    commit.deleted_file(&self.dest_path)
                } else {
                    commit
                };
                commit.renamed_file(&self.dest_path, &self.source_path)
            }
        }
        .into_body()
    }
}

/// Both ends as one judgement read them.
struct Judged {
    /// The branch head the judgement was made at, which the commit names.
    head: String,
    /// The source's etag: a regular file's git blob id, an LFS file's
    /// content sha256. A copy's source is an LFS file, so for a copy this is
    /// the object id its `lfsFile` line names.
    source_etag: String,
    /// The source entry's size. A copy's line declares it, so a copy source
    /// without one is refused; a rename reads it only for the ignore
    /// classification, as `0` when the entry names none.
    source_size: u64,
    /// Whether the source entry is an LFS file whose object id is a
    /// sha256, so that `source_etag` is an object of the LFS store. Always
    /// so for a copy.
    source_is_lfs: bool,
    /// Whether a file is at the destination at `head`, as
    /// [`judge_repo_destination`] answered it: the judgement refuses a
    /// destination of any other kind, so otherwise the path is absent.
    dest_is_file: bool,
}

/// What one judgement decided.
enum Prepared {
    /// Nothing to commit: a copy whose destination already holds the object.
    Done(Box<WriteResult>),
    Commit(Judged),
}

/// How the commit loop ended.
enum Settled {
    Landed {
        commit_oid: String,
        judged: Judged,
    },
    /// A copy whose destination holds the object at a re-armed head.
    Elided(Box<WriteResult>),
    /// The answer was lost; the caller reconciles.
    Lost {
        lost: Error,
        judged: Judged,
    },
}

impl HfBackend {
    /// One object copy within the repository, as a single commit naming the
    /// source's LFS object at the destination path. The result describes the
    /// destination as the commit left it: the entry read back at the commit,
    /// or the committed facts when that read-back cannot be made. A source
    /// that is a regular file is `Unsupported` before any request that
    /// changes state, and a destination that already holds the object is
    /// reported from its entry at the judged head with no commit.
    /// `options.message` is the commit message.
    pub(crate) async fn repo_copy(
        &self,
        source: ResolvedTarget,
        destination: ResolvedTarget,
        options: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let span = tracing::debug_span!(
            "huggingface.copy",
            op = "copy",
            plugin = "huggingface",
            object.address = %RedactedUrl(&source.resolved_address),
            destination.address = %RedactedUrl(&destination.resolved_address),
        );
        async move {
            let destination = destination.resolved_address;
            let (request, prepared) = race_cancel(
                cancel.as_ref(),
                self.prepare_repo_transfer(
                    Transfer::Copy,
                    &source.resolved_address,
                    &destination,
                    options.if_source.as_deref(),
                    &options.if_dest,
                    options.message.as_deref(),
                ),
            )
            .await?;
            let judged = match prepared {
                Prepared::Done(result) => return Ok(WriteStep::Done(*result)),
                Prepared::Commit(judged) => judged,
            };
            let result = match self
                .commit_repo_transfer(&request, &destination, judged, cancel.as_ref())
                .await?
            {
                Settled::Landed { commit_oid, judged } => {
                    self.copied_info(&destination, &commit_oid, &request.dest_path, &judged)
                        .await?
                }
                Settled::Elided(result) => *result,
                Settled::Lost { lost, judged } => {
                    self.reconcile_repo_copy(&request, &destination, &judged, lost)
                        .await?
                }
            };
            Ok(WriteStep::Done(result))
        }
        .instrument(span)
        .await
    }

    /// One object rename within the repository, as a single commit: the Hub
    /// applies it whole or not at all. A file at the destination is deleted
    /// by the same commit when `if_dest` allows replacing it.
    /// `options.message` is the commit message.
    pub(crate) async fn repo_rename(
        &self,
        source: ResolvedTarget,
        destination: ResolvedTarget,
        options: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "huggingface.rename",
            op = "rename",
            plugin = "huggingface",
            object.address = %RedactedUrl(&source.resolved_address),
            destination.address = %RedactedUrl(&destination.resolved_address),
        );
        async move {
            let destination = destination.resolved_address;
            let (request, prepared) = race_cancel(
                cancel.as_ref(),
                self.prepare_repo_transfer(
                    Transfer::Rename,
                    &source.resolved_address,
                    &destination,
                    options.if_source.as_deref(),
                    &options.if_dest,
                    options.message.as_deref(),
                ),
            )
            .await?;
            let judged = match prepared {
                Prepared::Commit(judged) => judged,
                Prepared::Done(_) => return Err(rename_elided()),
            };
            match self
                .commit_repo_transfer(&request, &destination, judged, cancel.as_ref())
                .await?
            {
                Settled::Landed { .. } => Ok(()),
                Settled::Lost { lost, judged } => {
                    self.reconcile_repo_rename(&request, &judged, lost).await
                }
                Settled::Elided(_) => Err(rename_elided()),
            }
        }
        .instrument(span)
        .await
    }

    /// The refusals that need no request, then the first judgement.
    async fn prepare_repo_transfer(
        &self,
        transfer: Transfer,
        source: &Url,
        destination: &Url,
        if_source: Option<&str>,
        if_dest: &IfDestExists,
        message: Option<&str>,
    ) -> Result<(TransferRequest, Prepared)> {
        let request =
            self.repo_transfer_request(transfer, source, destination, if_source, if_dest, message)?;
        let prepared = self.judge_repo_transfer(&request, destination).await?;
        Ok((request, prepared))
    }

    /// The refusals that need no request, in order: a pinned destination,
    /// and for a rename a pinned source; an address naming the repository
    /// root, a directory, or a path with an empty segment; the same path at
    /// both ends, judged before the options so a transfer onto itself is
    /// `Conflict` whatever it carries; an empty etag in `if_source` or
    /// `if_dest`. A copy whose source carries a pin is not a copy onto
    /// itself even when both ends name one path: it commits that revision's
    /// object onto the branch.
    fn repo_transfer_request(
        &self,
        transfer: Transfer,
        source: &Url,
        destination: &Url,
        if_source: Option<&str>,
        if_dest: &IfDestExists,
        message: Option<&str>,
    ) -> Result<TransferRequest> {
        let op = transfer.name();
        if matches!(transfer, Transfer::Rename) {
            reject_pinned_for_mutation(source, "rename(src)", PINNED_VERSION_KEYS)?;
        }
        reject_pinned_for_mutation(destination, &format!("{op}(dst)"), PINNED_VERSION_KEYS)?;
        let (source_path, source_pin) = self.repo_transfer_end(source, &format!("{op} source"))?;
        let (dest_path, _) = self.repo_transfer_end(destination, &format!("{op} destination"))?;
        if source_path == dest_path && source_pin.is_none() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{op} source and destination are the same object"),
            ));
        }
        let if_source = if_source
            .map(|etag| validator(etag, "if_source"))
            .transpose()?;
        let if_dest = match if_dest {
            IfDestExists::Overwrite => Precondition::None,
            IfDestExists::Fail => Precondition::Absent,
            IfDestExists::MatchEtag(etag) => Precondition::Etag(validator(etag, "if_dest")?),
        };
        let default_summary = match transfer {
            Transfer::Copy => format!("Copy {source_path} to {dest_path} with ovstorage"),
            Transfer::Rename => format!("Rename {source_path} to {dest_path} with ovstorage"),
        };
        let (summary, description) = api::commit_message(message, &default_summary);
        Ok(TransferRequest {
            transfer,
            source_path,
            source_pin,
            dest_path,
            if_source,
            if_dest,
            summary,
            description,
        })
    }

    /// The path `address` names and its revision pin, or the refusal for the
    /// repository root, a directory-shaped address, or a path with an empty
    /// segment; `role` names the address in the refusal, as in "copy source"
    /// or "rename destination". paths-info answers no entry for a spelling
    /// that is not normalised, so a path with an empty segment would be
    /// judged absent whatever the tree holds there.
    fn repo_transfer_end(&self, address: &Url, role: &str) -> Result<(String, Option<String>)> {
        let entry_ref = self.config.parse_hf_address(address)?;
        if entry_ref.path.is_empty() || entry_ref.path.ends_with('/') {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{role} is a directory"),
            ));
        }
        if has_empty_segment(&entry_ref.path) {
            return Err(empty_segment(role));
        }
        Ok((entry_ref.path, entry_ref.revision_pin))
    }

    /// The branch head, read for a transfer: a refused read is reported as
    /// [`lookup_error`] spells it.
    async fn transfer_head(&self, op: &str) -> Result<String> {
        self.head_sha(self.config.revision.as_str())
            .await
            .map_err(|error| lookup_error(op, error))
    }

    /// One judgement of both ends at one branch head: the head, the source,
    /// the destination with the paths above it, a copy's elision, and the
    /// destination's ignore classification last, so every refusal with a
    /// meaning of its own is answered without it. Run before the first
    /// commit and again at every head the commit loop re-arms on. A lookup
    /// the Hub refuses is reported as [`lookup_error`] spells it, so the
    /// judgement's one `Unsupported` is the decline of a regular copy source.
    async fn judge_repo_transfer(
        &self,
        request: &TransferRequest,
        destination: &Url,
    ) -> Result<Prepared> {
        let op = request.op();
        let head = self.transfer_head(op).await?;
        let (source_etag, source_size, source_is_lfs) =
            self.repo_transfer_source(request, &head).await?;
        let dest = self
            .destination_with_ancestors(&head, &request.dest_path, op)
            .await?;
        let dest_is_file = judge_repo_destination(dest.as_ref(), &request.if_dest, op)?;
        // A destination that already holds the object needs no commit, and
        // the Hub would record an empty one. `Fail` is judged above, so an
        // existing destination is `AlreadyExists` even when it holds it.
        if matches!(request.transfer, Transfer::Copy)
            && let Some(entry) = dest.as_ref()
            && parse::entry_etag(entry).as_deref() == Some(source_etag.as_str())
        {
            return Ok(Prepared::Done(Box::new(entry_result(
                destination,
                head,
                entry,
            )?)));
        }
        self.classify_repo_destination(&request.dest_path, source_size, op)
            .await?;
        Ok(Prepared::Commit(Judged {
            head,
            source_etag,
            source_size,
            source_is_lfs,
            dest_is_file,
        }))
    }

    /// The source file's etag and size, and whether it is an LFS file whose
    /// object id is a sha256, read at the copy source's pin when
    /// it carries one, else at `head`. A missing source is `NotFound`, a
    /// directory `InvalidArgument`; an entry of any other type, and a file
    /// entry without an object id, are refused rather than used. `if_source`
    /// is compared with the etag read here. A copy then requires an LFS
    /// entry whose object id is a sha256 and whose size is stated: the
    /// commit line declares both and the Hub does not check the size, so a
    /// missing one is refused, never guessed. A regular file is declined
    /// here, after the `if_source` compare, so a stale `if_source` is
    /// `PreconditionFailed` for either kind of source.
    async fn repo_transfer_source(
        &self,
        request: &TransferRequest,
        head: &str,
    ) -> Result<(String, u64, bool)> {
        let op = request.op();
        let revision = request.source_pin.as_deref().unwrap_or(head);
        let entry = self
            .destination(revision, &request.source_path)
            .await
            .map_err(|error| lookup_error(op, error))?;
        let Some(entry) = entry else {
            return Err(not_found_error(self.is_anonymous(), None));
        };
        match entry.entry_type.as_str() {
            "file" => {}
            "directory" => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("{op} source is a directory"),
                ));
            }
            _ => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    format!("{op} source has an entry type this plugin does not recognise"),
                ));
            }
        }
        let Some(etag) = parse::entry_etag(&entry) else {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("Hugging Face paths-info named the {op} source without an object id"),
            ));
        };
        if let Some(expected) = request.if_source.as_deref()
            && expected != etag
        {
            return Err(etag_mismatch(op, "source", Some(&etag)));
        }
        if matches!(request.transfer, Transfer::Rename) {
            // A rename's line names no object, so one that is not a sha256
            // renames as any other entry does; it is only kept out of the
            // refused commit's event.
            let names_object = entry
                .lfs
                .as_ref()
                .is_some_and(|lfs| parse::decode_hex_sha256(&lfs.oid).is_some());
            return Ok((etag, entry.size.unwrap_or(0), names_object));
        }
        let Some(lfs) = entry.lfs.as_ref() else {
            return Err(regular_copy_declined());
        };
        if parse::decode_hex_sha256(&lfs.oid).is_none() {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info named the copy source with an LFS object id that is not \
                 a sha256",
            ));
        }
        let Some(size) = entry.size else {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info named the copy source without a size",
            ));
        };
        Ok((lfs.oid.clone(), size, true))
    }

    /// One paths-info call for `dest_path` and each directory path above it
    /// at `head`, answering the destination's own entry. The Hub answers an
    /// entry for each path that exists, and for a path under a file answers
    /// the file and nothing below it, so a file among the paths above the
    /// destination is refused here: the destination lies under a file. An
    /// answer that names a path that was not asked, one path twice, or a
    /// path above the destination with a type that is neither a file nor a
    /// directory is refused before anything is judged on it. Entries are
    /// matched by the path they echo, never by position, and a directory
    /// entry's size is not read.
    async fn destination_with_ancestors(
        &self,
        head: &str,
        dest_path: &str,
        op: &str,
    ) -> Result<Option<api::TreeEntry>> {
        let mut asked = vec![dest_path];
        asked.extend(ancestor_paths(dest_path));
        let entries = self
            .paths_info_many(head, &asked, false)
            .await
            .map_err(|error| lookup_error(op, error))?;
        let mut answered = HashSet::new();
        let mut dest = None;
        let mut under_file = false;
        for entry in entries {
            let known = asked.iter().any(|path| *path == entry.path);
            if !known || !answered.insert(entry.path.clone()) {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "Hugging Face paths-info answered for a different path than the one asked",
                ));
            }
            if entry.path == dest_path {
                dest = Some(entry);
                continue;
            }
            match entry.entry_type.as_str() {
                "directory" => {}
                "file" => under_file = true,
                _ => return Err(unrecognised_destination(op)),
            }
        }
        if under_file {
            return Err(destination_under_file(op));
        }
        Ok(dest)
    }

    /// The destination's ignore classification: one `preupload` for the
    /// destination path, declaring the source's size and an empty sample. A
    /// path the repository's ignore rules exclude is refused, as a `write`
    /// to it is, so a copy or a rename creates no path a write refuses to
    /// create. The Hub's commit endpoint keeps a file at such a path, so
    /// this is a policy shared with `write`, not a guard against loss. An
    /// answer without the classification is not read as permission.
    async fn classify_repo_destination(&self, dest_path: &str, size: u64, op: &str) -> Result<()> {
        let classified = self
            .preupload(self.config.revision.as_str(), dest_path, size, &[])
            .await
            .map_err(|error| lookup_error(op, error))?;
        match classified.should_ignore {
            Some(false) => Ok(()),
            Some(true) => Err(destination_ignored(op)),
            None => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face preupload answered without an ignore classification",
            )),
        }
    }

    /// The bounded commit loop. Cancellation is checked before each send
    /// and never interrupts one. Each commit names the head its lines were
    /// judged at. A `412` means the branch moved: the whole judgement runs
    /// again at the new head, where any of its refusals may be the answer,
    /// and the next commit is built from what it found. A `409` in
    /// the occupied-path words and a `404` naming `EntryNotFound` applied
    /// nothing and are statements about some tree, so the head is read
    /// once: on a moved head they are handled as a `412`; on the judged
    /// head the Hub contradicts its own lookup, and the answer is reported
    /// without a second commit, since the plugin does not know what is
    /// there. A `408` is a lost answer like a `5xx`: nothing says the Hub
    /// answers it before applying the commit. A refusal the status table
    /// maps to `Unsupported` is reported as `Internal`, and so is a head
    /// read or a lookup of a later judgement the Hub answers that way. The
    /// one `Unsupported` that can follow a commit is a later judgement's
    /// decline of a copy source that became a regular file: every commit
    /// before it applied nothing.
    async fn commit_repo_transfer(
        &self,
        request: &TransferRequest,
        destination: &Url,
        mut judged: Judged,
        cancel: Option<&CancellationToken>,
    ) -> Result<Settled> {
        let op = request.op();
        let revision = self.config.revision.as_str();
        for attempt in 1..=MAX_PARENT_COMMIT_ATTEMPTS {
            refuse_if_cancelled(cancel)?;
            // An `Err` here is a commit that never left.
            match self
                .post_commit(revision, request.commit_body(&judged))
                .await?
            {
                CommitSend::Committed(response) => {
                    return Ok(Settled::Landed {
                        commit_oid: response.commit_oid,
                        judged,
                    });
                }
                CommitSend::Lost(lost) => return Ok(Settled::Lost { lost, judged }),
                CommitSend::Refused { status: 408, error } => {
                    return Ok(Settled::Lost {
                        lost: error,
                        judged,
                    });
                }
                CommitSend::Refused { status, error } => {
                    return Err(if error.code() == ErrorCode::Unsupported {
                        commit_refused(op, status)
                    } else {
                        error
                    });
                }
                CommitSend::LfsObjectMissing(refusal) => {
                    let error = source_object_missing(op);
                    // The object is the one an LFS source entry names; a
                    // regular file renamed names none, and neither does an
                    // entry whose object id is not a sha256.
                    let named = judged.source_is_lfs.then(|| LfsNamed {
                        oid: &judged.source_etag,
                        size: judged.source_size,
                        arrival: LfsArrival::Copied,
                    });
                    log_lfs_object_missing(op, &request.dest_path, named, &refusal, &error);
                    return Err(error);
                }
                CommitSend::InlineRefused => return Err(content_refused(request.transfer)),
                CommitSend::StaleParent => {}
                CommitSend::EntryMissing => {
                    if self.transfer_head(op).await? == judged.head {
                        return Err(not_found_error(self.is_anonymous(), Some("EntryNotFound")));
                    }
                }
                CommitSend::PathOccupied(_) => {
                    if self.transfer_head(op).await? == judged.head {
                        return Err(destination_occupied(request.transfer, &request.if_dest));
                    }
                }
            }
            // The head moved: judge again there, or stop at the bound.
            if attempt == MAX_PARENT_COMMIT_ATTEMPTS {
                return Err(branch_busy(op));
            }
            judged = match self.judge_repo_transfer(request, destination).await? {
                Prepared::Done(result) => return Ok(Settled::Elided(result)),
                Prepared::Commit(judged) => judged,
            };
        }
        Err(branch_busy(op))
    }

    /// A landed copy's destination as the commit left it: the entry at the
    /// commit with the Hub's last-commit facts. The commit has landed, so a
    /// read-back that cannot be made (a transport failure, a refused or
    /// undecodable answer) is logged and replaced by the facts the plugin
    /// holds: the object's sha256 and size and the commit. A read-back the
    /// Hub answers with no entry is not that case: the lookup is at the
    /// commit's own id, which does not move, so the Hub is stating that the
    /// commit it accepted does not hold the destination, and the copy is
    /// not reported as a success on facts the plugin assembled itself.
    async fn copied_info(
        &self,
        destination: &Url,
        commit_oid: &str,
        dest_path: &str,
        judged: &Judged,
    ) -> Result<WriteResult> {
        let facts = || {
            committed_facts(
                destination,
                commit_oid,
                &judged.source_etag,
                judged.source_size,
                true,
            )
        };
        match self.committed_entry(commit_oid, dest_path).await {
            Ok(Some(entry)) => Ok(entry_result(destination, commit_oid.to_string(), &entry)
                .unwrap_or_else(|_| facts())),
            Ok(None) => Err(copy_not_in_commit()),
            Err(error) => {
                tracing::debug!(
                    plugin = "huggingface",
                    error.code = ?error.code(),
                    "huggingface copy: the post-commit lookup failed; reporting the committed \
                     facts"
                );
                Ok(facts())
            }
        }
    }

    /// A copy whose commit answer was lost. Without a destination
    /// precondition the branch head is read once, and the copy is a success
    /// only if the destination there is a file carrying the copied object:
    /// that is the caller's post-condition, whichever commit produced it.
    /// Under `Fail` or `MatchEtag` nothing is read: a concurrent copy of
    /// the same object under the same precondition leaves the head
    /// identical, and its `412` to this commit is exactly the answer that
    /// was lost.
    async fn reconcile_repo_copy(
        &self,
        request: &TransferRequest,
        destination: &Url,
        judged: &Judged,
        lost: Error,
    ) -> Result<WriteResult> {
        let ambiguous = |lost: &Error| {
            transfer_ambiguous(
                Transfer::Copy,
                &request.source_path,
                &request.dest_path,
                &judged.source_etag,
                lost,
            )
        };
        if request.guarded() {
            return Err(guarded_transfer_ambiguous(
                request.op(),
                &request.source_path,
                &request.dest_path,
                &lost,
            ));
        }
        let landed = async {
            let head = self.head_sha(self.config.revision.as_str()).await?;
            let entry = self.destination(&head, &request.dest_path).await?;
            Ok::<_, Error>(
                entry
                    .filter(|entry| holds(entry, &judged.source_etag))
                    .map(|entry| (head, entry)),
            )
        }
        .await;
        match landed {
            Ok(Some((head, entry))) => {
                entry_result(destination, head, &entry).map_err(|_| ambiguous(&lost))
            }
            Ok(None) | Err(_) => Err(ambiguous(&lost)),
        }
    }

    /// A rename whose commit answer was lost. Without a precondition the
    /// branch head is read once and both ends are looked up there: the
    /// rename is a success only if the source is absent and the destination
    /// is a file carrying the etag the source had when it was judged, the
    /// caller's post-condition whichever commit produced it. Anything else,
    /// a failed read included, is `CommitAmbiguous`. Under `if_source`,
    /// `Fail` or `MatchEtag` nothing is read: a concurrent rename of the
    /// same source under the same precondition leaves the head identical,
    /// and crediting it would report two wins for one exclusive move.
    async fn reconcile_repo_rename(
        &self,
        request: &TransferRequest,
        judged: &Judged,
        lost: Error,
    ) -> Result<()> {
        if request.guarded() {
            return Err(guarded_transfer_ambiguous(
                request.op(),
                &request.source_path,
                &request.dest_path,
                &lost,
            ));
        }
        let landed = async {
            let head = self.head_sha(self.config.revision.as_str()).await?;
            let source = self.destination(&head, &request.source_path).await?;
            let dest = self.destination(&head, &request.dest_path).await?;
            Ok::<_, Error>(
                source.is_none() && dest.is_some_and(|entry| holds(&entry, &judged.source_etag)),
            )
        }
        .await;
        match landed {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(transfer_ambiguous(
                Transfer::Rename,
                &request.source_path,
                &request.dest_path,
                &judged.source_etag,
                &lost,
            )),
        }
    }
}

/// Whether `entry` is a file carrying `etag`.
fn holds(entry: &api::TreeEntry, etag: &str) -> bool {
    entry.entry_type == "file" && parse::entry_etag(entry).as_deref() == Some(etag)
}

/// Whether `path` has an empty segment: a leading slash or two slashes in a
/// row. The caller has refused the empty path and a trailing slash.
fn has_empty_segment(path: &str) -> bool {
    path.split('/').any(str::is_empty)
}

/// The directory paths above `path`, outermost first: `a/b/c.txt` answers
/// `a` and `a/b`, a path with one segment answers none. For a path without
/// an empty segment they are distinct from one another and from `path`.
fn ancestor_paths(path: &str) -> Vec<&str> {
    path.match_indices('/')
        .map(|(index, _)| &path[..index])
        .collect()
}

/// What `if_dest` makes of the destination's entry at the judged head:
/// whether a file is there for the commit to replace (`false` is an absent
/// destination), or the refusal. An entry that is neither a file nor a
/// directory is refused whatever the precondition: the plugin cannot tell
/// whether it is a file to replace or a tree to protect. `Fail` is judged
/// next, before the kind: a destination that exists is `AlreadyExists`
/// whether it is a file or a directory. A directory is then refused for
/// `Overwrite` and `MatchEtag`, since a file operation does not replace a
/// tree, and `MatchEtag` requires a file with exactly that etag.
fn judge_repo_destination(
    entry: Option<&api::TreeEntry>,
    if_dest: &Precondition,
    op: &str,
) -> Result<bool> {
    let Some(entry) = entry else {
        return match if_dest {
            Precondition::None | Precondition::Absent => Ok(false),
            Precondition::Etag(_) => Err(Error::new(
                ErrorCode::NotFound,
                format!(
                    "Hugging Face {op} destination not found, and if_dest names an etag it must \
                     match"
                ),
            )),
        };
    };
    let directory = match entry.entry_type.as_str() {
        "file" => false,
        "directory" => true,
        _ => return Err(unrecognised_destination(op)),
    };
    match if_dest {
        Precondition::Absent => Err(destination_exists(op)),
        _ if directory => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{op} destination is a directory"),
        )),
        Precondition::None => Ok(true),
        Precondition::Etag(expected) => {
            let found = parse::entry_etag(entry);
            if found.as_deref() == Some(expected.as_str()) {
                Ok(true)
            } else {
                Err(etag_mismatch(op, "destination", found.as_deref()))
            }
        }
    }
}

/// The refusal for an address whose path has an empty segment.
fn empty_segment(role: &str) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("{role} path has an empty segment"),
    )
}

/// The refusal for an etag precondition that does not hold at `end`
/// (`source` or `destination`), carrying the etag found there. A transfer
/// has two etags, so the message names the end.
fn etag_mismatch(op: &str, end: &str, found: Option<&str>) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!("Hugging Face {op} {end} etag changed"),
    )
    .with_context(ErrorContext::Identity {
        new_etag: found.map(str::to_string),
    })
}

/// The decline of a copy whose source is a regular file: this layer does
/// not perform it. It is the only `Unsupported` this module answers. No
/// commit of the operation changed the branch when it is answered: none was
/// sent, or each one sent applied nothing and the judgement that followed
/// found the source replaced by a regular file.
fn regular_copy_declined() -> Error {
    Error::new(
        ErrorCode::Unsupported,
        "a huggingface repository copy is native for an LFS file only; the source is a regular \
         file, whose bytes a commit would have to carry",
    )
    .with_next_action(
        "copy through a stack that carries copy_rename_fallback, or read the source and write \
         the destination",
    )
}

/// The refusal for a destination entry, or an entry above it, whose type is
/// neither a file nor a directory.
fn unrecognised_destination(op: &str) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("{op} destination has an entry type this plugin does not recognise"),
    )
}

/// The refusal under `IfDestExists::Fail` for a destination that exists.
fn destination_exists(op: &str) -> Error {
    Error::new(
        ErrorCode::AlreadyExists,
        format!("Hugging Face destination already exists and the {op} asked for a fresh object"),
    )
}

/// The refusal for a destination one of whose parent paths is a file.
fn destination_under_file(op: &str) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("{op} destination lies under a file"),
    )
}

/// The refusal for a destination the repository's ignore rules exclude.
fn destination_ignored(op: &str) -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        format!("the repository's ignore rules exclude the {op} destination"),
    )
}

/// The answer when the Hub refuses a commit with its words for an occupied
/// path although the lookup at the same branch head showed the destination
/// free, or a file the commit deletes. Nothing was committed, and no second
/// commit follows. A rename that asked for a fresh destination is told the
/// destination exists, which is what the Hub states. Every other transfer
/// is a `Conflict`: a copy's `AlreadyExists` comes from the lookup alone.
fn destination_occupied(transfer: Transfer, if_dest: &Precondition) -> Error {
    let op = transfer.name();
    if matches!(transfer, Transfer::Rename) && matches!(if_dest, Precondition::Absent) {
        return destination_exists(op);
    }
    Error::new(
        ErrorCode::Conflict,
        format!(
            "Hugging Face refused the {op}: it reports the destination path as occupied (HTTP \
             409), which the lookup at the same branch head did not show; nothing was committed"
        ),
    )
    .with_next_action(format!(
        "stat the destination and the paths above it on the branch, then repeat the {op}"
    ))
}

/// The answer when the Hub refuses the commit because its LFS store does
/// not hold the object the source entry names. The request was well formed;
/// nothing was committed.
fn source_object_missing(op: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!(
            "Hugging Face refused the {op}: the repository's LFS store does not hold the \
             source's object (HTTP 400)"
        ),
    )
    .with_next_action(format!(
        "the source entry names content the store no longer has; restore the source before \
         repeating the {op}"
    ))
}

/// The answer when the Hub refuses the commit as binary content. Nothing
/// was committed. `Conflict`, never the write's `Unsupported`: a layer that
/// emulates on `Unsupported` must not turn a refused rename into a copy and
/// a delete.
fn content_refused(transfer: Transfer) -> Error {
    let op = transfer.name();
    Error::new(
        ErrorCode::Conflict,
        format!(
            "Hugging Face refused the {op}: the repository takes this file's content only \
             through LFS, and the {op} would commit it as a regular file (HTTP 400); nothing \
             was committed"
        ),
    )
    .with_next_action(match transfer {
        Transfer::Copy => {
            "read the source and write it to the destination; the write stores it through LFS"
        }
        Transfer::Rename => {
            "read the source, write it to the destination and delete the source; the write \
             stores it through LFS"
        }
    })
}

/// The answer for a commit the Hub refused with a status the status table
/// reads as `Unsupported`. Nothing was committed, and the code is
/// `Internal` so no layer above emulates the operation.
fn commit_refused(op: &str, status: u16) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!(
            "Hugging Face refused the {op} commit with a status this plugin does not expect \
             for one (HTTP {status}); nothing was committed"
        ),
    )
}

/// A lookup's error as a transfer answers it: the head read, the source and
/// destination lookups and the ignore classification of any judgement. A
/// status the status table reads as `Unsupported` (a `405`, a `413`, a `4xx`
/// the table does not list) is reported as `Internal`, carrying the table's
/// sentence: from a copy or a rename, `Unsupported` tells a host layer that
/// emulates them "not performed here", and a lookup the Hub answered that
/// way states nothing of the kind. Every other error is the lookup's own.
fn lookup_error(op: &str, error: Error) -> Error {
    if error.code() != ErrorCode::Unsupported {
        return error;
    }
    Error::new(
        ErrorCode::Internal,
        format!(
            "Hugging Face answered a lookup of the {op} with a status this plugin does not \
             expect for one ({})",
            error.message()
        ),
    )
}

/// The answer when the Hub accepted a copy's commit and then answers the
/// lookup of the destination at that commit with no entry.
fn copy_not_in_commit() -> Error {
    Error::new(
        ErrorCode::Internal,
        "Hugging Face accepted the copy's commit, but that commit does not hold the destination",
    )
    .with_next_action("stat the destination on the branch; the source is unchanged")
}

/// The answer for a rename whose judgement or commit loop reports a copy's
/// elision, which no rename judgement yields.
fn rename_elided() -> Error {
    Error::new(
        ErrorCode::Internal,
        "huggingface rename judgement stopped on a copy's elision",
    )
}

/// The answer when the commit answer of a transfer without a precondition
/// was lost and the branch head does not show its outcome: never a
/// retryable code, which a retry layer would turn into a second attempt at
/// a rename that may have landed. `etag` is the source's, which the
/// destination carries once a rename landed.
fn transfer_ambiguous(transfer: Transfer, src: &str, dst: &str, etag: &str, lost: &Error) -> Error {
    let op = transfer.name();
    Error::new(
        ErrorCode::CommitAmbiguous,
        format!(
            "Hugging Face {op} of '{src}' to '{dst}' may or may not have been committed: the \
             commit answer was lost ({}) and the branch head does not show it",
            lost.message()
        ),
    )
    .with_next_action(match transfer {
        Transfer::Copy => format!(
            "stat '{dst}' on the branch to learn whether the commit landed before repeating \
             the copy"
        ),
        Transfer::Rename => format!(
            "stat '{src}' and '{dst}' on the branch: the rename landed if the source is gone \
             and the destination carries etag {etag}; repeat it only while the source is still \
             there"
        ),
    })
}

/// The answer when the commit answer of a transfer under a precondition was
/// lost. The branch head is not consulted: a head that shows the outcome is
/// equally the work of a concurrent transfer with the same outcome under
/// the same precondition, whose commit won while this one's `412` was lost.
fn guarded_transfer_ambiguous(op: &str, src: &str, dst: &str, lost: &Error) -> Error {
    Error::new(
        ErrorCode::CommitAmbiguous,
        format!(
            "Hugging Face {op} of '{src}' to '{dst}' may or may not have been committed: the \
             commit answer was lost ({}) and, under a precondition, the branch head cannot tell \
             this commit from a concurrent one with the same outcome",
            lost.message()
        ),
    )
    .with_next_action(format!(
        "stat '{src}' and '{dst}' on the branch; their state may come from this {op} or from a \
         concurrent one, so repeat the {op} only under a precondition judged on the state found"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "data/a.bin";
    const DST: &str = "out/sub/b.bin";
    const HEAD: &str = "1111111111111111111111111111111111111111";

    fn sha() -> String {
        "ab".repeat(32)
    }

    fn lost() -> Error {
        Error::new(
            ErrorCode::Transient,
            "Hugging Face returned transient status 502",
        )
    }

    fn request(
        transfer: Transfer,
        if_source: Option<&str>,
        if_dest: Precondition,
    ) -> TransferRequest {
        TransferRequest {
            transfer,
            source_path: SRC.into(),
            source_pin: None,
            dest_path: DST.into(),
            if_source: if_source.map(str::to_string),
            if_dest,
            summary: "Move it".into(),
            description: None,
        }
    }

    fn entry(entry_type: &str, path: &str, oid: Option<&str>) -> api::TreeEntry {
        serde_json::from_value(serde_json::json!({
            "type": entry_type,
            "path": path,
            "oid": oid,
            "size": 7,
        }))
        .unwrap()
    }

    fn judged(dest_is_file: bool) -> Judged {
        Judged {
            head: HEAD.into(),
            source_etag: sha(),
            source_size: 204_800,
            source_is_lfs: true,
            dest_is_file,
        }
    }

    fn lines(body: &[u8]) -> Vec<serde_json::Value> {
        std::str::from_utf8(body)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// A lost answer is `CommitAmbiguous`, never retryable, and names both
    /// paths. Without a precondition a copy says to stat the destination
    /// and a rename what a landed rename looks like, etag included; under a
    /// precondition the head cannot settle it and the next action says so.
    #[test]
    fn a_lost_transfer_names_both_paths_and_what_to_inspect() {
        let copy = transfer_ambiguous(Transfer::Copy, SRC, DST, &sha(), &lost());
        assert_eq!(copy.code(), ErrorCode::CommitAmbiguous);
        assert!(!copy.code().retryable());
        assert_eq!(
            copy.message(),
            "Hugging Face copy of 'data/a.bin' to 'out/sub/b.bin' may or may not have been \
             committed: the commit answer was lost (Hugging Face returned transient status 502) \
             and the branch head does not show it"
        );
        assert_eq!(
            copy.next_action(),
            Some(
                "stat 'out/sub/b.bin' on the branch to learn whether the commit landed before \
                 repeating the copy"
            )
        );

        let rename = transfer_ambiguous(Transfer::Rename, SRC, DST, "e7a9", &lost());
        assert_eq!(rename.code(), ErrorCode::CommitAmbiguous);
        assert!(!rename.code().retryable());
        assert_eq!(
            rename.message(),
            "Hugging Face rename of 'data/a.bin' to 'out/sub/b.bin' may or may not have been \
             committed: the commit answer was lost (Hugging Face returned transient status 502) \
             and the branch head does not show it"
        );
        assert_eq!(
            rename.next_action(),
            Some(
                "stat 'data/a.bin' and 'out/sub/b.bin' on the branch: the rename landed if the \
                 source is gone and the destination carries etag e7a9; repeat it only while the \
                 source is still there"
            )
        );

        for op in ["copy", "rename"] {
            let guarded = guarded_transfer_ambiguous(op, SRC, DST, &lost());
            assert_eq!(guarded.code(), ErrorCode::CommitAmbiguous);
            assert!(!guarded.code().retryable());
            assert_eq!(
                guarded.message(),
                format!(
                    "Hugging Face {op} of 'data/a.bin' to 'out/sub/b.bin' may or may not have \
                     been committed: the commit answer was lost (Hugging Face returned \
                     transient status 502) and, under a precondition, the branch head cannot \
                     tell this commit from a concurrent one with the same outcome"
                )
            );
            assert_eq!(
                guarded.next_action().map(str::to_string),
                Some(format!(
                    "stat 'data/a.bin' and 'out/sub/b.bin' on the branch; their state may come \
                     from this {op} or from a concurrent one, so repeat the {op} only under a \
                     precondition judged on the state found"
                ))
            );
        }
    }

    /// The Hub's occupied-path answer on an unmoved head is `AlreadyExists`
    /// only for a rename that asked for a fresh destination, in the words
    /// the lookup's own refusal uses. Every other rename, and every copy,
    /// is a `Conflict` that says nothing was committed and what to inspect.
    #[test]
    fn an_occupied_destination_is_already_exists_only_for_a_rename_under_fail() {
        let fresh = destination_occupied(Transfer::Rename, &Precondition::Absent);
        assert_eq!(fresh.code(), ErrorCode::AlreadyExists);
        assert_eq!(
            fresh.message(),
            "Hugging Face destination already exists and the rename asked for a fresh object"
        );
        assert_eq!(fresh.message(), destination_exists("rename").message());

        for (transfer, if_dest) in [
            (Transfer::Rename, Precondition::None),
            (Transfer::Rename, Precondition::Etag("e7a9".into())),
            (Transfer::Copy, Precondition::Absent),
            (Transfer::Copy, Precondition::None),
            (Transfer::Copy, Precondition::Etag("e7a9".into())),
        ] {
            let op = transfer.name();
            let error = destination_occupied(transfer, &if_dest);
            assert_eq!(error.code(), ErrorCode::Conflict, "{op} {if_dest:?}");
            assert!(!error.code().retryable());
            assert_eq!(
                error.message(),
                format!(
                    "Hugging Face refused the {op}: it reports the destination path as occupied \
                     (HTTP 409), which the lookup at the same branch head did not show; nothing \
                     was committed"
                )
            );
            assert_eq!(
                error.next_action().map(str::to_string),
                Some(format!(
                    "stat the destination and the paths above it on the branch, then repeat \
                     the {op}"
                ))
            );
        }
    }

    /// Whatever is answered for a commit the Hub refused or did not hold is
    /// neither `Unsupported`, which a layer above would emulate, nor a
    /// retryable code, and is spelled in the plugin's own words.
    #[test]
    fn no_refusal_of_a_sent_commit_is_unsupported_or_retryable() {
        let mut errors = Vec::new();
        for op in ["copy", "rename"] {
            let missing = source_object_missing(op);
            assert_eq!(missing.code(), ErrorCode::NotFound);
            assert_eq!(
                missing.message(),
                format!(
                    "Hugging Face refused the {op}: the repository's LFS store does not hold \
                     the source's object (HTTP 400)"
                )
            );
            assert_eq!(
                missing.next_action().map(str::to_string),
                Some(format!(
                    "the source entry names content the store no longer has; restore the \
                     source before repeating the {op}"
                ))
            );
            errors.push(missing);

            for status in [405, 413, 418] {
                let refused = commit_refused(op, status);
                assert_eq!(refused.code(), ErrorCode::Internal);
                assert_eq!(
                    refused.message(),
                    format!(
                        "Hugging Face refused the {op} commit with a status this plugin does \
                         not expect for one (HTTP {status}); nothing was committed"
                    )
                );
                assert_eq!(refused.next_action(), None);
                errors.push(refused);
            }
        }

        let copy = content_refused(Transfer::Copy);
        assert_eq!(copy.code(), ErrorCode::Conflict);
        assert_eq!(
            copy.message(),
            "Hugging Face refused the copy: the repository takes this file's content only \
             through LFS, and the copy would commit it as a regular file (HTTP 400); nothing \
             was committed"
        );
        assert_eq!(
            copy.next_action(),
            Some(
                "read the source and write it to the destination; the write stores it through LFS"
            )
        );
        errors.push(copy);

        let rename = content_refused(Transfer::Rename);
        assert_eq!(rename.code(), ErrorCode::Conflict);
        assert_eq!(
            rename.message(),
            "Hugging Face refused the rename: the repository takes this file's content only \
             through LFS, and the rename would commit it as a regular file (HTTP 400); nothing \
             was committed"
        );
        assert_eq!(
            rename.next_action(),
            Some(
                "read the source, write it to the destination and delete the source; the write \
                 stores it through LFS"
            )
        );
        errors.push(rename);

        let absent = copy_not_in_commit();
        assert_eq!(absent.code(), ErrorCode::Internal);
        assert_eq!(
            absent.message(),
            "Hugging Face accepted the copy's commit, but that commit does not hold the \
             destination"
        );
        assert_eq!(
            absent.next_action(),
            Some("stat the destination on the branch; the source is unchanged")
        );
        errors.push(absent);

        errors.push(destination_occupied(
            Transfer::Rename,
            &Precondition::Absent,
        ));
        errors.push(destination_occupied(Transfer::Copy, &Precondition::None));
        errors.push(transfer_ambiguous(
            Transfer::Rename,
            SRC,
            DST,
            "e7a9",
            &lost(),
        ));
        errors.push(guarded_transfer_ambiguous("copy", SRC, DST, &lost()));
        errors.push(rename_elided());
        for error in errors {
            assert_ne!(error.code(), ErrorCode::Unsupported, "{error:?}");
            assert!(!error.code().retryable(), "{error:?}");
        }
    }

    /// A lookup the status table answers `Unsupported` for is `Internal`
    /// for a transfer, in a fixed sentence around the table's own, for the
    /// three statuses the table reads that way. Every other lookup error
    /// passes unchanged, the retryable ones included.
    #[test]
    fn a_lookup_status_the_table_reads_as_unsupported_is_internal() {
        for op in ["copy", "rename"] {
            for (status, said) in [
                (405, "Hugging Face method not allowed"),
                (
                    413,
                    "Hugging Face refused the request as too large (HTTP 413)",
                ),
                (418, "unsupported Hugging Face response status 418"),
            ] {
                let mapped = crate::errors::map_status(status, None, false);
                assert_eq!(mapped.code(), ErrorCode::Unsupported, "{status}");
                let error = lookup_error(op, mapped);
                assert_eq!(error.code(), ErrorCode::Internal, "{op} {status}");
                assert!(!error.code().retryable());
                assert_eq!(
                    error.message(),
                    format!(
                        "Hugging Face answered a lookup of the {op} with a status this plugin \
                         does not expect for one ({said})"
                    )
                );
                assert_eq!(error.next_action(), None);
            }
            for status in [400, 401, 403, 404, 409, 429, 500, 503] {
                let mapped = crate::errors::map_status(status, None, false);
                let error = lookup_error(op, mapped.clone());
                assert_eq!(error.code(), mapped.code(), "{op} {status}");
                assert_eq!(error.message(), mapped.message(), "{op} {status}");
                assert_eq!(error.context(), mapped.context(), "{op} {status}");
            }
        }
    }

    /// The one `Unsupported` of the module is the regular-file decline: it
    /// says why, and where the copy can be made.
    #[test]
    fn a_regular_copy_is_declined_as_unsupported_with_where_to_copy() {
        let error = regular_copy_declined();
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert_eq!(
            error.message(),
            "a huggingface repository copy is native for an LFS file only; the source is a \
             regular file, whose bytes a commit would have to carry"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "copy through a stack that carries copy_rename_fallback, or read the source and \
                 write the destination"
            )
        );
    }

    /// A lost answer is settled without a read under a destination
    /// precondition, and for a rename under `if_source` too; a copy's
    /// `if_source` alone leaves it settled by the destination's content.
    /// Every body names the judged head, whatever the options: a rename's
    /// with and without a file at the destination, and a copy's.
    #[test]
    fn every_commit_body_names_the_judged_head() {
        let etag = || Precondition::Etag("e7a9".into());
        for (transfer, if_source, if_dest, guarded) in [
            (Transfer::Copy, None, Precondition::None, false),
            (Transfer::Copy, Some("e7a9"), Precondition::None, false),
            (Transfer::Copy, None, Precondition::Absent, true),
            (Transfer::Copy, Some("e7a9"), Precondition::Absent, true),
            (Transfer::Copy, None, etag(), true),
            (Transfer::Copy, Some("e7a9"), etag(), true),
            (Transfer::Rename, None, Precondition::None, false),
            (Transfer::Rename, Some("e7a9"), Precondition::None, true),
            (Transfer::Rename, None, Precondition::Absent, true),
            (Transfer::Rename, Some("e7a9"), Precondition::Absent, true),
            (Transfer::Rename, None, etag(), true),
            (Transfer::Rename, Some("e7a9"), etag(), true),
        ] {
            let request = request(transfer, if_source, if_dest);
            let op = request.op();
            assert_eq!(
                request.guarded(),
                guarded,
                "{op} {if_source:?} {:?}",
                request.if_dest
            );
            for occupied in [false, true] {
                let lines = lines(&request.commit_body(&judged(occupied)));
                assert_eq!(
                    lines[0],
                    serde_json::json!({ "key": "header", "value": {
                        "summary": "Move it", "parentCommit": HEAD
                    } }),
                    "{op}"
                );
                let expected = match (transfer, occupied) {
                    (Transfer::Copy, _) => vec![serde_json::json!({
                        "key": "lfsFile",
                        "value": { "path": DST, "algo": "sha256", "oid": sha(), "size": 204_800 }
                    })],
                    (Transfer::Rename, false) => vec![serde_json::json!({
                        "key": "file", "value": { "path": DST, "oldPath": SRC }
                    })],
                    (Transfer::Rename, true) => vec![
                        serde_json::json!({ "key": "deletedFile", "value": { "path": DST } }),
                        serde_json::json!({
                            "key": "file", "value": { "path": DST, "oldPath": SRC }
                        }),
                    ],
                };
                assert_eq!(lines[1..], expected[..], "{op} occupied={occupied}");
            }
        }
        // A description rides the header beside the parent.
        let mut described = request(Transfer::Rename, None, Precondition::None);
        described.description = Some("because".into());
        assert_eq!(
            lines(&described.commit_body(&judged(false)))[0],
            serde_json::json!({ "key": "header", "value": {
                "summary": "Move it", "description": "because", "parentCommit": HEAD
            } })
        );
    }

    /// The paths asked beside a destination are its proper prefixes, one
    /// per directory level, and with the destination they are pairwise
    /// distinct: paths-info answers a path named twice twice.
    #[test]
    fn the_ancestors_of_a_path_are_its_proper_prefixes() {
        assert!(ancestor_paths("a.txt").is_empty());
        assert_eq!(ancestor_paths("a/b.txt"), ["a"]);
        assert_eq!(ancestor_paths("a/b/c.txt"), ["a", "a/b"]);
        assert_eq!(ancestor_paths(DST), ["out", "out/sub"]);
        for path in ["a.txt", "a/b/c.txt", "a/a/a/a", DST] {
            let mut asked = vec![path];
            asked.extend(ancestor_paths(path));
            let distinct: HashSet<&str> = asked.iter().copied().collect();
            assert_eq!(distinct.len(), asked.len(), "{path}");
        }
    }

    fn backend() -> HfBackend {
        let mut config = std::collections::HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        let config = crate::__test_only_parse_config(&config).unwrap();
        crate::__test_only_backend(config, Some(b"hf_test".to_vec())).unwrap()
    }

    /// A path with an empty segment is refused by its end, for both
    /// operations, whatever spelling of an address carries it; a path
    /// without one passes with its pin.
    #[test]
    fn a_transfer_path_with_an_empty_segment_is_refused_naming_its_end() {
        assert!(has_empty_segment("a//b"));
        assert!(has_empty_segment("/a"));
        assert!(has_empty_segment("a/b//c.txt"));
        assert!(!has_empty_segment("a/b"));
        assert!(!has_empty_segment("a"));
        for role in [
            "copy source",
            "copy destination",
            "rename source",
            "rename destination",
        ] {
            let error = empty_segment(role);
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(error.message(), format!("{role} path has an empty segment"));
        }

        let backend = backend();
        let end = |address: &str, role: &str| {
            backend.repo_transfer_end(&Url::parse(address).unwrap(), role)
        };
        assert_eq!(
            end("hf://models/acme/demo/a/b", "copy source").unwrap(),
            ("a/b".to_string(), None)
        );
        assert_eq!(
            end("hf://models/acme/demo/a/b?revision=v1", "copy source").unwrap(),
            ("a/b".to_string(), Some("v1".to_string()))
        );
        for (address, role) in [
            ("hf://models/acme/demo/", "rename source"),
            ("hf://models/acme/demo/a/", "rename destination"),
        ] {
            let error = end(address, role).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(error.message(), format!("{role} is a directory"));
        }
        for (address, role) in [
            ("hf://models/acme/demo/a//b", "copy source"),
            ("hf://models/acme/demo/a//b", "copy destination"),
            ("hf://models/acme/demo//a/b", "rename source"),
            ("hf://models/acme/demo/a/b//c.txt", "rename destination"),
        ] {
            let error = end(address, role).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{address}");
            assert_eq!(
                error.message(),
                format!("{role} path has an empty segment"),
                "{address}"
            );
        }
    }

    /// The same path at both ends is a `Conflict` before the options are
    /// read, an empty etag included; a copy from a pin onto the same path
    /// is not one. Pins are refused where a mutation cannot honour them.
    #[test]
    fn a_transfer_onto_itself_is_a_conflict_unless_a_copy_source_is_pinned() {
        let backend = backend();
        let url = |address: &str| Url::parse(address).unwrap();
        let same = url("hf://models/acme/demo/data/a.bin");
        for transfer in [Transfer::Copy, Transfer::Rename] {
            let op = transfer.name();
            for (if_source, if_dest) in [
                (None, IfDestExists::Overwrite),
                (None, IfDestExists::Fail),
                (Some(""), IfDestExists::MatchEtag(String::new())),
            ] {
                let error = backend
                    .repo_transfer_request(transfer, &same, &same, if_source, &if_dest, None)
                    .err()
                    .unwrap();
                assert_eq!(error.code(), ErrorCode::Conflict, "{op}");
                assert_eq!(
                    error.message(),
                    format!("{op} source and destination are the same object")
                );
            }
        }
        let pinned = url("hf://models/acme/demo/data/a.bin?revision=v1");
        let restore = backend
            .repo_transfer_request(
                Transfer::Copy,
                &pinned,
                &same,
                None,
                &IfDestExists::Overwrite,
                None,
            )
            .unwrap();
        assert_eq!(restore.source_pin.as_deref(), Some("v1"));
        assert_eq!(restore.source_path, restore.dest_path);
        assert_eq!(
            restore.summary,
            "Copy data/a.bin to data/a.bin with ovstorage"
        );

        let other = url("hf://models/acme/demo/out/b.bin");
        let pinned_other = url("hf://models/acme/demo/out/b.bin?revision=v1");
        for (transfer, source, destination) in [
            (Transfer::Rename, &pinned, &other),
            (Transfer::Rename, &same, &pinned_other),
            (Transfer::Copy, &same, &pinned_other),
        ] {
            let error = backend
                .repo_transfer_request(
                    transfer,
                    source,
                    destination,
                    None,
                    &IfDestExists::Overwrite,
                    None,
                )
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
        }
        for (if_source, if_dest, option) in [
            (Some(""), IfDestExists::Overwrite, "if_source"),
            (None, IfDestExists::MatchEtag(String::new()), "if_dest"),
        ] {
            let error = backend
                .repo_transfer_request(Transfer::Rename, &same, &other, if_source, &if_dest, None)
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                error.message(),
                format!("{option} names an empty etag; supply the etag a stat or write returned")
            );
        }
        let renamed = backend
            .repo_transfer_request(
                Transfer::Rename,
                &same,
                &other,
                None,
                &IfDestExists::Overwrite,
                Some("Move weights\n\nbecause\n"),
            )
            .unwrap();
        assert_eq!(renamed.summary, "Move weights");
        assert_eq!(renamed.description.as_deref(), Some("because"));
        let defaulted = backend
            .repo_transfer_request(
                Transfer::Rename,
                &same,
                &other,
                None,
                &IfDestExists::Overwrite,
                Some("  \n"),
            )
            .unwrap();
        assert_eq!(
            defaulted.summary,
            "Rename data/a.bin to out/b.bin with ovstorage"
        );
    }

    /// What `if_dest` makes of the destination: `Fail` answers
    /// `AlreadyExists` for a file and for a directory alike; a directory is
    /// refused under the other two; `MatchEtag` needs a file with that
    /// etag; an entry of an unknown type is refused under all three.
    #[test]
    fn the_destination_is_judged_with_fail_before_its_kind() {
        let file = entry("file", DST, Some("0d5a"));
        let directory = entry("directory", DST, Some("70e4"));
        let other = entry("submodule", DST, Some("70e4"));
        let etag = |etag: &str| Precondition::Etag(etag.into());
        for op in ["copy", "rename"] {
            let judge = |entry: Option<&api::TreeEntry>, if_dest: &Precondition| {
                judge_repo_destination(entry, if_dest, op)
            };
            // An absent destination is nothing to replace; a file is.
            assert!(!judge(None, &Precondition::None).unwrap());
            assert!(!judge(None, &Precondition::Absent).unwrap());
            assert!(judge(Some(&file), &Precondition::None).unwrap());
            assert!(judge(Some(&file), &etag("0d5a")).unwrap());

            for present in [&file, &directory] {
                let error = judge(Some(present), &Precondition::Absent).unwrap_err();
                assert_eq!(error.code(), ErrorCode::AlreadyExists);
                assert_eq!(
                    error.message(),
                    format!(
                        "Hugging Face destination already exists and the {op} asked for a fresh \
                         object"
                    )
                );
            }
            for if_dest in [Precondition::None, etag("70e4")] {
                let error = judge(Some(&directory), &if_dest).unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
                assert_eq!(error.message(), format!("{op} destination is a directory"));
            }
            for if_dest in [Precondition::None, Precondition::Absent, etag("70e4")] {
                let error = judge(Some(&other), &if_dest).unwrap_err();
                assert_eq!(error.code(), ErrorCode::Internal);
                assert_eq!(
                    error.message(),
                    format!("{op} destination has an entry type this plugin does not recognise")
                );
            }
            let absent = judge(None, &etag("0d5a")).unwrap_err();
            assert_eq!(absent.code(), ErrorCode::NotFound);
            assert_eq!(
                absent.message(),
                format!(
                    "Hugging Face {op} destination not found, and if_dest names an etag it must \
                     match"
                )
            );
            let stale = judge(Some(&file), &etag("ffff")).unwrap_err();
            assert_eq!(stale.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                stale.message(),
                format!("Hugging Face {op} destination etag changed")
            );
            assert!(matches!(
                stale.context(),
                Some(ErrorContext::Identity { new_etag: Some(found) }) if found == "0d5a"
            ));
        }
        let source = etag_mismatch("rename", "source", Some("0d5a"));
        assert_eq!(source.code(), ErrorCode::PreconditionFailed);
        assert_eq!(source.message(), "Hugging Face rename source etag changed");
    }
}
