// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The commit engine `write`, `delete`, `copy` and `rename` share: the
//! branch-head lookup, the destination inspection every precondition is
//! judged on, the classification of a commit's answer, which keeps a commit
//! whose answer was lost from being replayed as a second commit, and the
//! bounded compare-and-swap around `parentCommit` a `write` and a `delete`
//! commit through. That loop gives one refusal the Hub states in words an
//! answer of its own: a commit refused because the LFS store does not hold
//! the object an `lfsFile` line names, and that refusal is logged with what
//! the Hub said and how the object reached the store. A `copy` and a
//! `rename` judge two
//! paths and rebuild their lines at every head, so they run a loop of their
//! own (`repo_copy`) over the same send and the same bound.

use ovstorage_plugin::*;

use super::HfBackend;
use crate::errors::{check_etag, not_found_error};
use crate::http::{COMMIT_REQUEST_TIMEOUT, MutationSend};
use crate::{api, parse};

/// How many commits are sent, each naming the branch head read just before
/// it, before a branch whose head keeps moving is reported as too busy. Every
/// commit after the first is a re-arm on a stale `parentCommit`: it re-reads
/// the head and judges the precondition there again, so the bound is a
/// correctness bound as much as a cost bound: a precondition that stopped
/// holding is reported, never retried past.
pub(super) const MAX_PARENT_COMMIT_ATTEMPTS: u32 = 3;

/// How much of a `400` or `409` commit answer's body is read to recognise a
/// refusal the Hub states in words. Such a refusal is a few hundred bytes; a
/// longer body is not read as one.
const REFUSAL_BODY_LIMIT: usize = 16 * 1024;

/// What the caller asked the destination to be before the commit applies.
#[derive(Clone, Debug)]
pub(super) enum Precondition {
    /// Overwrite whatever is there, or nothing.
    None,
    /// The path must not exist (`IfDestExists::Fail`).
    Absent,
    /// The path must exist with exactly this etag (`MatchEtag`, `if_match`).
    Etag(String),
}

impl Precondition {
    /// Whether the precondition alone pins the commit to the branch head it
    /// was judged at: a write without one sends no `parentCommit`. A delete
    /// names the head whatever its precondition (see `prepare_delete`).
    pub(super) fn guards(&self) -> bool {
        !matches!(self, Precondition::None)
    }
}

/// What the destination's absence at a re-armed head means to the
/// operation: a write judges it against its precondition like any other
/// state, a delete has nothing left to do.
#[derive(Clone, Copy, Debug)]
pub(super) enum AbsentAtRearm {
    Judge,
    Done,
}

/// The log target of the event a refused commit records.
const BACKEND_LOG_TARGET: &str = "ovstorage.huggingface.backend";

/// How the object a commit names reached the LFS store on this operation.
#[derive(Clone, Copy, Debug)]
pub(super) enum LfsArrival {
    /// The LFS batch offered an upload and the write sent the bytes.
    Uploaded,
    /// The LFS batch offered no upload: the store answered that it holds
    /// the object, and the write sent it nothing.
    AlreadyHeld,
    /// The write streamed the content to the Xet store; no LFS batch ran.
    Xet,
    /// A copy or a rename: the commit names the object the source entry
    /// names, and nothing was uploaded.
    Copied,
}

impl LfsArrival {
    /// The value of the `lfs.source` field.
    fn name(self) -> &'static str {
        match self {
            LfsArrival::Uploaded => "uploaded",
            LfsArrival::AlreadyHeld => "already held",
            LfsArrival::Xet => "xet",
            LfsArrival::Copied => "copied",
        }
    }
}

/// The object a commit names in the LFS store, kept for the event a commit
/// refused for that object records.
#[derive(Clone, Copy, Debug)]
pub(super) struct LfsNamed<'a> {
    pub(super) oid: &'a str,
    pub(super) size: u64,
    pub(super) arrival: LfsArrival,
}

/// What the Hub's missing-LFS-object refusal carried, already rendered for
/// a log event: the Hub's own text travels no further than this.
#[derive(Debug)]
pub(super) struct LfsRefusal {
    status: u16,
    /// The answer's `x-request-id`, as [`api::hub_header_for_log`] renders
    /// it: what the Hub's operators look an answer up by.
    request_id: Option<String>,
    /// The refusal's text, as [`api::missing_lfs_object_refusal_for_log`] renders it.
    reason: Option<String>,
}

/// The inputs of one bounded commit loop; the body is built per attempt
/// from the parent the attempt names.
pub(super) struct Rearm<'a> {
    pub(super) op: &'static str,
    pub(super) revision: &'a str,
    pub(super) path: &'a str,
    pub(super) precondition: &'a Precondition,
    /// The head the destination was judged at, named as `parentCommit`;
    /// `None` only for an unguarded write, which the Hub applies on any
    /// head. A delete always names one, so a path that became a directory
    /// under it answers `412` and is judged again here, never deleted.
    pub(super) parent: Option<String>,
    pub(super) absent: AbsentAtRearm,
    /// The LFS object the commit's `lfsFile` line names; `None` for a
    /// commit without one, whose refusal for a missing LFS object is
    /// recorded with `lfs.source` `none` and no object.
    pub(super) lfs: Option<LfsNamed<'a>>,
    pub(super) cancel: Option<&'a CancellationToken>,
}

/// How the commit loop ended.
pub(super) enum CommitLoop {
    Committed(api::CommitResponse),
    /// `404` naming `EntryNotFound`.
    EntryMissing,
    /// The answer was lost; the caller reconciles.
    Lost(Error),
    /// A re-arm found the destination gone and the operation reads that as
    /// its post-condition (see [`AbsentAtRearm::Done`]).
    Gone,
    /// The Hub refused the commit as binary content and committed nothing
    /// (see [`CommitSend::InlineRefused`]); the caller decides what follows.
    InlineRefused,
}

/// How the Hub answered a commit POST.
pub(super) enum CommitSend {
    Committed(api::CommitResponse),
    /// `412`: the branch moved past the `parentCommit` the commit named.
    StaleParent,
    /// `404` with `x-error-code: EntryNotFound`: the commit named an entry
    /// the branch no longer has.
    EntryMissing,
    /// The request left and no answer came back; the Hub may have applied it.
    Lost(Error),
    /// `400` opening with the binary-content words: the Hub will not store
    /// the inline `file` line's content as a regular blob. Nothing was
    /// committed.
    InlineRefused,
    /// `409` in the occupied-path shape: the Hub reports a path the commit
    /// creates as occupied. Nothing was committed. Carries the generic
    /// mapped error.
    PathOccupied(Error),
    /// `400` opening with the missing-LFS-object words: an `lfsFile` line
    /// names an object the repository's LFS store does not hold. Nothing was
    /// committed. Every caller answers it in words of its own and records
    /// it with [`log_lfs_object_missing`].
    LfsObjectMissing(LfsRefusal),
    /// Any other answer that is neither a success nor a `5xx`: the status
    /// and the generic mapped error. A caller that must tell an answered
    /// commit from one that never left (`Err` from
    /// [`HfBackend::post_commit`]) reads it here.
    Refused {
        status: u16,
        error: Error,
    },
}

impl HfBackend {
    /// The commit sha `revision` points at now.
    pub(super) async fn head_sha(&self, revision: &str) -> Result<String> {
        self.fetch_revision_sha(revision).await?.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "Hugging Face revision did not resolve to a commit",
            )
        })
    }

    /// The entry at `path` on `revision`, or `None` when the path is absent,
    /// without the Hub's per-entry commit facts: what a precondition, a
    /// reconciliation and a list-target classification judge is the entry's
    /// kind and identity, and the lookup runs before anything is committed.
    /// An entry for some other path is refused rather than used: a
    /// precondition judged, or a list target classified, against the wrong
    /// object would answer for the one asked about.
    pub(super) async fn destination(
        &self,
        revision: &str,
        path: &str,
    ) -> Result<Option<api::TreeEntry>> {
        self.entry_at(revision, path, false).await
    }

    /// The entry at `path` on the commit a write made, with the Hub's
    /// last-commit facts (`expand: true`) that supply the entry's version,
    /// modification time and commit metadata. The path was touched by that
    /// commit, so the Hub's walk for them ends at the commit asked about.
    pub(super) async fn committed_entry(
        &self,
        commit_oid: &str,
        path: &str,
    ) -> Result<Option<api::TreeEntry>> {
        self.entry_at(commit_oid, path, true).await
    }

    /// One paths-info lookup of `path` on `revision`, `expand` asking for
    /// the entry's last-commit facts. An entry for some other path is
    /// refused rather than used.
    async fn entry_at(
        &self,
        revision: &str,
        path: &str,
        expand: bool,
    ) -> Result<Option<api::TreeEntry>> {
        let entry = self
            .paths_info(revision, path, expand)
            .await?
            .into_iter()
            .next();
        if let Some(entry) = &entry
            && entry.path != path
        {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info answered for a different path than the one asked",
            ));
        }
        Ok(entry)
    }

    /// Judge `precondition` against what is at the destination, for every
    /// mutation that looked the destination up: a guarded write, and a
    /// delete whether guarded or not. The entry's kind is gated first,
    /// whatever the precondition. A directory is refused because a file
    /// operation cannot replace or remove a tree. An entry of any other kind
    /// is refused because this plugin cannot tell whether it is a file to
    /// judge or a tree to protect, so neither a precondition nor an
    /// unguarded `deletedFile` is applied to it.
    pub(super) fn check_precondition(
        &self,
        entry: Option<&api::TreeEntry>,
        precondition: &Precondition,
        op: &str,
    ) -> Result<()> {
        if let Some(entry) = entry {
            match entry.entry_type.as_str() {
                "file" => {}
                "directory" => {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        format!("{op} target is a directory"),
                    ));
                }
                _ => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        format!("{op} target has an entry type this plugin does not recognise"),
                    ));
                }
            }
        }
        match (precondition, entry) {
            (Precondition::None, _) | (Precondition::Absent, None) => Ok(()),
            (Precondition::Absent, Some(_)) => Err(Error::new(
                ErrorCode::AlreadyExists,
                "Hugging Face path already exists and the write asked for a fresh object",
            )),
            (Precondition::Etag(_), None) => Err(not_found_error(self.is_anonymous(), None)),
            (Precondition::Etag(expected), Some(entry)) => {
                check_etag(Some(expected), parse::entry_etag(entry).as_deref())
            }
        }
    }

    /// Send one NDJSON commit on `revision` and classify the answer. `Err`
    /// is a commit that never left; every answer the Hub gave is `Ok`. A
    /// `412` and an `EntryNotFound` `404` are read before the generic status
    /// map, which would otherwise turn them into a `PreconditionFailed` with
    /// no identity and a plain `NotFound`. A `400` whose `x-error-message`
    /// header or body `error` string opens with the Hub's binary-content
    /// words is the refusal of an inline `file` line, and one that opens
    /// with its missing-LFS-object words the refusal of an `lfsFile` line,
    /// not a malformed request. A `409` that opens and closes with the
    /// Hub's words for an occupied path is told from any other `409`. Every
    /// other refusal carries its status beside the generic map's error. A
    /// `5xx`, and a `2xx` whose body this plugin cannot read, are lost
    /// answers too: the Hub's gateways answer for a commit the Hub may still
    /// be applying, and the generic map would hand a retry wrapper a
    /// retryable code for a commit whose fate is unknown.
    pub(super) async fn post_commit(&self, revision: &str, body: Vec<u8>) -> Result<CommitSend> {
        let request = self
            .direct
            .post(api::commit_url(&self.config, revision))
            .header(reqwest::header::CONTENT_TYPE, api::NDJSON_CONTENT_TYPE)
            .body(body);
        match self.send_mutation(request, COMMIT_REQUEST_TIMEOUT).await {
            MutationSend::NotSent(error) => Err(error),
            MutationSend::Lost(error) => Ok(CommitSend::Lost(error)),
            MutationSend::Answered(response) => {
                let status = response.status().as_u16();
                if status == 412 {
                    return Ok(CommitSend::StaleParent);
                }
                if status == 404
                    && api::error_code_header(response.headers()).as_deref()
                        == Some("EntryNotFound")
                {
                    return Ok(CommitSend::EntryMissing);
                }
                if status == 400 {
                    let refused = self.map_response(status, Some(response.headers()));
                    let headers = response.headers().clone();
                    let body = refusal_body(response).await;
                    if api::is_binary_refusal(&headers, &body) {
                        return Ok(CommitSend::InlineRefused);
                    }
                    if api::is_missing_lfs_object_refusal(&headers, &body) {
                        return Ok(CommitSend::LfsObjectMissing(LfsRefusal {
                            status,
                            request_id: headers
                                .get("x-request-id")
                                .map(|value| api::hub_header_for_log(value.as_bytes())),
                            reason: api::missing_lfs_object_refusal_for_log(&headers, &body),
                        }));
                    }
                    return Ok(CommitSend::Refused {
                        status,
                        error: refused,
                    });
                }
                if status == 409 {
                    let error = self.map_response(status, Some(response.headers()));
                    let headers = response.headers().clone();
                    let body = refusal_body(response).await;
                    if api::is_path_occupied_refusal(&headers, &body) {
                        return Ok(CommitSend::PathOccupied(error));
                    }
                    return Ok(CommitSend::Refused { status, error });
                }
                if (500..=599).contains(&status) {
                    let error = self.map_response(status, Some(response.headers()));
                    return Ok(CommitSend::Lost(error));
                }
                if !(200..300).contains(&status) {
                    let error = self.map_response(status, Some(response.headers()));
                    return Ok(CommitSend::Refused { status, error });
                }
                // A success whose body cannot be read, or whose commit id is
                // not one, is still a success the Hub recorded: the answer is
                // lost to this plugin, not the commit, so it is reconciled
                // rather than reported as a failure a retry would repeat.
                match self.decode_json::<api::CommitResponse>(response).await {
                    Ok(committed) if parse::is_commit_sha(&committed.commit_oid) => {
                        Ok(CommitSend::Committed(committed))
                    }
                    Ok(_) => Ok(CommitSend::Lost(Error::new(
                        ErrorCode::Internal,
                        "Hugging Face commit answer carried no commit id",
                    ))),
                    Err(error) => Ok(CommitSend::Lost(error)),
                }
            }
        }
    }
}

impl HfBackend {
    /// The bounded compare-and-swap loop a `write` and a `delete` commit
    /// through. Cancellation is checked before each send and never
    /// interrupts one; a `412` re-reads the head, judges the precondition
    /// there again (or, for an operation whose post-condition an absent
    /// destination already satisfies, stops) and names the new head; the
    /// bound reports `Conflict`. `build` spells the commit for the parent an
    /// attempt names. A commit the Hub refuses because its LFS store does
    /// not hold an object the commit names is [`named_object_missing`] when
    /// the operation's own `lfsFile` line names one, a refusal the whole
    /// operation repeated cures, and [`object_missing`] otherwise; either is
    /// recorded by [`log_lfs_object_missing`]. A
    /// refusal the Hub states in words only a `copy` or a `rename` acts on,
    /// and any other refused status, is the generic map's error for that
    /// status.
    pub(super) async fn commit_with_rearm(
        &self,
        rearm: Rearm<'_>,
        build: impl Fn(Option<&str>) -> Vec<u8>,
    ) -> Result<CommitLoop> {
        let mut parent = rearm.parent;
        for attempt in 1..=MAX_PARENT_COMMIT_ATTEMPTS {
            refuse_if_cancelled(rearm.cancel)?;
            match self
                .post_commit(rearm.revision, build(parent.as_deref()))
                .await?
            {
                CommitSend::Committed(response) => return Ok(CommitLoop::Committed(response)),
                CommitSend::EntryMissing => return Ok(CommitLoop::EntryMissing),
                CommitSend::Lost(lost) => return Ok(CommitLoop::Lost(lost)),
                CommitSend::InlineRefused => return Ok(CommitLoop::InlineRefused),
                CommitSend::LfsObjectMissing(refusal) => {
                    let error = match rearm.lfs {
                        Some(_) => named_object_missing(rearm.op),
                        None => object_missing(rearm.op),
                    };
                    log_lfs_object_missing(rearm.op, rearm.path, rearm.lfs, &refusal, &error);
                    return Err(error);
                }
                CommitSend::PathOccupied(error) | CommitSend::Refused { error, .. } => {
                    return Err(error);
                }
                CommitSend::StaleParent => {
                    if attempt == MAX_PARENT_COMMIT_ATTEMPTS {
                        return Err(branch_busy(rearm.op));
                    }
                    let head = self.head_sha(rearm.revision).await?;
                    let entry = self.destination(&head, rearm.path).await?;
                    if entry.is_none() && matches!(rearm.absent, AbsentAtRearm::Done) {
                        return Ok(CommitLoop::Gone);
                    }
                    self.check_precondition(entry.as_ref(), rearm.precondition, rearm.op)?;
                    parent = Some(head);
                }
            }
        }
        Err(branch_busy(rearm.op))
    }
}

/// The body of a `400` or `409` commit answer, up to
/// [`REFUSAL_BODY_LIMIT`]. A body that cannot be read, or one past the limit,
/// reads as empty, which leaves the `x-error-message` header as the only
/// signal. The bytes are tested for a refusal's words and, for a missing LFS
/// object, rendered for its log event; they go nowhere else.
async fn refusal_body(mut response: reqwest::Response) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= REFUSAL_BODY_LIMIT => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return body,
            Ok(Some(_)) | Err(_) => return Vec::new(),
        }
    }
}

/// Record a commit the Hub refused because its LFS store does not hold an
/// object the commit names: one event on [`BACKEND_LOG_TARGET`] carrying
/// the operation, the answer's status and the Hub's id for the request,
/// the path the operation writes, the object's sha256 and size, how the
/// object reached the store on this operation, and the Hub's text. The Hub
/// judges the refusal, whatever lines the commit carried, so `named` is
/// `None` for a commit that names no LFS object the operation knows (an
/// inline write, a delete, a rename of a regular file or of an LFS file
/// whose object id is not a sha256): `lfs.source` is then `none`, `lfs.oid`
/// empty and `lfs.size` absent. The
/// error returned to the caller carries none of that, so this event is the
/// only record of whether the LFS batch had offered an upload for the
/// object. `warn` when `outcome` is `Internal`, the answer of a commit that
/// names no LFS object the operation knows; `debug` for a write's
/// `Transient`, one attempt's refusal that a repeat may still land, and for
/// a copy's or a rename's `NotFound`, an outcome the caller acts on.
pub(super) fn log_lfs_object_missing(
    op: &str,
    path: &str,
    named: Option<LfsNamed<'_>>,
    refusal: &LfsRefusal,
    outcome: &Error,
) {
    // The Hub-supplied values and the path are recorded with `%`: a
    // formatter writes a string field as `Debug` does, which doubles the
    // backslash of an escape.
    macro_rules! refused_commit_event {
        ($level:ident) => {
            tracing::$level!(
                target: BACKEND_LOG_TARGET,
                plugin = "huggingface",
                commit.op = op,
                commit.status = refusal.status,
                commit.request_id = %refusal.request_id.as_deref().unwrap_or(""),
                lfs.path = %api::hub_text_for_log(path),
                lfs.oid = named.map(|named| named.oid).unwrap_or(""),
                lfs.size = named.map(|named| named.size),
                lfs.source = named.map(|named| named.arrival.name()).unwrap_or("none"),
                lfs.reason = %refusal.reason.as_deref().unwrap_or(""),
                "huggingface commit: the Hub answered that its LFS store does not hold an \
                 object the commit names"
            )
        };
    }
    if outcome.code() == ErrorCode::Internal {
        refused_commit_event!(warn);
    } else {
        refused_commit_event!(debug);
    }
}

/// The refusal for a commit loop whose caller cancelled before a send: the
/// one moment in the commit phase cancellation is honoured, named as such.
pub(super) fn refuse_if_cancelled(cancel: Option<&CancellationToken>) -> Result<()> {
    if cancel.is_some_and(|token| token.is_cancelled()) {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "cancelled before the commit was sent",
        ));
    }
    Ok(())
}

/// The answer when the branch head moved on every attempt: the commit was
/// never applied, and the caller decides whether to try again.
pub(super) fn branch_busy(op: &str) -> Error {
    Error::new(
        ErrorCode::Conflict,
        format!(
            "Hugging Face branch head moved {MAX_PARENT_COMMIT_ATTEMPTS} times during the {op}; \
             the commit was not applied"
        ),
    )
    .with_next_action(format!("repeat the {op} when the branch is quieter"))
}

/// The answer when the Hub refuses a commit as binary content and no LFS
/// upload can stand in for it. The request was well formed; the repository
/// will not carry the content inline.
pub(super) fn binary_content_refused(op: &str) -> Error {
    Error::new(
        ErrorCode::Unsupported,
        format!(
            "Hugging Face refused the {op}: the commit carries binary content the repository \
             stores only through LFS (HTTP 400)"
        ),
    )
    .with_next_action(
        "track the path with LFS in the repository's .gitattributes, then repeat the operation",
    )
}

/// The answer when the Hub refuses a commit because its LFS store does not
/// hold the object the operation's own `lfsFile` line names: `Transient`.
/// The object was in the store when the commit was built (the write
/// uploaded it, or the LFS batch answered that the store held it), so the
/// case this stands for is the one seen live: the object was deleted from
/// the repository's LFS store between that moment and the commit, after
/// which the same commit posted again was refused again, the batch offered
/// an upload again, and the whole write repeated uploaded the object and
/// landed. Nothing was committed, so the retryable code asks for
/// the whole operation to be repeated under the preconditions it was given.
/// The Hub sends the same text for an object that never reached its store,
/// which a repeat does not cure, so the message says what the Hub reported
/// and not why. The next action is [`object_missing`]'s.
pub(super) fn named_object_missing(op: &str) -> Error {
    Error::new(
        ErrorCode::Transient,
        format!(
            "Hugging Face did not find the object the commit names in its LFS store (HTTP \
             400) and committed nothing; repeating the {op} uploads it again"
        ),
    )
    .with_next_action(format!(
        "repeat the {op}; if a streamed write is refused this way again, write the content as \
         bytes or from a local file"
    ))
}

/// The answer when the Hub refuses, because its LFS store does not hold an
/// object, a commit that names no LFS object the operation knows: an inline
/// write, a delete. Nothing was committed, and the operation has no upload
/// a repeat would make, so it fails closed. The next action names the sized
/// route for a streamed write: that route uploads through Git LFS and does
/// not depend on the registration a streamed upload made.
pub(super) fn object_missing(op: &str) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!(
            "Hugging Face refused the {op}: its LFS store does not hold the object the commit \
             names (HTTP 400); nothing was committed"
        ),
    )
    .with_next_action(format!(
        "repeat the {op}; if a streamed write is refused this way again, write the content as \
         bytes or from a local file"
    ))
}

/// The answer when a guarded commit's response was lost. The branch head is
/// not consulted: under `IfDestExists::Fail` or `MatchEtag`, a head that
/// shows the written bytes is equally the work of a competing writer of the
/// same bytes under the same precondition, whose commit won while this one's
/// `412` was lost, and crediting it would report two successes for one
/// exclusive create or one compare-and-swap. Nothing the Hub exposes tells
/// the two commits apart, so with no evidence that this attempt applied the
/// answer is `CommitAmbiguous`, never `Transient`.
pub(super) fn guarded_commit_ambiguous(op: &str, path: &str, lost: &Error) -> Error {
    Error::new(
        ErrorCode::CommitAmbiguous,
        format!(
            "Hugging Face {op} of '{path}' may or may not have been committed: the commit \
             answer was lost ({}) and, under a precondition, the branch head cannot tell this \
             commit from a concurrent one with the same content",
            lost.message()
        ),
    )
    .with_next_action(format!(
        "stat '{path}' on the branch; its content may come from this {op} or from a concurrent \
         one, so repeat the {op} only under a precondition judged on the state found"
    ))
}

/// The answer when an unguarded commit's response was lost and the branch
/// head does not show it: never `Transient`, which a retry wrapper would
/// replay into a second commit should the first have landed after all.
pub(super) fn commit_ambiguous(op: &str, path: &str, lost: &Error) -> Error {
    Error::new(
        ErrorCode::CommitAmbiguous,
        format!(
            "Hugging Face {op} of '{path}' may or may not have been committed: the commit \
             answer was lost ({}) and the branch head does not show it",
            lost.message()
        ),
    )
    .with_next_action(format!(
        "stat '{path}' on the branch to learn whether the commit landed before repeating the {op}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal no LFS upload can answer is a backend limit, not the
    /// caller's argument: `Unsupported`, in the plugin's own words, naming
    /// the status and what to do, and none of the Hub's text.
    #[test]
    fn binary_content_refused_is_unsupported_in_fixed_words_with_a_next_action() {
        for op in ["write", "delete"] {
            let error = binary_content_refused(op);
            assert_eq!(error.code(), ErrorCode::Unsupported);
            assert_eq!(
                error.message(),
                format!(
                    "Hugging Face refused the {op}: the commit carries binary content the \
                     repository stores only through LFS (HTTP 400)"
                )
            );
            let rendered = format!("{error:?}");
            for hub_text in [
                api::BINARY_REFUSAL_OPENING,
                "Your push",
                "huggingface.co/docs",
                "Offending",
                "refs/heads",
            ] {
                assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
            }
            assert_eq!(
                error.next_action(),
                Some(
                    "track the path with LFS in the repository's .gitattributes, then repeat \
                     the operation"
                )
            );
        }
    }

    /// The refusal of an `lfsFile` line whose object the store does not
    /// hold is the plugin's own answer: `Transient`, in fixed words naming
    /// the status, that nothing was committed and that a repeat uploads the
    /// object, with what to do next, no cause and none of the Hub's text.
    #[test]
    fn a_missing_object_the_commit_names_is_transient_in_fixed_words() {
        let error = named_object_missing("write");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.code().retryable());
        assert_eq!(
            error.message(),
            "Hugging Face did not find the object the commit names in its LFS store (HTTP 400) \
             and committed nothing; repeating the write uploads it again"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "repeat the write; if a streamed write is refused this way again, write the \
                 content as bytes or from a local file"
            )
        );
        let rendered = format!("{error:?}");
        for word in ["deleted", "no longer", "removed"] {
            assert!(!rendered.contains(word), "names a cause: {rendered}");
        }
        for hub_text in [
            api::LFS_OBJECT_MISSING_OPENING,
            "Your push",
            "LFS pointer",
            "Offending",
            "refs/heads",
        ] {
            assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
        }
    }

    /// The same refusal of a commit that names no LFS object fails closed:
    /// `Internal`, in fixed words naming the status and that nothing was
    /// committed, with what to do next, and none of the Hub's text.
    #[test]
    fn a_missing_object_no_line_names_is_internal_in_fixed_words() {
        let error = object_missing("write");
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            error.message(),
            "Hugging Face refused the write: its LFS store does not hold the object the commit \
             names (HTTP 400); nothing was committed"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "repeat the write; if a streamed write is refused this way again, write the \
                 content as bytes or from a local file"
            )
        );
        let rendered = format!("{error:?}");
        for hub_text in [
            api::LFS_OBJECT_MISSING_OPENING,
            "Your push",
            "LFS pointer",
            "Offending",
            "refs/heads",
        ] {
            assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
        }
    }
}
