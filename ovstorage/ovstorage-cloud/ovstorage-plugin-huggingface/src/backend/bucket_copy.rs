// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket `copy` and `rename` within one bucket. A copy reads the
//! source's xet hash with paths-info and posts one `copyFile` line binding
//! the destination path to that hash: the content is already in the Hub's
//! Xet storage, so no write token is fetched and nothing is uploaded. The
//! destination is reported as bound when the Hub's answer counts the line
//! as succeeded; an accepted answer that counts none is settled by the
//! destination's read-back, and a read-back that does not show the copied
//! hash there fails the copy as `Internal`, with the source untouched. A
//! rename is that copy followed by a `deleteFile` line for the source, in a
//! second batch posted only once the destination is confirmed bound to the
//! copied hash, on the same two grounds: the first answer's count, else the
//! destination's read-back. A batch is not transactional, and nothing says
//! a failed copy line holds back a delete line beside it, so one batch
//! carrying both could remove the source's name without having bound the
//! destination's.
//!
//! The `copyFile` line names content, and the Hub refuses it when no object
//! it serves in the bucket holds that content any more. The hash was the
//! source's when the lookup read it, so a copy or rename refused that way
//! looks the source up once more: a source that is gone was deleted after
//! the first lookup, and the operation is `NotFound`; a source still
//! listed leaves it `Transient`, to be repeated from the lookup. Nothing is
//! bound and the source is untouched in both.
//!
//! Refusals come in the order that spends the least: the address pins, the
//! address shapes, the same object at both ends, and the options are judged
//! before any request; the source lookup follows. The destination is never
//! looked up: a copy overwrites, as a write does. Neither operation takes a
//! precondition on the destination, since the batch endpoint judges none. A
//! copy's `if_source` is compared with the source's xet hash, the etag a
//! bucket file reports; the comparison is sound because the `copyFile` line
//! names the hash that was compared and no source path, so what lands at the
//! destination is the compared content or nothing. A rename refuses
//! `if_source`: its delete of the source is unguarded.
//!
//! Cancellation is honoured through the preparation and before the first
//! batch is sent. A batch in flight is settled, and a rename whose copy is
//! confirmed sends its delete regardless: stopping there would leave both
//! names. The delete is confirmed by its answer counting the line as
//! succeeded, or, for an accepted answer that counts none, by a paths-info
//! lookup that shows no file at the source. A rename whose delete is not
//! confirmed after the copy landed is `CommitAmbiguous`: a delete batch
//! that fails or whose answer is lost, and an uncounted one whose lookup
//! lists the source or does not settle it. Every failure before that point
//! reports its own error, with the source untouched. That includes a copy
//! batch the Hub answers as a success while counting no operation as
//! succeeded, when the read-back does not show the destination carrying
//! the copied hash: the destination is not known to be bound, so the
//! delete is not sent and the rename is `Internal`.

use std::time::SystemTime;

use ovstorage_plugin::*;
use tracing::Instrument;

use super::HfBackend;
use super::bucket_write::{
    AfterUncountedDelete, BatchAccepted, BatchFailure, BatchOp, epoch_millis, refuse_if_cancelled,
};
use crate::api;
use crate::config::PINNED_VERSION_KEYS;
use crate::errors::{check_etag, not_found_error};

/// Which two-address operation a preparation serves: its name in messages.
#[derive(Clone, Copy)]
pub(super) enum Transfer {
    Copy,
    Rename,
}

impl Transfer {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Rename => "rename",
        }
    }
}

/// A copy or rename past its refusals: both paths and the source's facts.
struct TransferPlan {
    source_path: String,
    dest_path: String,
    xet_hash: String,
    /// The source entry's size, when paths-info reported one.
    size: Option<u64>,
}

impl HfBackend {
    /// One object copy within the bucket: the refusals and the source
    /// lookup under the caller's cancellation, a cancellation check, one
    /// `copyFile` batch stamped with the copy's own clock, then the
    /// destination's read-back. The result describes the destination: the
    /// entry the bucket shows when it carries the copied hash, else the
    /// committed facts with the source's size. Those facts are reported
    /// only for a line the Hub's answer counts as succeeded. An accepted
    /// answer whose `succeeded` count is zero does not say the destination
    /// is bound, so the read-back alone confirms it: the copy completes
    /// when the bucket shows the destination carrying the copied hash, and
    /// is [`copy_unconfirmed`] when the read-back shows nothing, shows
    /// other content, or is refused. `options.message` is dropped: a bucket
    /// batch has no annotation slot.
    ///
    /// The copy is replayable: each request is idempotent and the line
    /// names content by hash, so a replay looks the source up again and
    /// binds the destination to what it finds, then judges that answer by
    /// the same rule. [`copy_unconfirmed`] is `Internal`, which no recovery
    /// or retry layer replays. A line refused because the Hub did not find
    /// the content in the bucket is settled by [`Self::bind_destination`].
    pub(crate) async fn bucket_copy(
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
            let plan = race_cancel(
                cancel.as_ref(),
                self.prepare_transfer(
                    Transfer::Copy,
                    &source.resolved_address,
                    &destination,
                    options.if_source.as_deref(),
                    &options.if_dest,
                ),
            )
            .await?;
            refuse_if_cancelled(cancel.as_ref(), "before the batch was sent")?;
            let mtime_ms = epoch_millis(SystemTime::now());
            let copied = self.bind_destination(&plan, mtime_ms).await?;
            // A caller may delete the source on the strength of this result,
            // so a line the answer does not count as succeeded is reported
            // as bound only when the bucket shows the copied hash there.
            if copied.succeeded == 0 {
                return self
                    .bucket_read_back(&destination, &plan.dest_path, &plan.xet_hash)
                    .await
                    .map(|info| WriteStep::Done(WriteResult { info }))
                    .map_err(|error| {
                        tracing::debug!(
                            plugin = "huggingface",
                            error.code = ?error.code(),
                            "huggingface bucket copy: the batch answer counts no line as \
                             applied and the read-back does not show the copied hash"
                        );
                        copy_unconfirmed()
                    });
            }
            Ok(WriteStep::Done(
                self.bucket_written_info(
                    &destination,
                    &plan.dest_path,
                    &plan.xet_hash,
                    plan.size,
                    mtime_ms,
                    "copy",
                )
                .await,
            ))
        }
        .instrument(span)
        .await
    }

    /// One object rename within the bucket, as two batches: the `copyFile`
    /// line for the destination and, once the destination is confirmed
    /// bound to the copied hash, the `deleteFile` line for the source.
    ///
    /// The copy is confirmed by its answer counting the line as succeeded.
    /// An accepted answer whose `succeeded` count is zero is settled by the
    /// destination's read-back, the one a copy makes: the delete is sent
    /// when the bucket shows the destination carrying the copied hash, and
    /// the rename is [`rename_copy_unconfirmed`] when the read-back shows
    /// nothing, shows other content, or is refused. That failure, like
    /// every other up to and including the copy batch, leaves the source
    /// untouched; a copy line refused because the Hub did not find the
    /// content in the bucket is settled by [`Self::bind_destination`].
    ///
    /// Once the copy is confirmed the delete is sent whatever the caller's
    /// cancellation says. It is confirmed by its answer counting the line
    /// as succeeded; an accepted answer whose count is zero is settled by
    /// one paths-info lookup of the source ([`Self::rename_source_gone`]),
    /// and the rename completes when that lookup names no file there. A
    /// delete batch that fails, a lost answer included, and an uncounted
    /// one the lookup does not show gone are [`rename_half_done`].
    /// `options.message` is dropped: a bucket batch has no annotation slot.
    pub(crate) async fn bucket_rename(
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
            let plan = race_cancel(
                cancel.as_ref(),
                self.prepare_transfer(
                    Transfer::Rename,
                    &source.resolved_address,
                    &destination,
                    options.if_source.as_deref(),
                    &options.if_dest,
                ),
            )
            .await?;
            refuse_if_cancelled(cancel.as_ref(), "before the batch was sent")?;
            let mtime_ms = epoch_millis(SystemTime::now());
            let copied = self.bind_destination(&plan, mtime_ms).await?;
            // The delete removes the source's only name, so listing no failure
            // is not enough: the answer must count the line as succeeded, or the
            // bucket must show the destination carrying the copied hash.
            if copied.succeeded == 0
                && let Err(error) = self
                    .bucket_read_back(&destination, &plan.dest_path, &plan.xet_hash)
                    .await
            {
                tracing::debug!(
                    plugin = "huggingface",
                    error.code = ?error.code(),
                    "huggingface bucket rename: the copy batch answer counts no line as \
                     applied and the read-back does not show the copied hash; the delete is \
                     not sent"
                );
                return Err(rename_copy_unconfirmed());
            }
            // The destination is bound: the delete goes out without a cancellation check.
            let deleted = self
                .bucket_batch(
                    api::bucket_delete_file_line(&plan.source_path),
                    &plan.source_path,
                    BatchOp::Delete,
                )
                .await;
            // Listing no failure does not say the source's name is gone either:
            // an answer that counts no line is settled by the source's lookup.
            let unconfirmed = match deleted {
                Ok(deleted) if deleted.succeeded > 0 => return Ok(()),
                Ok(_) => match self.rename_source_gone(&plan.source_path).await {
                    Ok(()) => return Ok(()),
                    Err(error) => error,
                },
                Err(error) => error,
            };
            tracing::debug!(
                plugin = "huggingface",
                error.code = ?unconfirmed.code(),
                "huggingface bucket rename: the copy landed and the delete of the source was \
                 not confirmed"
            );
            Err(rename_half_done(
                &plan.source_path,
                &plan.dest_path,
                &plan.xet_hash,
                &unconfirmed,
            ))
        }
        .instrument(span)
        .await
    }

    /// The `copyFile` batch binding the plan's destination to the hash the
    /// source lookup read. A line the Hub refuses because it did not find
    /// that content in the bucket is settled by one more lookup of the
    /// source, the one a repeat of the operation would begin with. A source
    /// that lookup confirms gone was deleted after the first one, so the
    /// operation is the `NotFound` a missing source answers. Every other
    /// outcome leaves the refusal's `Transient`: the source is listed, with
    /// this content or with other content, or the lookup did not settle it,
    /// whatever code its own failure carries. A source still
    /// listed with this content was seen when the Hub had accepted its
    /// `addFile` line while deleting the last other object holding the same
    /// content; the Hub then served it to no read and no copy until the
    /// content was uploaded again, so a repeat alone does not cure it and
    /// the error names no cause.
    async fn bind_destination(&self, plan: &TransferPlan, mtime_ms: u64) -> Result<BatchAccepted> {
        let line = api::bucket_copy_file_line(
            &plan.dest_path,
            &plan.xet_hash,
            mtime_ms,
            &self.config.repo_id,
        );
        let class = match self
            .bucket_batch_line(line, &plan.dest_path, BatchOp::Copy)
            .await
        {
            Ok(accepted) => return Ok(accepted),
            Err(BatchFailure::Failed(error)) => return Err(error),
            Err(BatchFailure::Refused(class)) => class,
        };
        if class == api::BucketBatchFailureClass::ContentNotInSource
            && self.source_confirmed_gone(&plan.source_path).await
        {
            return Err(not_found_error(self.is_anonymous(), None));
        }
        Err(BatchOp::Copy.refused(class))
    }

    /// Whether the lookup [`Self::transfer_source`] makes shows nothing at
    /// `path`: paths-info answers with no entry and the prefix probe finds
    /// no object under it. A request of the two that fails confirms
    /// nothing, whatever code the status mapper gives the failure: a
    /// redirect is mapped to `NotFound` and says nothing about the source.
    async fn source_confirmed_gone(&self, path: &str) -> bool {
        matches!(self.bucket_paths_info(path).await, Ok(entries) if entries.is_empty())
            && matches!(self.bucket_prefix_exists(path).await, Ok(false))
    }

    /// What settles a rename's delete batch the Hub accepted while counting
    /// no line as succeeded: one paths-info lookup of the source. paths-info
    /// names files only, so an empty answer says no file is at the source,
    /// which is what the delete was sent for, and is `Ok`. Every other
    /// outcome is the reason the delete stays unconfirmed, as the sentence
    /// [`rename_half_done`] quotes: an entry for the source path, an answer
    /// naming some other path, and a lookup the Hub refuses or whose answer
    /// is lost. The lookup's own error is logged and not quoted.
    async fn rename_source_gone(&self, source_path: &str) -> Result<()> {
        match self.bucket_after_uncounted_delete(source_path).await {
            AfterUncountedDelete::Gone => Ok(()),
            AfterUncountedDelete::LookupFailed(error) => {
                tracing::debug!(
                    plugin = "huggingface",
                    error.code = ?error.code(),
                    "huggingface bucket rename: the lookup of the source after an uncounted \
                     delete failed"
                );
                Err(Error::new(
                    ErrorCode::Internal,
                    "Hugging Face answered the Storage Bucket delete batch without reporting \
                     its line as applied, and the lookup of the source failed",
                ))
            }
            AfterUncountedDelete::Listed(_) => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face answered the Storage Bucket delete batch without reporting its \
                 line as applied, and paths-info lists the source path",
            )),
            AfterUncountedDelete::OtherPath => Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face answered the Storage Bucket delete batch without reporting its \
                 line as applied, and paths-info answered for a different path than the source",
            )),
        }
    }

    /// The refusals, in the order that spends the least, then the source
    /// lookup. Before any request: a pinned destination, and for a rename a
    /// pinned source (any other modifier on either address is refused by the
    /// address parser); an address naming the bucket root or a directory;
    /// the same path at both ends, judged before the option refusals so a
    /// self-copy answers `Conflict` whatever options it carries; `if_source`
    /// on a rename; `if_dest` other than `Overwrite`; a connection without a
    /// live token. Then the source is read, and a copy's `if_source` is
    /// compared with its xet hash.
    async fn prepare_transfer(
        &self,
        transfer: Transfer,
        source: &Url,
        destination: &Url,
        if_source: Option<&str>,
        if_dest: &IfDestExists,
    ) -> Result<TransferPlan> {
        let op = transfer.name();
        if matches!(transfer, Transfer::Rename) {
            reject_pinned_for_mutation(source, "rename(src)", PINNED_VERSION_KEYS)?;
        }
        reject_pinned_for_mutation(destination, &format!("{op}(dst)"), PINNED_VERSION_KEYS)?;
        let source_path = self.transfer_path(source, &format!("{op} source"))?;
        let dest_path = self.transfer_path(destination, &format!("{op} destination"))?;
        if source_path == dest_path {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{op} source and destination are the same object"),
            ));
        }
        if matches!(transfer, Transfer::Rename) && if_source.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "a Hugging Face Storage Bucket rename takes no source precondition; its delete \
                 of the source is unguarded",
            ));
        }
        if !matches!(if_dest, IfDestExists::Overwrite) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "Hugging Face Storage Buckets take no {op} precondition on the destination"
                ),
            ));
        }
        self.live_bearer()?;
        let (xet_hash, size) = self.transfer_source(transfer, &source_path).await?;
        check_etag(if_source, Some(&xet_hash))?;
        Ok(TransferPlan {
            source_path,
            dest_path,
            xet_hash,
            size,
        })
    }

    /// The bucket path `address` names, or the refusal for the bucket root
    /// or a directory-shaped address; `role` names the address in the
    /// refusal, as in "copy source" or "rename destination".
    fn transfer_path(&self, address: &Url, role: &str) -> Result<String> {
        let entry_ref = self.config.parse_hf_address(address)?;
        if entry_ref.path.is_empty() || entry_ref.path.ends_with('/') {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{role} is a directory"),
            ));
        }
        Ok(entry_ref.path)
    }

    /// The source file's xet hash and size. paths-info names files only, so
    /// its empty answer is settled by the bounded tree probe: a populated
    /// prefix is refused as a directory, anything else is a missing source.
    /// An entry for some other path, an entry that is not a file, and a file
    /// entry without a hash are refused rather than used.
    async fn transfer_source(
        &self,
        transfer: Transfer,
        path: &str,
    ) -> Result<(String, Option<u64>)> {
        let op = transfer.name();
        let directory = || {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("{op} source is a directory"),
            )
        };
        let entries = self.bucket_paths_info(path).await?;
        let Some(entry) = entries.into_iter().next() else {
            if self.bucket_prefix_exists(path).await? {
                return Err(directory());
            }
            return Err(not_found_error(self.is_anonymous(), None));
        };
        if entry.path != path {
            return Err(Error::new(
                ErrorCode::Internal,
                "Hugging Face paths-info answered for a different path than the one asked",
            ));
        }
        match entry.entry_type.as_str() {
            "file" => {}
            "directory" => return Err(directory()),
            _ => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    format!("{op} source has an entry type this plugin does not recognise"),
                ));
            }
        }
        let Some(xet_hash) = entry.xet_hash else {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("Hugging Face paths-info named the {op} source without a Xet hash"),
            ));
        };
        Ok((xet_hash, entry.size))
    }
}

/// The failure of a copy whose batch the Hub answered as a success while
/// counting no operation as succeeded, and whose read-back did not show the
/// destination carrying the copied hash. Nothing says the destination is
/// bound, so the copy is not reported as done: the source is as it was, and
/// the destination is whatever the Hub made of the line. The code is the
/// one [`rename_copy_unconfirmed`] carries. It is not retryable and not a
/// credential failure, so neither a retry layer nor the connection's
/// recovery loop repeats the copy; repeating it is the caller's decision.
fn copy_unconfirmed() -> Error {
    Error::new(
        ErrorCode::Internal,
        "Hugging Face answered the Storage Bucket copy batch without reporting its line as \
         applied, and the destination's read-back did not show the copied content",
    )
    .with_next_action(
        "The source is untouched and the destination's state is unknown: the Hub's answer does \
         not say whether it holds the copy. Inspect the destination before relying on it or \
         removing the source. Repeating the copy is safe.",
    )
}

/// The failure of a rename whose copy batch the Hub answered as a success
/// while counting no operation as succeeded, and whose read-back did not
/// show the destination carrying the copied hash. Nothing says the
/// destination is bound, so the delete was not sent: the source is as it
/// was, and the destination is whatever the Hub made of the line.
fn rename_copy_unconfirmed() -> Error {
    Error::new(
        ErrorCode::Internal,
        "Hugging Face answered the Storage Bucket rename's copy batch without reporting its line \
         as applied, and the destination's read-back did not show the copied content; the \
         delete of the source was not sent",
    )
    .with_next_action(
        "The source is untouched and the destination's state is unknown: neither the Hub's \
         answer nor the read-back shows that it holds the copy. Inspect the destination before \
         repeating the rename.",
    )
}

/// The failure of a rename whose copy landed and whose delete was not
/// confirmed. The delete may have been applied all the same, when only its
/// answer was lost, so the next action says the source's state is unknown
/// and tells the caller to inspect it, never to delete it. It names both
/// paths and the xet hash the copy bound, which is the etag `stat` reports,
/// so the caller can tell the renamed object from one a later writer put at
/// the source. It does not advise deleting the source: a bucket delete
/// takes no precondition, so the check and the delete cannot be made one
/// step. What left the delete unconfirmed is quoted from `delete_error` in
/// the plugin's own sentence: the delete batch's failure, or, for a batch
/// accepted without its line counted as succeeded, what the source's
/// lookup showed ([`HfBackend::rename_source_gone`]).
fn rename_half_done(
    source_path: &str,
    dest_path: &str,
    xet_hash: &str,
    delete_error: &Error,
) -> Error {
    Error::new(
        ErrorCode::CommitAmbiguous,
        format!(
            "Hugging Face Storage Bucket rename copied '{source_path}' to '{dest_path}', but the \
             delete of the source was not confirmed ({})",
            delete_error.message()
        ),
    )
    .with_next_action(format!(
        "The destination '{dest_path}' is committed with etag {xet_hash}. Whether the source \
         '{source_path}' was deleted is unknown: a delete can be applied and still report \
         failure when its answer is lost. Inspect both addresses before deleting either one. \
         The source is the renamed object only while its etag is still {xet_hash}; a Storage \
         Bucket delete takes no precondition, so another writer can replace the source between \
         that check and the delete."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy answered without its line counted as applied, whose
    /// read-back does not show the copied hash, is `Internal`: the code the
    /// rename's unconfirmed copy carries, not retryable, and never
    /// `CommitAmbiguous`, since the source was not touched. The message
    /// says what the answer and the read-back did not show; the next action
    /// says the source is untouched, that the destination's state is
    /// unknown, and what to inspect before removing the source.
    #[test]
    fn an_unconfirmed_copy_is_internal_and_says_the_destination_is_unknown() {
        let error = copy_unconfirmed();
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(error.code(), rename_copy_unconfirmed().code());
        assert!(!error.code().retryable(), "no retry layer repeats it");
        assert_eq!(
            error.message(),
            "Hugging Face answered the Storage Bucket copy batch without reporting its line as \
             applied, and the destination's read-back did not show the copied content"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "The source is untouched and the destination's state is unknown: the Hub's \
                 answer does not say whether it holds the copy. Inspect the destination before \
                 relying on it or removing the source. Repeating the copy is safe."
            )
        );
    }

    /// A rename's copy batch answered without its line counted as applied,
    /// whose read-back does not show the copied hash, is `Internal`, never
    /// `CommitAmbiguous`: the source was not touched. The message says what
    /// the answer and the read-back did not show and that the delete was
    /// not sent; the next action says what to inspect.
    #[test]
    fn an_unconfirmed_rename_copy_is_internal_and_says_the_source_is_untouched() {
        let error = rename_copy_unconfirmed();
        assert_eq!(error.code(), ErrorCode::Internal);
        assert!(!error.code().retryable(), "no retry layer repeats it");
        assert_eq!(
            error.message(),
            "Hugging Face answered the Storage Bucket rename's copy batch without reporting its \
             line as applied, and the destination's read-back did not show the copied content; \
             the delete of the source was not sent"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "The source is untouched and the destination's state is unknown: neither the \
                 Hub's answer nor the read-back shows that it holds the copy. Inspect the \
                 destination before repeating the rename."
            )
        );
    }

    /// The half-done rename is `CommitAmbiguous`. Its message names both
    /// paths and quotes the delete's failure; its next action names the hash
    /// the copy bound, says the source's state is unknown and to inspect
    /// both addresses, and never tells the caller to delete the source.
    #[test]
    fn a_half_done_rename_names_both_paths_the_hash_and_what_is_unknown() {
        let delete_error = Error::new(
            ErrorCode::Internal,
            "Hugging Face reported the Storage Bucket delete of this path as failed",
        );
        let error = rename_half_done("data/old.bin", "data/new.bin", "abc123", &delete_error);
        assert_eq!(error.code(), ErrorCode::CommitAmbiguous);
        assert!(!error.code().retryable(), "no retry layer repeats it");
        assert_eq!(
            error.message(),
            "Hugging Face Storage Bucket rename copied 'data/old.bin' to 'data/new.bin', but \
             the delete of the source was not confirmed (Hugging Face reported the Storage \
             Bucket delete of this path as failed)"
        );
        let next_action = error.next_action().expect("the error says what to do");
        assert_eq!(
            next_action,
            "The destination 'data/new.bin' is committed with etag abc123. Whether the source \
             'data/old.bin' was deleted is unknown: a delete can be applied and still report \
             failure when its answer is lost. Inspect both addresses before deleting either \
             one. The source is the renamed object only while its etag is still abc123; a \
             Storage Bucket delete takes no precondition, so another writer can replace the \
             source between that check and the delete."
        );
        assert_eq!(next_action.matches("abc123").count(), 2);
        assert!(next_action.contains("unknown"));
        assert!(next_action.contains("Inspect both addresses"));
        assert!(!next_action.contains("delete it"));
        assert!(!error.message().contains("still"));
    }
}
