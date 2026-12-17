// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A repository write of a stream that outran its read-ahead: the content
//! is uploaded to the Hub's Xet store as it is read, and committed as an LFS
//! file named by the SHA-256 the upload computed.
//!
//! The requests, in order. `preupload` announces a size and the stream's
//! first bytes and answers the ignore classification and the identity the
//! path already holds. The destination is then read at the branch head: a
//! guarded write judges its precondition there and names that head as
//! `parentCommit`; an unguarded one reads the same entry for its kind alone,
//! so a directory at the path is refused before anything is uploaded, and
//! names no parent. The Xet write token is taken from the connection's
//! cache or fetched. None of these pulls the stream. The upload then feeds
//! hf-xet the chunks the read-ahead pulled and pulls the rest as hf-xet
//! takes it; the Xet commit has landed before a commit is sent to the Hub.
//! No LFS batch request is sent.
//!
//! The Hub was observed to class every file longer than
//! [`REPOSITORY_STREAM_PREFIX_BYTES`] as `lfs`, whatever its content and
//! path, so a stream that outran the read-ahead is committed as an `lfsFile`
//! line whichever upload mode `preupload` answers: `regular` and `lfs` are
//! both accepted, and any other value is refused. The size the commit
//! declares is the byte count hf-xet reported, never the caller's hint: the
//! Hub was observed not to check a declared size against the object.

use ovstorage_plugin::*;

use super::HfBackend;
use super::bucket_write::refuse_if_cancelled;
use super::commit::{LfsArrival, Precondition};
use super::write::{
    Checked, Payload, Prepared, WritePlan, after_the_pull, classed_as_lfs, refuse_ignored,
};
use crate::api;
use crate::xet::token::CasGrant;
use crate::xet::{ContentDigest, Pulled, UploadSource, Uploaded};

/// How much of a streamed repository write is read ahead: the size up to
/// which the Hub classifies a file by its content, 10 MiB. A stream that
/// ends within it is written as its bytes are; a longer one is uploaded as
/// it is read.
pub const REPOSITORY_STREAM_PREFIX_BYTES: usize = 10 * 1024 * 1024;

/// A stream that outran the prefix, past its refusals: everything its
/// upload and its commit need.
pub(super) struct StreamUpload {
    path: String,
    pulled: Pulled,
    /// The identity `preupload` reported at the path, for the elision.
    reported_oid: Option<String>,
    precondition: Precondition,
    /// The head the precondition was judged at; `None` for an unguarded
    /// write.
    parent: Option<String>,
    /// The entry read at that head, kept so the elision is judged on the
    /// state the precondition was; `None` for an unguarded write.
    checked: Option<Checked>,
    summary: String,
    description: Option<String>,
    grant: CasGrant,
    bearer: SecretBytes,
}

impl HfBackend {
    /// Everything between the prefix and the upload of a stream that outran
    /// it: classification, the destination at the branch head, the write
    /// token. Sends requests only; no chunk is pulled. The size announced
    /// to `preupload` is the caller's hint unless the bytes pulled disprove
    /// it, and the sample is the stream's first bytes. An empty live-token
    /// cell is refused at the token step, after the Hub has answered
    /// `preupload` and the reads with the connection's own bearer.
    pub(super) async fn prepare_stream_write(
        &self,
        path: String,
        precondition: Precondition,
        message: Option<String>,
        size_hint: Option<u64>,
        pulled: Pulled,
    ) -> Result<StreamUpload> {
        let revision = self.config.revision.as_str();
        let announced = announced_size(size_hint, pulled.head_len());
        let sample = pulled.leading(api::PREUPLOAD_SAMPLE_BYTES);
        let classified = self.preupload(revision, &path, announced, &sample).await?;
        refuse_ignored(&classified)?;
        if !classed_as_lfs(&classified)? {
            tracing::debug!(
                plugin = "huggingface",
                "huggingface write: the Hub classes the path as a regular file; a stream past \
                 the read-ahead is committed as an LFS file"
            );
        }
        let (parent, checked) = if precondition.guards() {
            self.guard_at_head(revision, &path, &precondition).await?
        } else {
            // An `lfsFile` line at a directory's path is refused only by the
            // commit, after the whole upload: the entry's kind is read
            // first. Nothing is pinned, and the commit names no parent.
            let head = self.head_sha(revision).await?;
            let entry = self.destination(&head, &path).await?;
            self.check_precondition(entry.as_ref(), &Precondition::None, "write")?;
            (None, None)
        };
        let (summary, description) =
            api::commit_message(message.as_deref(), &format!("Upload {path} with ovstorage"));
        let bearer = self.live_bearer()?;
        let grant = self.cas_grant(&bearer).await?;
        Ok(StreamUpload {
            path,
            pulled,
            reported_oid: classified.oid,
            precondition,
            parent,
            checked,
            summary,
            description,
            grant,
            bearer,
        })
    }

    /// The upload of a stream that outran the prefix, the elision, and the
    /// plan its commit is sent from. The upload honours `cancel` itself up
    /// to the stream's end and is never dropped part-way; its failures are
    /// returned as they are, a source error with the code its source gave
    /// it, and one that can hide the store refusing the token drops the
    /// cached token. The plan names the object by the SHA-256 and the size
    /// hf-xet reported, both required. A path `preupload` reported as
    /// already holding that SHA-256 is elided without a commit when the
    /// entry still carries it: a guarded write is judged on the entry its
    /// precondition was judged on, an unguarded one on the head as it is
    /// after the upload.
    pub(super) async fn upload_stream_write(
        &self,
        address: &Url,
        staged: StreamUpload,
        cancel: Option<&CancellationToken>,
    ) -> Result<Prepared> {
        let StreamUpload {
            path,
            pulled,
            reported_oid,
            precondition,
            parent,
            checked,
            summary,
            description,
            grant,
            bearer,
        } = staged;
        refuse_if_cancelled(cancel, "before the upload")?;
        let uploaded = self
            .xet
            .upload(
                &grant,
                &self.xet_write_token_url(),
                &bearer,
                UploadSource::Resumed(pulled),
                ContentDigest::Compute,
                cancel,
            )
            .await;
        let uploaded = match uploaded {
            Ok(uploaded) => uploaded,
            Err(failure) => return Err(self.forget_discredited(&grant, failure).await),
        };
        let (new_bytes, deduped_bytes, uploaded_bytes) = (
            uploaded.new_bytes,
            uploaded.deduped_bytes,
            uploaded.uploaded_bytes,
        );
        let (sha256, size) = lfs_identity(uploaded)?;
        tracing::debug!(
            plugin = "huggingface",
            size,
            new_bytes,
            deduped_bytes,
            uploaded_bytes,
            "huggingface write: the Xet commit landed"
        );
        if reported_oid.as_deref() == Some(sha256.as_str()) {
            let revision = self.config.revision.as_str();
            let elided = race_cancel(
                cancel,
                self.already_committed(
                    address,
                    revision,
                    &path,
                    checked,
                    reported_oid.as_deref(),
                    &sha256,
                ),
            )
            .await
            .map_err(after_the_pull)?;
            if let Some(done) = elided {
                return Ok(Prepared::Done(Box::new(done)));
            }
        }
        Ok(Prepared::Commit(WritePlan {
            path,
            payload: Payload::Lfs(LfsArrival::Xet),
            local_oid: sha256,
            size,
            precondition,
            parent,
            reported_oid,
            summary,
            description,
        }))
    }
}

/// The whole content of a stream that ended within the prefix, as one
/// buffer: a single chunk is taken as it is, several are joined in order.
pub(super) fn whole_content(mut chunks: Vec<Vec<u8>>) -> Vec<u8> {
    if chunks.len() == 1 {
        return chunks.pop().unwrap_or_default();
    }
    chunks.concat()
}

/// The size `preupload` is told for a stream still being read: the caller's
/// hint unless the bytes already pulled exceed it, else the bytes pulled.
fn announced_size(size_hint: Option<u64>, pulled: u64) -> u64 {
    size_hint.filter(|hint| *hint >= pulled).unwrap_or(pulled)
}

/// The oid and size an `lfsFile` line names for an upload, or the refusal
/// for an upload that reported either one missing.
fn lfs_identity(uploaded: Uploaded) -> Result<(String, u64)> {
    let missing = |what: &str| {
        Error::new(
            ErrorCode::Internal,
            format!("the streamed upload reported no {what}; nothing was committed"),
        )
    };
    let sha256 = uploaded.sha256.ok_or_else(|| missing("SHA-256"))?;
    let size = uploaded.size.ok_or_else(|| missing("size"))?;
    Ok((sha256, size))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::xet::{Prefix, pull_prefix};
    use crate::{__test_only_backend, __test_only_parse_config};

    fn uploaded(sha256: Option<&str>, size: Option<u64>) -> Uploaded {
        Uploaded {
            xet_hash: "d8993bba05eadc8bc3dba48f3853b209372d81d1a12fa65f0870c5feb38f30ce".into(),
            size,
            sha256: sha256.map(str::to_string),
            new_bytes: 0,
            deduped_bytes: 0,
            uploaded_bytes: 0,
        }
    }

    /// The read-ahead is the size up to which the Hub was observed to
    /// classify a file by its content: 10,485,760 bytes.
    #[test]
    fn the_prefix_is_the_size_the_hub_classifies_by_content_up_to() {
        assert_eq!(REPOSITORY_STREAM_PREFIX_BYTES, 10_485_760);
    }

    /// The caller's hint is announced while the bytes in hand have not
    /// disproved it; a hint below the bytes pulled, and no hint, announce
    /// the bytes pulled. Past the read-ahead the size announced is
    /// therefore always above it.
    #[test]
    fn the_announced_size_is_the_hint_unless_the_bytes_pulled_disprove_it() {
        let pulled = REPOSITORY_STREAM_PREFIX_BYTES as u64 + 1;
        assert_eq!(announced_size(None, pulled), pulled);
        assert_eq!(announced_size(Some(1 << 30), pulled), 1 << 30);
        assert_eq!(announced_size(Some(pulled), pulled), pulled);
        assert_eq!(announced_size(Some(pulled - 1), pulled), pulled);
        assert_eq!(announced_size(Some(0), pulled), pulled);
    }

    /// An `lfsFile` line needs both the digest and the size: an upload that
    /// reported either one missing is `Internal`, says which, and says that
    /// nothing was committed.
    #[test]
    fn an_upload_without_a_digest_or_a_size_is_internal_and_names_what_is_missing() {
        let digest = "948138f08171f9285263e7fa29ba60cc0e9483b7deb825054d0b10f6c1f5506c";
        assert_eq!(
            lfs_identity(uploaded(Some(digest), Some(7))).unwrap(),
            (digest.to_string(), 7)
        );
        let error = lfs_identity(uploaded(None, Some(7))).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            error.message(),
            "the streamed upload reported no SHA-256; nothing was committed"
        );
        let error = lfs_identity(uploaded(Some(digest), None)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            error.message(),
            "the streamed upload reported no size; nothing was committed"
        );
        let error = lfs_identity(uploaded(None, None)).unwrap_err();
        assert_eq!(
            error.message(),
            "the streamed upload reported no SHA-256; nothing was committed"
        );
    }

    /// A token cancelled once the preparation has ended refuses the upload
    /// before it starts: `Cancelled`, in the words of that moment and not
    /// of a cancel met while chunks are fed. The store the grant names does
    /// not exist, so an upload that started could only fail to reach it;
    /// and the stream is not pulled past its read-ahead.
    #[tokio::test]
    async fn a_token_cancelled_before_the_upload_refuses_it_with_the_stream_unpulled() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let counted = pulls.clone();
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Some(Ok(vec![7u8; 8]))
        }));
        let Ok(Prefix::Outran(pulled)) = pull_prefix(source, 8).await else {
            panic!("an endless stream outruns the read-ahead");
        };
        assert_eq!(pulled.head_len(), 16);
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            2,
            "the read-ahead stops at the chunk that crossed its limit"
        );
        let staged = StreamUpload {
            path: "weights/model.bin".into(),
            pulled,
            reported_oid: None,
            precondition: Precondition::None,
            parent: None,
            checked: None,
            summary: "Upload weights/model.bin with ovstorage".into(),
            description: None,
            grant: CasGrant {
                cas_url: "https://cas.invalid".into(),
                access_token: SecretBytes(b"cas-token".to_vec()),
                exp: u64::MAX,
            },
            bearer: SecretBytes(b"hf_token".to_vec()),
        };
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        let config = __test_only_parse_config(&config).unwrap();
        let backend = __test_only_backend(config, Some(b"hf_token".to_vec())).unwrap();
        let address = Url::parse("hf://models/acme/demo/weights/model.bin").unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();

        let error = backend
            .upload_stream_write(&address, staged, Some(&cancel))
            .await
            .err()
            .expect("a cancelled token refuses the upload");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(error.message(), "cancelled before the upload");
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            2,
            "the stream is not pulled again"
        );
    }

    /// One chunk is the content as it arrived, in its own allocation;
    /// several are joined in order; none is no bytes.
    #[test]
    fn whole_content_keeps_one_chunk_and_joins_several_in_order() {
        let chunk = vec![7u8; 1024];
        let pointer = chunk.as_ptr();
        let content = whole_content(vec![chunk]);
        assert_eq!(content.as_ptr(), pointer, "a single chunk is not copied");
        assert_eq!(content, [7u8; 1024]);
        assert_eq!(
            whole_content(vec![vec![1u8, 2], vec![3u8], vec![4u8, 5, 6]]),
            [1u8, 2, 3, 4, 5, 6]
        );
        assert!(whole_content(Vec::new()).is_empty());
    }
}
