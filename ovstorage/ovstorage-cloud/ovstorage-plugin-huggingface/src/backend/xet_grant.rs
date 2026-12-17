// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Xet write token of a connection, whatever its root: the bearer a
//! token is fetched and refreshed with, the route it comes from, the cached
//! grant, and the rule that drops a grant an upload failed under. A Storage
//! Bucket write and a repository write of a stream past its read-ahead both
//! upload under one, each from its own root's route.

use std::time::{SystemTime, UNIX_EPOCH};

use ovstorage_plugin::*;

use super::HfBackend;
use crate::api;
use crate::http::{API_REQUEST_TIMEOUT, MutationSend, endpoint_is_cleartext_loopback};
use crate::xet::UploadFailure;
use crate::xet::token::CasGrant;

impl HfBackend {
    /// The connection's live bearer, cloned for a request that needs one in
    /// hand: the write-token fetch, hf-xet's refresh of it, a bucket batch.
    /// A connection whose cell is empty (added with a token the lifecycle
    /// has not activated) holds nothing such a request can be authorised
    /// with, and the refusal names what the root would have used it for.
    pub(super) fn live_bearer(&self) -> Result<SecretBytes> {
        self.live_token.read().as_ref().cloned().ok_or_else(|| {
            let purpose = if self.config.repo_type.is_bucket() {
                "a Storage Bucket mutation"
            } else {
                "a streamed repository write"
            };
            Error::new(
                ErrorCode::AuthRequired,
                format!(
                    "this huggingface connection holds no live token to authorise {purpose} with"
                ),
            )
        })
    }

    /// The route this root's Xet write token is fetched from and refreshed
    /// at: a bucket's, or a repository's at the connection's revision.
    pub(super) fn xet_write_token_url(&self) -> String {
        if self.config.repo_type.is_bucket() {
            api::bucket_write_token_url(&self.config)
        } else {
            api::repo_write_token_url(&self.config, &self.config.revision)
        }
    }

    /// The Xet write token for this write: the connection's cached one when
    /// it still serves, else one fetched from the Hub, single-flight across
    /// concurrent writes. The `casUrl` admission's loopback-`http` arm holds
    /// only on a cleartext-loopback endpoint, the rule the LFS upload targets
    /// follow. The token is recorded as minted with the bearer the live cell
    /// holds once the answer is back: the value the request carried, which a
    /// rotation landing during the fetch makes differ from `bearer`.
    pub(super) async fn cas_grant(&self, bearer: &SecretBytes) -> Result<CasGrant> {
        let seam = endpoint_is_cleartext_loopback(&self.config.endpoint);
        self.xet_tokens
            .acquire(bearer, now_secs(), seam, || async {
                let token = self.fetch_write_token().await?;
                Ok((token, self.live_bearer()?))
            })
            .await
    }

    /// The Xet write token to ask the store with once a write's upload is
    /// behind it: `held`, the one the upload began under, while its expiry
    /// lies ahead, else the connection's ([`Self::cas_grant`]). hf-xet
    /// refreshes its own copy during an upload that outlasts the token,
    /// which leaves `held` expired.
    pub(super) async fn unexpired_cas_grant(
        &self,
        held: &CasGrant,
        bearer: &SecretBytes,
    ) -> Result<CasGrant> {
        if held.exp > now_secs() {
            return Ok(held.clone());
        }
        self.cas_grant(bearer).await
    }

    /// `GET xet-write-token` on the root's route with the Hub bearer, as
    /// Write-class direct traffic: a token request never rides the content
    /// cache. The answer is decoded by the shared discipline, so a shape the
    /// Hub did not document is `Internal` by class alone.
    async fn fetch_write_token(&self) -> Result<api::XetWriteToken> {
        let request = self.direct.get(self.xet_write_token_url());
        let response = match self.send_mutation(request, API_REQUEST_TIMEOUT).await {
            MutationSend::Answered(response) => response,
            MutationSend::NotSent(error) | MutationSend::Lost(error) => return Err(error),
        };
        self.decode_json(response).await
    }

    /// Drop `grant` from the connection's cache when `failure` can hide the
    /// store refusing it, so the next write fetches one; answers the
    /// failure's error. A token fetched since is kept.
    pub(super) async fn forget_discredited(
        &self,
        grant: &CasGrant,
        failure: UploadFailure,
    ) -> Error {
        let UploadFailure {
            error,
            discredits_token,
        } = failure;
        if discredits_token && self.xet_tokens.invalidate(grant).await {
            tracing::debug!(
                plugin = "huggingface",
                "huggingface write: the upload failed; the cached Xet write token is dropped"
            );
        }
        error
    }
}

/// Now as unix seconds: the clock a token's expiry is read against.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{__test_only_backend, __test_only_parse_config};

    fn backend(entries: &[(&str, &str)], token: Option<&str>) -> HfBackend {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        for (key, value) in entries {
            config.insert((*key).into(), ConfigValue::String((*value).into()));
        }
        let config = __test_only_parse_config(&config).unwrap();
        __test_only_backend(config, token.map(|token| token.as_bytes().to_vec())).unwrap()
    }

    /// A bucket's token comes from the bucket's route, which takes no
    /// revision; a repository's from its own, at the connection's revision
    /// as one path segment.
    #[test]
    fn the_token_route_follows_the_root_kind() {
        assert_eq!(
            backend(&[("repo_type", "bucket")], Some("hf_token")).xet_write_token_url(),
            "https://huggingface.co/api/buckets/acme/demo/xet-write-token"
        );
        assert_eq!(
            backend(&[], Some("hf_token")).xet_write_token_url(),
            "https://huggingface.co/api/models/acme/demo/xet-write-token/main"
        );
        assert_eq!(
            backend(
                &[("repo_type", "dataset"), ("revision", "feature/x")],
                Some("hf_token")
            )
            .xet_write_token_url(),
            "https://huggingface.co/api/datasets/acme/demo/xet-write-token/feature%2Fx"
        );
    }

    /// A connection whose token cell is empty answers `AuthRequired` and
    /// says what its root would have used the token for; one that holds a
    /// token hands it over.
    #[test]
    fn a_connection_without_a_live_token_names_its_root_kind() {
        let bucket = backend(&[("repo_type", "bucket")], None)
            .live_bearer()
            .expect_err("an empty cell authorises nothing");
        assert_eq!(bucket.code(), ErrorCode::AuthRequired);
        assert_eq!(
            bucket.message(),
            "this huggingface connection holds no live token to authorise a Storage Bucket \
             mutation with"
        );
        let repository = backend(&[], None)
            .live_bearer()
            .expect_err("an empty cell authorises nothing");
        assert_eq!(repository.code(), ErrorCode::AuthRequired);
        assert_eq!(
            repository.message(),
            "this huggingface connection holds no live token to authorise a streamed repository \
             write with"
        );
        assert_eq!(
            backend(&[], Some("hf_token")).live_bearer().unwrap(),
            SecretBytes(b"hf_token".to_vec())
        );
    }
}
