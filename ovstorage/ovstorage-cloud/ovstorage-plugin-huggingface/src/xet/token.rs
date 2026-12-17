// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Xet write token a Storage Bucket write, and a repository write of a
//! stream past its read-ahead, upload under: fetched from the Hub, admitted,
//! and cached per connection.
//!
//! One `GET` with the Hub bearer, on a bucket's route
//! (`/api/buckets/{namespace}/{name}/xet-write-token`) or a repository's
//! (`/api/{plural}/{repo_id}/xet-write-token/{revision}`), answers
//! `{casUrl, exp, accessToken}`: the CAS the bytes go to, the token's expiry
//! as unix seconds, and the token itself. A connection serves one root at
//! one revision, so its one cached token is always for the route it asks.
//! The cache keeps the answer until it is within [`REFRESH_MARGIN_SECS`] of
//! its expiry, the connection's bearer differs from the one it was minted
//! with, or an upload under it fails in a class that can hide the store
//! refusing it ([`WriteTokenCache::invalidate`], which drops that token
//! alone and keeps one fetched since); the fetch runs under the cache's
//! lock, so concurrent writes on one connection share one request. The
//! `casUrl` is admitted before it is cached: `https`, or, on a
//! cleartext-loopback endpoint, `http` to a loopback host, and never with
//! credentials of its own, so a Hub answer cannot steer the CAS token at a
//! link-local or internal cleartext service; `http` to a loopback host is
//! the hermetic-test seam, admitted only when the configured endpoint is
//! itself cleartext loopback, the rule the LFS upload targets follow.
//! Neither token is ever rendered: the cache holds both as [`SecretBytes`].

use std::future::Future;

use ovstorage_plugin::*;

use crate::api::XetWriteToken;
use crate::config::url_host_is_loopback;

/// How long before its expiry a cached token stops being handed out, in
/// seconds. The Hub's own client keeps the same margin, and hf-xet refreshes
/// on its own at half of it, so a token handed to a commit outlives the
/// commit's first request.
pub(crate) const REFRESH_MARGIN_SECS: u64 = 60;

/// What one write hands hf-xet: the CAS endpoint (no trailing slash), the
/// access token, and its expiry as unix seconds.
#[derive(Clone, Debug)]
pub(crate) struct CasGrant {
    pub(crate) cas_url: String,
    pub(crate) access_token: SecretBytes,
    pub(crate) exp: u64,
}

/// One token as the Hub minted it, with the bearer it was minted with.
struct CachedToken {
    grant: CasGrant,
    minted_with: SecretBytes,
}

impl CachedToken {
    /// Whether the token serves a write at `now` on a connection whose live
    /// bearer is `bearer`: minted with that bearer, and more than the
    /// refresh margin away from its expiry.
    fn serves(&self, bearer: &SecretBytes, now: u64) -> bool {
        self.minted_with == *bearer && self.grant.exp.saturating_sub(now) > REFRESH_MARGIN_SECS
    }
}

/// The per-connection token cache; see the module doc.
#[derive(Default)]
pub(crate) struct WriteTokenCache {
    slot: tokio::sync::Mutex<Option<CachedToken>>,
}

impl WriteTokenCache {
    /// The grant for a write at `now` on a connection whose live bearer is
    /// `bearer`: the cached one when it still serves, otherwise the answer of
    /// `fetch`, admitted (`seam` decides the loopback-`http` arm) and cached.
    /// `fetch` answers the token and the bearer the connection holds once the
    /// answer is back, and the token is recorded as minted with that bearer:
    /// the request carries the live cell's value at send time, so a rotation
    /// that lands between the caller's read and the send is recorded as it
    /// was sent, not as it was read. The lock is held across `fetch`, so
    /// concurrent callers wait for the one answer rather than each fetching.
    pub(crate) async fn acquire<F, Fut>(
        &self,
        bearer: &SecretBytes,
        now: u64,
        seam: bool,
        fetch: F,
    ) -> Result<CasGrant>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(XetWriteToken, SecretBytes)>>,
    {
        let mut slot = self.slot.lock().await;
        if let Some(cached) = slot.as_ref()
            && cached.serves(bearer, now)
        {
            return Ok(cached.grant.clone());
        }
        // Cleared before the fetch, so a failed fetch leaves nothing stale to hand out.
        *slot = None;
        let (token, minted_with) = fetch().await?;
        let grant = CasGrant {
            cas_url: admit_cas_url(&token.cas_url, seam)?,
            access_token: SecretBytes(token.access_token.into_bytes()),
            exp: token.exp,
        };
        *slot = Some(CachedToken {
            grant: grant.clone(),
            minted_with,
        });
        Ok(grant)
    }

    /// Drop the cached token when it is the one `failed` carries; answers
    /// whether it was dropped. A token fetched since, which differs, is kept,
    /// and the lock `acquire` holds across its fetch is taken here too, so a
    /// fetch in flight is waited for and its answer judged the same way.
    pub(crate) async fn invalidate(&self, failed: &CasGrant) -> bool {
        let mut slot = self.slot.lock().await;
        let held = slot
            .as_ref()
            .is_some_and(|cached| cached.grant.access_token == failed.access_token);
        if held {
            *slot = None;
        }
        held
    }
}

/// The CAS endpoint a token answer names, admitted for the CAS token to be
/// sent to: `https`, or, when `seam` holds (the configured endpoint is
/// itself cleartext loopback), `http` to a loopback host; never with
/// credentials of its own. One trailing slash is stripped, since hf-xet
/// appends its routes to the endpoint verbatim. A refused endpoint is never
/// sent a byte, and the refusal names only the rule, never the URL.
pub(crate) fn admit_cas_url(raw: &str, seam: bool) -> Result<String> {
    let refused = |detail: &str| {
        Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "Hugging Face named a Xet storage endpoint this plugin does not send to ({detail})"
            ),
        )
    };
    let url = Url::parse(raw).map_err(|_| refused("not an absolute URL"))?;
    let scheme_admitted = match url.scheme() {
        "https" => true,
        // The loopback-http arm is the test seam, admitted only on one.
        "http" => seam && url_host_is_loopback(&url),
        _ => false,
    };
    if !scheme_admitted {
        return Err(refused(
            "only https, or http to a loopback host on a cleartext-loopback endpoint, is \
             accepted",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(refused("it carries credentials"));
    }
    Ok(raw.strip_suffix('/').unwrap_or(raw).to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    fn bearer(text: &str) -> SecretBytes {
        SecretBytes(text.as_bytes().to_vec())
    }

    fn token(cas_url: &str, exp: u64) -> XetWriteToken {
        XetWriteToken {
            cas_url: cas_url.into(),
            exp,
            access_token: "cas-secret".into(),
        }
    }

    /// A fetch answer: the token, minted with `hf_one`.
    fn minted(cas_url: &str, exp: u64) -> Result<(XetWriteToken, SecretBytes)> {
        Ok((token(cas_url, exp), bearer("hf_one")))
    }

    /// A fetch answer carrying `access_token`, minted with `hf_one`.
    fn minted_as(access_token: &str, exp: u64) -> Result<(XetWriteToken, SecretBytes)> {
        Ok((
            XetWriteToken {
                cas_url: "https://cas.example".into(),
                exp,
                access_token: access_token.into(),
            },
            bearer("hf_one"),
        ))
    }

    /// A fetched token is handed out again until it is within the refresh
    /// margin of its expiry; at the margin a fresh one is fetched.
    #[tokio::test]
    async fn a_cached_token_serves_until_the_refresh_margin() {
        let cache = WriteTokenCache::default();
        let fetches = AtomicUsize::new(0);
        let fetch = |exp: u64| {
            fetches.fetch_add(1, Ordering::SeqCst);
            async move { minted("https://cas.example/", exp) }
        };
        let hub = bearer("hf_one");
        let first = cache
            .acquire(&hub, 1_000, false, || fetch(2_000))
            .await
            .unwrap();
        assert_eq!(
            first.cas_url, "https://cas.example",
            "one trailing slash is stripped"
        );
        assert_eq!(first.access_token.as_bytes(), b"cas-secret");
        assert_eq!(first.exp, 2_000);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // 61 s left: still served.
        let again = cache
            .acquire(&hub, 1_939, false, || fetch(9_999))
            .await
            .unwrap();
        assert_eq!(again.exp, 2_000);
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "a serving token is not refetched"
        );

        // Exactly 60 s left: refreshed.
        let fresh = cache
            .acquire(&hub, 1_940, false, || fetch(5_000))
            .await
            .unwrap();
        assert_eq!(fresh.exp, 5_000);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);

        // Past expiry: refreshed, never handed out.
        let late = cache
            .acquire(&hub, 6_000, false, || fetch(7_000))
            .await
            .unwrap();
        assert_eq!(late.exp, 7_000);
        assert_eq!(fetches.load(Ordering::SeqCst), 3);
    }

    /// A token minted with one bearer is not handed to a write under another:
    /// the rotation invalidates it, and the fresh token is keyed on the new
    /// bearer.
    #[tokio::test]
    async fn a_rotated_bearer_invalidates_the_cached_token() {
        let cache = WriteTokenCache::default();
        let fetches = AtomicUsize::new(0);
        let fetch = |exp: u64, with: &'static str| {
            fetches.fetch_add(1, Ordering::SeqCst);
            async move { Ok((token("https://cas.example", exp), bearer(with))) }
        };
        cache
            .acquire(&bearer("hf_one"), 1_000, false, || fetch(2_000, "hf_one"))
            .await
            .unwrap();
        let rotated = cache
            .acquire(&bearer("hf_two"), 1_000, false, || fetch(3_000, "hf_two"))
            .await
            .unwrap();
        assert_eq!(rotated.exp, 3_000);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        let served = cache
            .acquire(&bearer("hf_two"), 1_001, false, || fetch(4_000, "hf_two"))
            .await
            .unwrap();
        assert_eq!(served.exp, 3_000, "the fresh token serves the new bearer");
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        // The old bearer is a rotation too, not a return to a cached token.
        cache
            .acquire(&bearer("hf_one"), 1_001, false, || fetch(5_000, "hf_one"))
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 3);
    }

    /// The token is recorded as minted with the bearer the fetch answers,
    /// not the one the caller read: a rotation that lands during the fetch
    /// keys the token on the bearer the request carried, so the next write
    /// under that bearer is served and one under the stale bearer fetches.
    #[tokio::test]
    async fn the_token_is_keyed_on_the_bearer_the_fetch_was_sent_with() {
        let cache = WriteTokenCache::default();
        let fetches = AtomicUsize::new(0);
        let fetch = |exp: u64, with: &'static str| {
            fetches.fetch_add(1, Ordering::SeqCst);
            async move { Ok((token("https://cas.example", exp), bearer(with))) }
        };
        // Read as hf_one, sent as hf_two: the rotation landed in between.
        let grant = cache
            .acquire(&bearer("hf_one"), 1_000, false, || fetch(2_000, "hf_two"))
            .await
            .unwrap();
        assert_eq!(grant.exp, 2_000, "the caller is handed the token");
        let served = cache
            .acquire(&bearer("hf_two"), 1_001, false, || fetch(3_000, "hf_two"))
            .await
            .unwrap();
        assert_eq!(served.exp, 2_000, "the bearer the fetch carried is served");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        cache
            .acquire(&bearer("hf_one"), 1_001, false, || fetch(4_000, "hf_one"))
            .await
            .unwrap();
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "the bearer the caller read is not the one the token was minted with"
        );
    }

    /// The `casUrl` is admitted before the token is cached: a refused
    /// endpoint is `PermissionDenied` naming no URL, nothing is cached, and
    /// the next write fetches again. `http` to a loopback host is refused on
    /// a production endpoint and admitted on a cleartext-loopback one.
    #[tokio::test]
    async fn a_refused_cas_url_is_permission_denied_and_caches_nothing() {
        let cache = WriteTokenCache::default();
        let hub = bearer("hf_one");
        for (cas_url, seam) in [
            ("http://169.254.169.254", true),
            ("http://cas.example", true),
            ("file:///tmp/cas", true),
            ("https://user:secret-value@cas.example", true),
            ("not a url", true),
            ("http://127.0.0.1:8080", false),
            ("http://[::1]:9000", false),
        ] {
            let err = cache
                .acquire(&hub, 1_000, seam, || async { minted(cas_url, 2_000) })
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::PermissionDenied,
                "{cas_url} (seam {seam})"
            );
            assert!(
                !err.message().contains("169.254")
                    && !err.message().contains("secret-value")
                    && !err.message().contains("cas.example")
                    && !err.message().contains("127.0.0.1"),
                "{cas_url}: the refusal names no URL: {}",
                err.message()
            );
        }
        let fetches = AtomicUsize::new(0);
        let grant = cache
            .acquire(&hub, 1_000, true, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted("http://127.0.0.1:8080/", 2_000) }
            })
            .await
            .unwrap();
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "nothing was cached by a refusal"
        );
        assert_eq!(
            grant.cas_url, "http://127.0.0.1:8080",
            "the seam admits loopback http"
        );
        assert_eq!(
            admit_cas_url("http://[::1]:9000", true).unwrap(),
            "http://[::1]:9000",
            "IPv6 loopback counts on the seam"
        );
        assert_eq!(
            admit_cas_url("https://cas.example", false).unwrap(),
            "https://cas.example",
            "https is admitted on every endpoint"
        );
    }

    /// A failed fetch leaves no token behind: the next write fetches again
    /// rather than being handed the stale one.
    #[tokio::test]
    async fn a_failed_fetch_drops_the_stale_token() {
        let cache = WriteTokenCache::default();
        let hub = bearer("hf_one");
        cache
            .acquire(&hub, 1_000, false, || async {
                minted("https://cas.example", 1_030)
            })
            .await
            .unwrap();
        let err = cache
            .acquire(&hub, 1_000, false, || async {
                Err(Error::new(ErrorCode::Transient, "lost"))
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        let fetches = AtomicUsize::new(0);
        cache
            .acquire(&hub, 900, false, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted("https://cas.example", 5_000) }
            })
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    /// Two writes that need a token at once share one fetch: the second
    /// waits on the lock and is handed the first's answer.
    #[tokio::test]
    async fn concurrent_acquires_share_one_fetch() {
        let cache = Arc::new(WriteTokenCache::default());
        let fetches = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let cache = cache.clone();
            let fetches = fetches.clone();
            let release = release.clone();
            tasks.push(tokio::spawn(async move {
                cache
                    .acquire(&bearer("hf_one"), 1_000, false, || async move {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        minted("https://cas.example", 2_000)
                    })
                    .await
            }));
        }
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        // One permit: a second fetch would wait on it forever and trip the timeout.
        release.notify_one();
        for task in tasks {
            let grant = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("both acquires settle on one release")
                .unwrap()
                .unwrap();
            assert_eq!(grant.exp, 2_000);
        }
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    /// A token named to `invalidate` is dropped once: the next acquire
    /// fetches, the fresh token then serves, and naming the dropped token
    /// again drops nothing.
    #[tokio::test]
    async fn an_invalidated_token_is_fetched_again_by_the_next_acquire() {
        let cache = WriteTokenCache::default();
        let hub = bearer("hf_one");
        let first = cache
            .acquire(&hub, 1_000, false, || async { minted_as("cas-a", 2_000) })
            .await
            .unwrap();
        assert!(
            cache.invalidate(&first).await,
            "the cached token is dropped"
        );

        let fetches = AtomicUsize::new(0);
        let fresh = cache
            .acquire(&hub, 1_001, false, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted_as("cas-b", 3_000) }
            })
            .await
            .unwrap();
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "a dropped token is refetched"
        );
        assert_eq!(fresh.exp, 3_000);
        assert_eq!(fresh.access_token.as_bytes(), b"cas-b");

        assert!(
            !cache.invalidate(&first).await,
            "the dropped token is not the one cached"
        );
        let served = cache
            .acquire(&hub, 1_002, false, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted_as("cas-c", 4_000) }
            })
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "the fresh token serves");
        assert_eq!(served.access_token.as_bytes(), b"cas-b");
    }

    /// A failure under a token the cache has since replaced evicts nothing:
    /// the newer token keeps serving.
    #[tokio::test]
    async fn a_failure_does_not_evict_a_token_fetched_since() {
        let cache = WriteTokenCache::default();
        let hub = bearer("hf_one");
        // Thirty seconds from expiry: inside the margin on the next acquire.
        let first = cache
            .acquire(&hub, 1_000, false, || async { minted_as("cas-a", 1_030) })
            .await
            .unwrap();
        let second = cache
            .acquire(&hub, 1_000, false, || async { minted_as("cas-b", 5_000) })
            .await
            .unwrap();
        assert_eq!(second.access_token.as_bytes(), b"cas-b");

        assert!(
            !cache.invalidate(&first).await,
            "the token fetched since is not the one that failed"
        );
        let fetches = AtomicUsize::new(0);
        let served = cache
            .acquire(&hub, 1_001, false, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted_as("cas-c", 6_000) }
            })
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 0, "the newer token is kept");
        assert_eq!(served.access_token.as_bytes(), b"cas-b");
    }

    /// An invalidation that arrives while a fetch is in flight waits on the
    /// cache's lock and judges the fetch's answer: a token that differs from
    /// the failed one is kept, and the fetch is neither repeated nor lost.
    #[tokio::test]
    async fn an_invalidation_waits_for_a_fetch_in_flight_and_keeps_its_answer() {
        let cache = Arc::new(WriteTokenCache::default());
        let hub = bearer("hf_one");
        let first = cache
            .acquire(&hub, 1_000, false, || async { minted_as("cas-a", 1_030) })
            .await
            .unwrap();

        let release = Arc::new(tokio::sync::Notify::new());
        let fetching = tokio::spawn({
            let cache = cache.clone();
            let release = release.clone();
            async move {
                cache
                    .acquire(&bearer("hf_one"), 1_000, false, || async move {
                        release.notified().await;
                        minted_as("cas-b", 5_000)
                    })
                    .await
            }
        });
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let invalidating = tokio::spawn({
            let cache = cache.clone();
            async move { cache.invalidate(&first).await }
        });
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(
            !invalidating.is_finished(),
            "the invalidation waits on the fetch in flight"
        );

        release.notify_one();
        let (fetched, dropped) = tokio::time::timeout(Duration::from_secs(5), async {
            (fetching.await.unwrap(), invalidating.await.unwrap())
        })
        .await
        .expect("the fetch and the invalidation settle on one release");
        assert_eq!(fetched.unwrap().access_token.as_bytes(), b"cas-b");
        assert!(!dropped, "the fetch's answer is not the token that failed");

        let fetches = AtomicUsize::new(0);
        let served = cache
            .acquire(&hub, 1_001, false, || {
                fetches.fetch_add(1, Ordering::SeqCst);
                async { minted_as("cas-c", 6_000) }
            })
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 0);
        assert_eq!(served.access_token.as_bytes(), b"cas-b");
    }
}
