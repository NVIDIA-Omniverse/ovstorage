// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Short-lived CDN grants, reused only after a fresh Hub authorization and
//! matching immutable content identity. Signed URLs stay intact on the wire.

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use url::Url;

const MAX_ENTRIES: usize = 128;
const MAX_AGE: Duration = Duration::from_secs(60);
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);

#[derive(PartialEq, Eq)]
pub(crate) struct GrantKey {
    pub resolve: Url,
    pub etag: String,
    pub size: Option<u64>,
    pub range: Option<String>,
}

struct Grant {
    key: GrantKey,
    url: Url,
    expires_at: SystemTime,
    deadline: Instant,
}

/// Owned by one connection. Grants carry capabilities and stay out of Debug.
/// Only a digest of the authorization header is retained for change detection.
#[derive(Default)]
pub(crate) struct CdnGrants {
    authorization_digest: Option<[u8; 32]>,
    entries: VecDeque<Grant>,
}

// A Hub hop can be anonymous. Compare the credential on the built request so a
// token update cannot change its identity between checking and sending.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HubAuthorization(Option<[u8; 32]>);

impl HubAuthorization {
    pub(crate) fn from_request(request: &reqwest::Request) -> Self {
        let digest = request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .map(|value| Sha256::digest(value.as_bytes()).into());
        Self(digest)
    }
}

impl CdnGrants {
    pub fn choose(&mut self, key: GrantKey, authorization: HubAuthorization, fresh: &Url) -> Url {
        self.choose_at(
            key,
            authorization.0,
            fresh,
            SystemTime::now(),
            Instant::now(),
        )
    }

    fn choose_at(
        &mut self,
        key: GrantKey,
        digest: Option<[u8; 32]>,
        fresh: &Url,
        now: SystemTime,
        tick: Instant,
    ) -> Url {
        if self.authorization_digest != digest {
            self.entries.clear();
            self.authorization_digest = digest;
        }
        self.entries
            .retain(|entry| entry.expires_at > now && entry.deadline > tick);
        // Only a canonical SHA256 identity is strong enough to authorize
        // reuse across separately issued URLs. Unknown grant lifetimes keep
        // the freshly issued URL and are never retained.
        if crate::parse::decode_hex_sha256(&key.etag).is_none() {
            return fresh.clone();
        }
        let Some(expires_at) = reuse_until(fresh) else {
            return fresh.clone();
        };
        let Ok(remaining) = expires_at.duration_since(now) else {
            return fresh.clone();
        };
        if remaining.is_zero() {
            return fresh.clone();
        }
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            let entry = self.entries.remove(index).expect("index exists");
            let selected = entry.url.clone();
            // Touching an entry does not extend its validity.
            self.entries.push_back(entry);
            return selected;
        }
        if self.entries.len() == MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Grant {
            key,
            url: fresh.clone(),
            expires_at,
            deadline: tick + remaining.min(MAX_AGE),
        });
        fresh.clone()
    }

    pub fn reject(&mut self, url: &Url) {
        self.entries.retain(|entry| entry.url != *url);
    }
}

fn reuse_until(url: &Url) -> Option<SystemTime> {
    let mut expiry = url.query_pairs().filter(|(name, _)| name == "Expires");
    let seconds = expiry.next()?.1.parse::<u64>().ok()?;
    if expiry.next().is_some() {
        return None;
    }
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))?
        .checked_sub(EXPIRY_MARGIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> GrantKey {
        GrantKey {
            resolve: Url::parse("https://hub.example/repo/resolve/main/file").unwrap(),
            etag: "a".repeat(64),
            size: Some(11),
            range: None,
        }
    }

    fn url(signature: &str, expires: u64) -> Url {
        Url::parse(&format!(
            "https://cdn.example/blob?Expires={expires}&Signature={signature}"
        ))
        .unwrap()
    }

    #[test]
    fn reuse_expires_without_sliding_and_before_the_grant() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let tick = Instant::now();
        for (expiry, lifetime) in [(2_000, 60), (1_050, 20)] {
            let mut grants = CdnGrants::default();
            let first = url("one", expiry);
            let fresh = url("two", 2_000);
            assert_eq!(grants.choose_at(key(), None, &first, now, tick), first);
            let elapsed = Duration::from_secs(lifetime - 1);
            assert_eq!(
                grants.choose_at(key(), None, &fresh, now + elapsed, tick + elapsed),
                first
            );
            let elapsed = Duration::from_secs(lifetime);
            assert_eq!(
                grants.choose_at(key(), None, &fresh, now + elapsed, tick + elapsed),
                fresh
            );
        }
    }

    #[test]
    fn an_identity_that_is_not_a_sha256_is_never_reused() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let tick = Instant::now();
        let first = url("one", 2_000);
        let fresh = url("two", 2_000);
        // 64 bytes each; the first spells 63 characters.
        for etag in [format!("{}\u{61c}", "a".repeat(62)), "g".repeat(64)] {
            assert_eq!(etag.len(), 64);
            let unkeyed = || GrantKey {
                etag: etag.clone(),
                ..key()
            };
            let mut grants = CdnGrants::default();
            assert_eq!(grants.choose_at(unkeyed(), None, &first, now, tick), first);
            assert_eq!(grants.choose_at(unkeyed(), None, &fresh, now, tick), fresh);
            assert!(grants.entries.is_empty());
        }
    }

    #[test]
    fn content_range_path_and_credential_changes_do_not_share_grants() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let tick = Instant::now();
        let first = url("one", 2_000);
        let fresh = url("two", 2_000);
        for change in [0, 1, 2, 3, 4] {
            let mut grants = CdnGrants::default();
            grants.choose_at(key(), None, &first, now, tick);
            let mut changed = key();
            let mut auth = None;
            match change {
                0 => changed.etag = "b".repeat(64),
                1 => changed.range = Some("bytes=0-3".into()),
                2 => changed.resolve.set_path("/different/file"),
                3 => changed.size = Some(12),
                _ => auth = Some(Sha256::digest(b"Bearer rotated").into()),
            }
            assert_eq!(grants.choose_at(changed, auth, &fresh, now, tick), fresh);
        }
    }

    #[test]
    fn expired_unknown_and_ambiguous_grants_are_not_retained() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let tick = Instant::now();
        for invalid in [
            "https://cdn.example/blob?Signature=one",
            "https://cdn.example/blob?Expires=1029",
            "https://cdn.example/blob?Expires=2000&Expires=3000",
            "https://cdn.example/blob?Expires=invalid",
        ] {
            let mut grants = CdnGrants::default();
            let invalid = Url::parse(invalid).unwrap();
            assert_eq!(grants.choose_at(key(), None, &invalid, now, tick), invalid);
            assert!(grants.entries.is_empty());
        }
    }

    #[test]
    fn bounded_store_evicts_oldest_grants_and_rejected_urls() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let tick = Instant::now();
        let mut grants = CdnGrants::default();
        for i in 0..=MAX_ENTRIES {
            let mut distinct = key();
            distinct.resolve.set_path(&format!("/file/{i}"));
            grants.choose_at(distinct, None, &url(&i.to_string(), 2_000), now, tick);
        }
        assert_eq!(grants.entries.len(), MAX_ENTRIES);
        assert_eq!(
            grants.entries.front().unwrap().key.resolve.path(),
            "/file/1"
        );
        grants.reject(&url("1", 2_000));
        assert_eq!(grants.entries.len(), MAX_ENTRIES - 1);
    }
}
