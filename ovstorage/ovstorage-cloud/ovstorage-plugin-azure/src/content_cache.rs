// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reqwest integration for the shared content-cache routing policy.
//!
//! Each `AzureRequest` names its
//! [`RequestClass`](ovstorage_plugin::content_cache::RequestClass) at the call
//! site that builds it. The
//! URL shapes that used to stand in for the class are properties of the public
//! cloud's hostnames rather than of the request: an ADLS Gen2 listing on a
//! private-link `dfs_endpoint`, an emulator, or a loopback test override has no
//! `dfs` host label, and a change-feed chunk read has exactly the URL shape of
//! a blob body. Read from the URL, both classified as cacheable data, so the
//! cache stored a directory listing for its data TTL and change events lagged
//! by the same window. Read from the call site, a listing is a listing wherever
//! it is hosted.

use ovstorage_plugin::content_cache::CacheStatus;
#[cfg(test)]
use ovstorage_plugin::content_cache::RequestClass;
pub(crate) use ovstorage_plugin::content_cache::reqwest::{CacheClient, route};

/// Whether a cache-routed response is the ORIGIN's answer to this request.
///
/// A `HIT`, `STALE` or `UPDATING` response came out of the cache's store. The
/// origin never saw this request, so it never saw the credential on it, and the
/// status it carries — a `200`, or a `403` that nginx keeps for a second — is a
/// verdict on whoever filled the entry, not on this connection. Recording it
/// as either acceptance or refusal would latch a credential judgment on a
/// response the service did not produce.
///
/// `MISS`, `BYPASS` and `EXPIRED` mean the origin answered this request;
/// `REVALIDATED` means it answered the cache's conditional re-check, which
/// carried this request's headers; no marker at all means no cache spoke.
/// Those are the origin's verdicts. A marker that is present but unrecognised
/// is deliberately NOT treated as one: a wrong promotion is unrecoverable on
/// this driver (there is no refresh), while a withheld promotion clears on the
/// next recognised origin answer. The cost of that lean is a cache whose
/// vocabulary this policy does not know — every response `other` — starving
/// promotion, which the `content_cache.status` log line makes diagnosable.
/// An `Age` header also marks a replay, including zero and irrespective of
/// the status label. It withholds credential evidence.
pub(crate) fn is_origin_verdict(status: &CacheStatus) -> bool {
    status.is_origin_verdict()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::content_cache::reqwest::prepare_transmit;
    use reqwest::header::CACHE_CONTROL;

    fn status(value: Option<&str>) -> CacheStatus {
        CacheStatus {
            status: value.map(str::to_string),
            ..CacheStatus::default()
        }
    }

    #[test]
    fn only_origin_answers_count_as_origin_verdicts() {
        for served_by_cache in ["HIT", "hit", "STALE", "UPDATING", "TCP_HIT from edge", ""] {
            assert!(
                !is_origin_verdict(&status(Some(served_by_cache))),
                "{served_by_cache:?} was never seen by the origin for this request"
            );
        }
        for answered_by_origin in [
            "MISS",
            "Miss from cloudfront",
            "BYPASS",
            "EXPIRED",
            "REVALIDATED",
        ] {
            assert!(
                is_origin_verdict(&status(Some(answered_by_origin))),
                "{answered_by_origin:?} is the origin's answer"
            );
        }
        assert!(
            is_origin_verdict(&status(None)),
            "no cache marker means no cache spoke"
        );
    }

    #[test]
    fn transmit_preparation_flips_only_cache_routes_and_marks_metadata() {
        let client = reqwest::Client::new();
        let mut metadata = client
            .head("https://acct.blob.core.windows.net/assets/a.usd?comp=metadata")
            .build()
            .unwrap();
        prepare_transmit(&mut metadata, RequestClass::Metadata).unwrap();
        assert_eq!(metadata.url().scheme(), "http");
        assert_eq!(
            metadata.url().host_str(),
            Some("acct.blob.core.windows.net")
        );
        assert_eq!(metadata.url().query(), Some("comp=metadata"));
        assert_eq!(
            metadata.headers().get(CACHE_CONTROL).unwrap(),
            "no-cache, no-store"
        );

        let mut data = client
            .get("https://acct.blob.core.windows.net/assets/a.usd")
            .build()
            .unwrap();
        prepare_transmit(&mut data, RequestClass::Data).unwrap();
        assert_eq!(data.url().scheme(), "http");
        assert!(
            !data.headers().contains_key(CACHE_CONTROL),
            "an etag-pinned data body stays cacheable by the proxy"
        );

        let mut write = client
            .put("https://acct.blob.core.windows.net/assets/a.usd")
            .build()
            .unwrap();
        prepare_transmit(&mut write, RequestClass::Write).unwrap();
        assert_eq!(write.url().scheme(), "https");
        assert!(!write.headers().contains_key(CACHE_CONTROL));
    }
}
