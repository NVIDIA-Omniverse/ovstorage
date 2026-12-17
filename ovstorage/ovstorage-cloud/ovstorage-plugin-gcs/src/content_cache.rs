// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reqwest integration for the shared content-cache routing policy.

pub(crate) use ovstorage_plugin::content_cache::reqwest::{CacheClient, route};
use ovstorage_plugin::content_cache::{CacheStatus, RequestClass};
use reqwest::{Method, Url};

/// Whether a cache-routed response is the origin's own answer to the request
/// as transmitted, rather than a replay of one it produced earlier.
///
/// `MISS`, `BYPASS`, `EXPIRED` and `REVALIDATED` all mean the proxy forwarded
/// this request — `Authorization` header included — and relayed what the
/// origin answered, or was told by the origin to keep serving what it had; no
/// status header at all means nothing on the path claimed to have cached it.
/// `HIT`, `STALE` and `UPDATING` replay a stored body the origin produced for
/// some EARLIER request, and nginx keys that store on method, URL and a few
/// validators but never on the bearer, so such a response says nothing about
/// this credential. An unrecognised status cannot be shown to be either kind
/// and is treated as a replay: the cost of that error is a promotion deferred
/// to the next fetched or direct answer, while the cost of the opposite error
/// is a promotion that on gcs cannot be undone.
/// An `Age` header also marks a replay, including zero and irrespective of
/// the status label. It withholds credential evidence.
pub(crate) fn origin_answered(status: &CacheStatus) -> bool {
    status.is_origin_verdict()
}

/// Classify a GCS JSON API operation for transport routing.
///
/// An `alt=media` download is Data. A keyless credential's download carries
/// its bearer in `Authorization`, so [`route`] sends it direct to the origin
/// under the shared header-credential rule (`RequestClass::route_for`): a
/// cache keyed without the bearer could never store it, and the bearer stays
/// off the proxy hop. Anonymous and V4-signed media keep the cache route.
pub(crate) fn classify(method: &Method, url: &Url) -> RequestClass {
    match method.as_str() {
        "PUT" | "POST" | "PATCH" | "DELETE" => RequestClass::Write,
        "GET" if downloads_media(url) => RequestClass::Data,
        "GET" | "HEAD" => RequestClass::Metadata,
        _ => RequestClass::ControlPlane,
    }
}

fn downloads_media(url: &Url) -> bool {
    url.query_pairs()
        .any(|(key, value)| key == "alt" && value == "media")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::content_cache::Route;
    use ovstorage_plugin::content_cache::reqwest::prepare_transmit;
    use reqwest::header::CACHE_CONTROL;

    #[test]
    fn classifies_gcs_data_metadata_writes_and_control_requests() {
        let metadata = Url::parse("https://storage.googleapis.com/storage/v1/b/b/o/a").unwrap();
        let media =
            Url::parse("https://storage.googleapis.com/storage/v1/b/b/o/a?alt=media").unwrap();

        assert_eq!(classify(&Method::GET, &media), RequestClass::Data);
        assert_eq!(classify(&Method::GET, &metadata), RequestClass::Metadata);
        assert_eq!(classify(&Method::HEAD, &metadata), RequestClass::Metadata);
        for method in [Method::PUT, Method::POST, Method::PATCH, Method::DELETE] {
            assert_eq!(classify(&method, &metadata), RequestClass::Write);
        }
        assert_eq!(
            classify(&Method::OPTIONS, &metadata),
            RequestClass::ControlPlane
        );
    }

    #[test]
    fn origin_answered_separates_fetched_verdicts_from_replays() {
        let status = |value: Option<&str>| {
            CacheStatus::from_headers(value.map(|value| ("x-cache-status", value)))
        };
        for fetched in [
            None,
            Some("MISS"),
            Some("BYPASS"),
            Some("EXPIRED"),
            Some("REVALIDATED"),
        ] {
            assert!(
                origin_answered(&status(fetched)),
                "{fetched:?} means the origin answered this request"
            );
        }
        for replayed in [
            Some("HIT"),
            Some("hit from cache-1"),
            Some("STALE"),
            Some("UPDATING"),
            Some("TCP_MEM_HIT"),
        ] {
            assert!(
                !origin_answered(&status(replayed)),
                "{replayed:?} did not consult the origin for this request"
            );
        }
    }

    #[test]
    fn transmit_preparation_flips_only_cache_routes_and_sends_bearer_media_direct() {
        let client = reqwest::Client::new();
        let mut metadata = client
            .get("https://storage.googleapis.com/storage/v1/b/b/o/a")
            .bearer_auth("user-token")
            .build()
            .unwrap();
        let class = classify(metadata.method(), metadata.url());
        assert_eq!(route(&metadata, class, false), Route::ContentCache);
        prepare_transmit(&mut metadata, class).unwrap();
        assert_eq!(metadata.url().scheme(), "http");
        assert_eq!(
            metadata.headers().get(CACHE_CONTROL).unwrap(),
            "no-cache, no-store"
        );

        // A keyless credential's media download carries the bearer, and a
        // cache keyed without it would replay the body to anyone: it goes
        // direct, and the cache transport refuses it.
        let mut bearer_media = client
            .get("https://storage.googleapis.com/storage/v1/b/b/o/a?alt=media")
            .bearer_auth("user-token")
            .build()
            .unwrap();
        let class = classify(bearer_media.method(), bearer_media.url());
        assert_eq!(route(&bearer_media, class, false), Route::Direct);
        assert!(prepare_transmit(&mut bearer_media, class).is_err());
        assert_eq!(bearer_media.url().scheme(), "https");

        // Anonymous and V4-signed media carry no header credential: the URL
        // is the whole grant and part of the key, so the body stays cacheable.
        for url in [
            "https://storage.googleapis.com/storage/v1/b/b/o/a?alt=media",
            "https://storage.googleapis.com/b/a?X-Goog-Signature=signed",
        ] {
            let mut media = client.get(url).build().unwrap();
            assert_eq!(
                route(&media, RequestClass::Data, false),
                Route::ContentCache,
                "{url}"
            );
            prepare_transmit(&mut media, RequestClass::Data).unwrap();
            assert_eq!(media.url().scheme(), "http");
            assert!(!media.headers().contains_key(CACHE_CONTROL), "{url}");
        }

        let mut write = client
            .post("https://storage.googleapis.com/upload/storage/v1/b/b/o")
            .build()
            .unwrap();
        prepare_transmit(&mut write, RequestClass::Write).unwrap();
        assert_eq!(write.url().scheme(), "https");
        assert!(!write.headers().contains_key(CACHE_CONTROL));
    }
}
