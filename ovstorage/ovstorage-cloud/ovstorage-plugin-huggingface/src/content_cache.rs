// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reqwest integration for the shared content-cache routing policy: which Hub
//! requests ride the cache, what they carry on the wire, and how a flaky cache
//! hop is prepared. The host retry layer owns retries.

use ovstorage_plugin::ConfigField;
use ovstorage_plugin::content_cache::RequestClass;
use reqwest::Method;
#[cfg(test)]
use reqwest::header::CACHE_CONTROL;

pub(crate) fn config_fields() -> Vec<ConfigField> {
    ovstorage_plugin::content_cache::config_fields()
}

pub(crate) use ovstorage_plugin::content_cache::reqwest::CacheClient;

/// Class of a JSON-API request, chosen by method.
///
/// Bodyless `GET`/`HEAD` lookups (`revision`, `tree`, `commits`) are
/// [`RequestClass::Metadata`]: they ride the cache route, so the cache stays
/// the single egress for reads, and carry `no-cache, no-store` so a
/// bearer-authorized answer is never stored. `POST paths-info` stays direct.
/// It carries a body, the UCC's nginx configuration bypasses and never stores
/// any write-method request, and the client-library reference sends only
/// `GET`/`HEAD` through its proxy — so routing it through the cache would spend
/// a body-carrying round trip on the proxy for zero cache benefit and widen the
/// request shapes the cache must accept. [`RequestClass::ControlPlane`] is the
/// direct route with no cache semantics. Mutations take
/// [`mutation_request_class`] instead.
pub(crate) fn api_request_class(method: &Method) -> RequestClass {
    match method.as_str() {
        "GET" | "HEAD" => RequestClass::Metadata,
        _ => RequestClass::ControlPlane,
    }
}

/// Class of a mutating request: `preupload`, `commit`, the LFS batch, the
/// LFS upload `PUT`s, the multipart completion and the verify, a
/// repository's and a Storage Bucket's write-token `GET`, and a bucket's
/// batch `POST`. A read cache does not participate in commit semantics, so
/// every mutation is [`RequestClass::Write`], which always routes direct
/// whatever the URL's origin; the bearer goes to the Hub alone and no proxy
/// ever sees a commit body, an upload, or a write token. The CAS traffic a
/// bucket write and a streamed repository write perform is hf-xet's own
/// client's and never touches the cache either.
pub(crate) fn mutation_request_class() -> RequestClass {
    RequestClass::Write
}

/// Class of one hop in `read`'s resolve chain.
///
/// A same-origin hop — the `resolve` GET itself, or a relative `Location` such
/// as the Hub's resolve-cache path — carries the connection's bearer, and its
/// answer is authorized BY that bearer: the same URL yields a 302, a 200, or a
/// 404 depending on who asks. The cache keys entries on method, host, URI, and
/// a few conditional headers, never on `Authorization`, so a stored
/// same-origin answer would be served to the next principal that asks for the
/// URL. Such hops are therefore [`RequestClass::Metadata`]: they ride the cache
/// route but carry `Cache-Control: no-cache, no-store`, which nginx honours as
/// bypass + no-store. The shared header-credential rule
/// ([`RequestClass::route_for`]) keeps metadata on the cache route whatever
/// authorizes it. The off-origin hop is the signed
/// CDN/LFS URL — unauthenticated (the signature in the query is the grant, and
/// the query is part of the cache key), immutable (the URL names one content
/// sha), and the only bytes worth caching — so it is [`RequestClass::Data`]
/// and carries no cache directive.
pub(crate) fn resolve_hop_class(same_origin: bool) -> RequestClass {
    if same_origin {
        RequestClass::Metadata
    } else {
        RequestClass::Data
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::content_cache::Route;
    use ovstorage_plugin::content_cache::reqwest::prepare_transmit;
    #[test]
    fn metadata_and_data_are_prepared_only_after_request_build() {
        let client = reqwest::Client::new();
        let mut metadata = client
            .get("https://huggingface.co/api/models/acme/demo")
            .build()
            .unwrap();
        prepare_transmit(&mut metadata, RequestClass::Metadata).unwrap();
        assert_eq!(metadata.url().scheme(), "http");
        assert_eq!(
            metadata.headers().get(CACHE_CONTROL).unwrap(),
            "no-cache, no-store"
        );

        let mut data = client
            .get("https://cdn.example/blob?Signature=signed")
            .build()
            .unwrap();
        prepare_transmit(&mut data, RequestClass::Data).unwrap();
        assert_eq!(data.url().scheme(), "http");
        assert_eq!(data.url().query(), Some("Signature=signed"));
        assert!(!data.headers().contains_key(CACHE_CONTROL));
    }

    #[test]
    fn api_requests_ride_the_cache_only_when_bodyless() {
        assert_eq!(api_request_class(&Method::GET), RequestClass::Metadata);
        assert_eq!(api_request_class(&Method::HEAD), RequestClass::Metadata);
        let post = api_request_class(&Method::POST);
        assert_eq!(post, RequestClass::ControlPlane);
        assert_eq!(post.route(), Route::Direct);
        assert_eq!(post.cache_control(), None);
    }

    #[test]
    fn mutations_always_route_direct() {
        let class = mutation_request_class();
        assert_eq!(class, RequestClass::Write);
        assert_eq!(class.route(), Route::Direct);
        assert_eq!(class.cache_control(), None);
    }

    #[test]
    fn resolve_hops_are_metadata_on_origin_and_data_off_origin() {
        let same_origin = resolve_hop_class(true);
        assert_eq!(same_origin, RequestClass::Metadata);
        assert_eq!(same_origin.route(), Route::ContentCache);
        assert_eq!(same_origin.cache_control(), Some("no-cache, no-store"));
        let cdn = resolve_hop_class(false);
        assert_eq!(cdn, RequestClass::Data);
        assert_eq!(cdn.route(), Route::ContentCache);
        assert_eq!(cdn.cache_control(), None);
    }
}
