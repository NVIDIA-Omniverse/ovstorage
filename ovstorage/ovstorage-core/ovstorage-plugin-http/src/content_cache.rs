// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reqwest integration for the shared content-cache routing policy.

pub(crate) use ovstorage_plugin::content_cache::reqwest::{CacheClient, route};
use ovstorage_plugin::content_cache::{CacheStatus, RequestClass, Route, route_label};
use reqwest::{Method, Url};

/// Surface the result of every response received through the content cache.
///
/// This runs before redirect handling, so intermediate redirect responses are
/// observable just like the final response. `cache` is the cache the hop
/// took, `None` when it went direct. `origin` is the logical URL the hop was
/// addressed to, before [`CacheClient::send`] rewrote the request for the
/// proxy: the event names that URL, redacted, so a log line never shows the
/// cleartext transmit form or a signed query. The field set is the one every
/// cache-routed client emits — see [`CacheStatus`].
pub(crate) fn observe_response(
    response: &reqwest::Response,
    cache: Option<&CacheClient>,
    class: RequestClass,
    method: &Method,
    origin: &Url,
) {
    if cache.is_none() || class.route() != Route::ContentCache {
        return;
    }
    let cache_status = CacheStatus::from_headers(
        response
            .headers()
            .iter()
            .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str(), value))),
    );
    tracing::debug!(
        plugin = "http",
        content_cache.status = %cache_status.status_or_none(),
        content_cache.via = %cache_status.via_or_none(),
        content_cache.age = %cache_status.age_or_none(),
        http.method = %method,
        http.version = ?response.version(),
        url = %ovstorage_plugin::RedactedUrl(origin),
        "http: content-cache response"
    );
    cache_status.record_metric_for(route_label::HTTP);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::content_cache::ContentCache;
    use ovstorage_plugin::content_cache::reqwest::prepare_transmit;
    use reqwest::header::CACHE_CONTROL;

    #[test]
    fn transmit_preparation_requires_cache_and_marks_only_metadata() {
        let client = reqwest::Client::new();
        let mut metadata = client
            .head("https://origin.example/object?signature=presigned")
            .header("X-Api-Key", "tenant-a")
            .build()
            .unwrap();
        assert_eq!(
            route(&metadata, RequestClass::Metadata, true),
            Route::ContentCache
        );
        prepare_transmit(&mut metadata, RequestClass::Metadata).unwrap();
        assert_eq!(metadata.url().scheme(), "http");
        assert_eq!(metadata.url().query(), Some("signature=presigned"));
        assert_eq!(
            metadata.headers().get(CACHE_CONTROL).unwrap(),
            "no-cache, no-store"
        );

        let mut data = client.get("https://origin.example/object").build().unwrap();
        prepare_transmit(&mut data, RequestClass::Data).unwrap();
        assert_eq!(data.url().scheme(), "http");
        assert!(!data.headers().contains_key(CACHE_CONTROL));

        // A payload under a credential header routes direct, so it is sent
        // on the direct client and never prepared: it leaves exactly as
        // signed.
        let header_authorized = client
            .get("https://origin.example/object")
            .header("X-Api-Key", "tenant-a")
            .build()
            .unwrap();
        assert_eq!(
            route(&header_authorized, RequestClass::Data, true),
            Route::Direct
        );
    }
    #[tokio::test]
    async fn proxy_wire_preserves_authority_and_refuses_unsupported_port() {
        use ovstorage_plugin_test::{
            CannedHttpResponse, ProxyMode, ScriptedForwardProxy, request_has_header, request_target,
        };
        let proxy =
            ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new("200 OK", "ok")));
        let cache = ContentCache::parse(proxy.endpoint(), true).unwrap();
        let client = reqwest::Client::new();
        let cache_client = CacheClient::new(reqwest::Client::builder(), &cache).unwrap();
        for authority in ["origin.example", "origin.example:8443", "[::1]:8443"] {
            let origin = format!("https://{authority}/a%2Fb?sig=a%2Bb");
            let request = client.get(&origin).build().unwrap();
            cache_client
                .send(request, RequestClass::Data)
                .await
                .unwrap()
                .unwrap()
                .bytes()
                .await
                .unwrap();
            let requests = proxy.requests();
            let raw = requests.last().unwrap();
            let target = format!("http://{authority}/a%2Fb?sig=a%2Bb");
            assert_eq!(request_target(raw), Some(target.as_str()));
            assert!(request_has_header(raw, "host", authority), "{raw}");
        }
        let unsupported = client
            .get("https://origin.example:80/object?sig=kept")
            .build()
            .unwrap();
        assert_eq!(
            cache_client
                .send(unsupported, RequestClass::Data)
                .await
                .unwrap_err()
                .code(),
            ovstorage_plugin::ErrorCode::InvalidArgument
        );
        assert_eq!(proxy.requests().len(), 3);
    }
}
