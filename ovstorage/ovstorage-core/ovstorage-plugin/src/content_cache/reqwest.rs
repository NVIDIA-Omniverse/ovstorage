// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! HTTP client mechanics shared by content-cache-aware plugins.

pub mod checksum;
pub mod parallel;
pub mod resource;

use super::{CACHE_READ_TIMEOUT, CONNECT_TIMEOUT, ContentCache, RequestClass, Route, transmit_url};
use crate::{Error, ErrorCode, Result};
use ::reqwest::header::{AUTHORIZATION, CACHE_CONTROL, HeaderValue, LOCATION};
use ::reqwest::{Client, ClientBuilder, Request, Response};
use std::time::Duration;

/// cbindgen:ignore
/// Rust-only HTTP transport policy. The redirect hop limit every in-tree HTTP
/// client follows by, matching reqwest's own automatic limit.
pub const MAX_REDIRECT_HOPS: usize = 10;

/// An HTTP client whose only way out is the content-cache proxy, and only with
/// a request rewritten for it.
///
/// The client's TLS relaxation, `tls_verify = false` on an `https://` cache,
/// covers every TLS session it opens. The proxy is its only TLS peer as long
/// as every request reaches the proxy as a plain-HTTP absolute-form request.
/// An `https://` request would instead be tunnelled through the proxy with
/// `CONNECT`, and the TLS session to the origin would run under the same
/// relaxation. So the inner client is never handed out, and [`Self::send`] is
/// the only way to send on it.
#[derive(Clone)]
pub struct CacheClient {
    inner: Client,
}

impl CacheClient {
    /// Build a cache client from `builder`, which carries the caller's own
    /// settings (product identity, default headers, redirect policy, total
    /// timeout). The cache proxy, the proxy-hop timeouts, and the TLS policy
    /// are applied last and replace any the builder set.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidArgument`] when reqwest rejects the proxy URL, and
    /// [`ErrorCode::Internal`] when the client cannot be built.
    pub fn new(builder: ClientBuilder, cache: &ContentCache) -> Result<Self> {
        Self::with_connect_timeout(builder, cache, CONNECT_TIMEOUT)
    }

    /// [`CacheClient::new`] with the proxy hop's connect budget given
    /// explicitly, normally the result of
    /// [`connect_timeout_from_config`](super::connect_timeout_from_config).
    ///
    /// # Errors
    ///
    /// As [`CacheClient::new`].
    #[doc(hidden)]
    pub fn with_connect_timeout(
        builder: ClientBuilder,
        cache: &ContentCache,
        connect_timeout: Duration,
    ) -> Result<Self> {
        let inner = apply_to_builder(builder, cache, connect_timeout)?
            .build()
            .map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    format!("content-cache HTTP client initialization failed: {error}"),
                )
            })?;
        Ok(Self { inner })
    }

    /// Send `request` through the content cache after [`prepare_transmit`].
    ///
    /// The request may be built on any client. reqwest applies the executing
    /// client's default headers, proxy, and timeouts when it sends, so this
    /// client's own settings apply whichever client built the request.
    ///
    /// # Errors
    ///
    /// The outer `Err` is a refusal, and nothing was sent:
    /// [`ErrorCode::Internal`] for a class that always routes direct (a write
    /// or control-plane call), whatever [`prepare_transmit`] refuses, and
    /// [`ErrorCode::Internal`] for a request whose URL is still not `http`
    /// after it. The inner `Err` is the transport's: no response arrived.
    pub async fn send(
        &self,
        mut request: Request,
        class: RequestClass,
    ) -> Result<std::result::Result<Response, ::reqwest::Error>> {
        // Writes and control-plane calls never take the cache route, whatever
        // their URL, so the proxy never sees them even on a plain-HTTP origin.
        if class.route() != Route::ContentCache {
            return Err(Error::new(
                ErrorCode::Internal,
                format!(
                    "a {class:?} request reached the content-cache transport; that class \
                     is always sent direct to the origin"
                ),
            ));
        }
        prepare_transmit(&mut request, class)?;
        if request.url().scheme() != "http" {
            return Err(Error::new(
                ErrorCode::Internal,
                format!(
                    "a {class:?} request with a `{}` URL reached the content-cache transport; \
                     only a plain-HTTP request may be sent to the proxy",
                    request.url().scheme()
                ),
            ));
        }
        Ok(self.inner.execute(request).await)
    }
}

/// Configure only the cache hop; direct-origin builders remain independent.
fn apply_to_builder(
    builder: ClientBuilder,
    cache: &ContentCache,
    connect_timeout: Duration,
) -> Result<ClientBuilder> {
    let proxy = ::reqwest::Proxy::all(cache.proxy.as_str()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("invalid content-cache proxy configuration: {error}"),
        )
    })?;
    Ok(builder
        .proxy(proxy)
        .connect_timeout(connect_timeout)
        .read_timeout(CACHE_READ_TIMEOUT)
        .danger_accept_invalid_certs(accept_invalid_proxy_certs(cache)))
}

/// Whether the cache client accepts any certificate: only for an `https://`
/// cache with `tls_verify` off. An `http://` cache has no TLS hop to relax.
fn accept_invalid_proxy_certs(cache: &ContentCache) -> bool {
    cache.proxy.scheme() == "https" && !cache.tls_verify
}

/// Select the route for a built request: [`RequestClass::route_to`] its URL,
/// with `Authorization` recognised as a header credential whoever attached it
/// (a bearer, Basic auth from URL userinfo, a Shared Key signature).
/// `header_credential` says the request carries a credential under another
/// header name, such as an API key or a session cookie, which only the
/// client can recognise.
///
/// Call this before choosing the client a request is sent on: a
/// header-authorized payload, and any request to a plain-`http` origin, goes
/// on the direct client and never reaches [`CacheClient::send`].
pub fn route(request: &Request, class: RequestClass, header_credential: bool) -> Route {
    class.route_to(
        request.url(),
        header_credential || request.headers().contains_key(AUTHORIZATION),
    )
}

/// Rewrite only after origin signing and credential attachment are complete.
/// [`CacheClient::send`] applies this to every request it sends.
///
/// A request to a plain-`http` origin, and a payload request carrying
/// `Authorization`, are refused with [`ErrorCode::Internal`]. The shared rule
/// sends both direct ([`route`]), so reaching here means the client was
/// chosen without consulting the rule. Failing the request is the one
/// outcome that keeps the credential off the proxy hop, and the origin from
/// being fetched over `https`, in every build.
pub fn prepare_transmit(request: &mut Request, class: RequestClass) -> Result<()> {
    if class.route() != Route::ContentCache {
        return Ok(());
    }
    if request.url().scheme() != "https" {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "a request to a `{}` origin reached the content-cache transport; only an \
                 `https` origin can be fetched through the cache, so it must be sent direct",
                request.url().scheme()
            ),
        ));
    }
    if route(request, class, false) != Route::ContentCache {
        return Err(Error::new(
            ErrorCode::Internal,
            "a header-authorized payload request reached the content-cache transport; \
             it must be sent direct to the origin",
        ));
    }
    *request.url_mut() = transmit_url(request.url())?;
    if let Some(value) = class.cache_control() {
        request
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static(value));
    }
    Ok(())
}

/// A Location value on a redirect status reqwest follows automatically.
pub fn redirect_location(response: &Response) -> Option<&str> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    response.headers().get(LOCATION)?.to_str().ok()
}

/// Include connector/TLS causes after the caller removes the request URL
/// with `reqwest::Error::without_url`.
pub fn describe_transport_error(error: &::reqwest::Error) -> String {
    let mut text = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;

    fn data_request(client: &::reqwest::Client) -> ::reqwest::RequestBuilder {
        client.get("https://origin.example/object?generation=7")
    }

    fn cache_control(request: &Request) -> Option<&str> {
        request
            .headers()
            .get(CACHE_CONTROL)
            .map(|value| value.to_str().unwrap())
    }

    /// A plain-HTTP forward proxy that records the head of every request it
    /// receives. It refuses `CONNECT` with `405`, as the reference proxy does,
    /// and answers anything else `200 OK`.
    struct RecordingProxy {
        endpoint: String,
        requests: Arc<Mutex<Vec<String>>>,
        accepts: Arc<AtomicUsize>,
    }

    impl RecordingProxy {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let accepts = Arc::new(AtomicUsize::new(0));
            let (seen, accepted) = (Arc::clone(&requests), Arc::clone(&accepts));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                        head.push(byte[0]);
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let reply = if head.starts_with("CONNECT ") {
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    seen.lock().unwrap().push(head);
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            Self {
                endpoint,
                requests,
                accepts,
            }
        }

        fn cache_client(&self, builder: ClientBuilder) -> CacheClient {
            CacheClient::new(builder, &ContentCache::parse(&self.endpoint, true).unwrap()).unwrap()
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn accepts(&self) -> usize {
            self.accepts.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn only_an_https_cache_without_verification_accepts_invalid_certificates() {
        for (url, tls_verify, accepts) in [
            ("https://cache.example:8443/", false, true),
            ("https://cache.example:8443/", true, false),
            // No TLS hop to relax: the flag could only weaken a tunnel to an
            // origin, which the client never opens.
            ("http://cache.example:8080/", false, false),
            ("http://cache.example:8080/", true, false),
        ] {
            let cache = ContentCache::parse(url, tls_verify).unwrap();
            assert_eq!(
                accept_invalid_proxy_certs(&cache),
                accepts,
                "{url} tls_verify={tls_verify}"
            );
        }
    }

    #[tokio::test]
    async fn send_reaches_the_proxy_in_plain_http_absolute_form_and_never_tunnels() {
        let proxy = RecordingProxy::spawn();
        // The request is built on another client; the cache client's own
        // settings still apply when it sends.
        let cache = proxy.cache_client(Client::builder().user_agent("ovstorage-test/1"));
        for (class, cache_control) in [
            (RequestClass::Data, None),
            (RequestClass::Metadata, Some("no-cache, no-store")),
        ] {
            let request = Client::new()
                .get("https://origin.example:8443/object?sig=kept")
                .build()
                .unwrap();
            let outcome = cache.send(request, class).await.unwrap();
            let requests = proxy.requests();
            let head = requests.last().unwrap();
            assert!(
                head.starts_with("GET http://origin.example:8443/object?sig=kept HTTP/1.1\r\n"),
                "{class:?}: {head}"
            );
            let head = head.to_ascii_lowercase();
            assert!(head.contains("\r\nhost: origin.example:8443\r\n"), "{head}");
            assert!(
                head.contains("\r\nuser-agent: ovstorage-test/1\r\n"),
                "{head}"
            );
            assert_eq!(
                head.contains("\r\ncache-control: no-cache, no-store\r\n"),
                cache_control.is_some(),
                "{class:?}: {head}"
            );
            assert_eq!(outcome.unwrap().status(), 200, "{class:?}");
        }
        assert_eq!(proxy.accepts(), 2);
    }

    #[tokio::test]
    async fn send_refuses_a_header_authorized_payload_without_connecting() {
        let proxy = RecordingProxy::spawn();
        let cache = proxy.cache_client(Client::builder());
        let bearer = data_request(&Client::new())
            .bearer_auth("principal-a")
            .build()
            .unwrap();
        let refusal = cache.send(bearer, RequestClass::Data).await.unwrap_err();
        assert_eq!(refusal.code(), ErrorCode::Internal);
        assert_eq!(proxy.accepts(), 0);
    }

    #[tokio::test]
    async fn send_refuses_an_https_origin_on_explicit_port_80_without_connecting() {
        let proxy = RecordingProxy::spawn();
        let cache = proxy.cache_client(Client::builder());
        let request = Client::new()
            .get("https://origin.example:80/object?sig=kept")
            .build()
            .unwrap();
        let refusal = cache.send(request, RequestClass::Data).await.unwrap_err();
        assert_eq!(refusal.code(), ErrorCode::InvalidArgument);
        assert_eq!(proxy.accepts(), 0);
    }

    #[tokio::test]
    async fn send_refuses_a_request_the_rewrite_leaves_https() {
        let proxy = RecordingProxy::spawn();
        let cache = proxy.cache_client(Client::builder());
        // `prepare_transmit` leaves a direct class as signed. Sent here it
        // would be tunnelled to the origin, so the scheme check refuses it.
        for class in [RequestClass::Write, RequestClass::ControlPlane] {
            let request = Client::new()
                .put("https://origin.example/object")
                .build()
                .unwrap();
            let refusal = cache.send(request, class).await.unwrap_err();
            assert_eq!(refusal.code(), ErrorCode::Internal, "{class:?}");
        }
        assert_eq!(proxy.accepts(), 0);
    }

    #[tokio::test]
    async fn send_refuses_a_direct_class_even_on_a_plain_http_origin() {
        let proxy = RecordingProxy::spawn();
        let cache = proxy.cache_client(Client::builder());
        // A plain-HTTP URL survives the scheme check, so the class itself
        // must keep writes and control-plane calls off the proxy.
        for class in [RequestClass::Write, RequestClass::ControlPlane] {
            let request = Client::new()
                .put("http://origin.example/object")
                .build()
                .unwrap();
            let refusal = cache.send(request, class).await.unwrap_err();
            assert_eq!(refusal.code(), ErrorCode::Internal, "{class:?}");
        }
        assert_eq!(proxy.accepts(), 0);
    }

    #[test]
    fn a_data_request_carrying_authorization_routes_direct() {
        let client = ::reqwest::Client::new();
        let bearer = data_request(&client)
            .bearer_auth("principal-a")
            .build()
            .unwrap();
        assert_eq!(route(&bearer, RequestClass::Data, false), Route::Direct);

        // URL userinfo becomes `Authorization: Basic` when the request is
        // built, so it is a header credential like any other.
        let basic = client
            .get("https://user:pass@origin.example/object")
            .build()
            .unwrap();
        assert_eq!(route(&basic, RequestClass::Data, false), Route::Direct);

        // Metadata keeps the cache route whatever authorizes it, and carries
        // the no-store policy there.
        let mut metadata = data_request(&client)
            .bearer_auth("principal-a")
            .build()
            .unwrap();
        assert_eq!(
            route(&metadata, RequestClass::Metadata, false),
            Route::ContentCache
        );
        prepare_transmit(&mut metadata, RequestClass::Metadata).unwrap();
        assert_eq!(metadata.url().scheme(), "http");
        assert_eq!(cache_control(&metadata), Some("no-cache, no-store"));
    }

    #[test]
    fn a_header_authorized_payload_is_refused_on_the_cache_route() {
        let client = ::reqwest::Client::new();
        let mut bearer = data_request(&client)
            .bearer_auth("principal-a")
            .build()
            .unwrap();
        assert_eq!(
            prepare_transmit(&mut bearer, RequestClass::Data)
                .unwrap_err()
                .code(),
            ErrorCode::Internal
        );
        // Refused before any rewrite: the request is left as signed.
        assert_eq!(bearer.url().scheme(), "https");
        assert_eq!(cache_control(&bearer), None);
    }

    #[test]
    fn a_data_request_without_header_credentials_stays_cacheable() {
        let client = ::reqwest::Client::new();
        let mut anonymous = data_request(&client).build().unwrap();
        assert_eq!(
            route(&anonymous, RequestClass::Data, false),
            Route::ContentCache
        );
        prepare_transmit(&mut anonymous, RequestClass::Data).unwrap();
        assert_eq!(anonymous.url().scheme(), "http");
        assert_eq!(cache_control(&anonymous), None);

        // A grant in the query is part of the cache key, which partitions the
        // cache by credential.
        let mut presigned = client
            .get("https://origin.example/object?X-Amz-Signature=signed")
            .build()
            .unwrap();
        assert_eq!(
            route(&presigned, RequestClass::Data, false),
            Route::ContentCache
        );
        prepare_transmit(&mut presigned, RequestClass::Data).unwrap();
        assert_eq!(cache_control(&presigned), None);
        assert_eq!(presigned.url().query(), Some("X-Amz-Signature=signed"));
    }

    #[test]
    fn a_plain_http_origin_routes_direct_and_is_refused_on_the_cache_route() {
        let client = ::reqwest::Client::new();
        for class in [RequestClass::Data, RequestClass::Metadata] {
            let mut request = client.get("http://origin.example/object").build().unwrap();
            assert_eq!(route(&request, class, false), Route::Direct, "{class:?}");
            assert_eq!(
                prepare_transmit(&mut request, class).unwrap_err().code(),
                ErrorCode::Internal,
                "{class:?}"
            );
            // Refused before any rewrite.
            assert_eq!(cache_control(&request), None, "{class:?}");
        }
    }

    #[test]
    fn a_data_request_the_client_marks_header_authorized_routes_direct() {
        let client = ::reqwest::Client::new();
        let api_key = data_request(&client)
            .header("X-Api-Key", "tenant-a")
            .build()
            .unwrap();
        assert_eq!(route(&api_key, RequestClass::Data, true), Route::Direct);
        // A custom header is not recognisable as a credential on its own.
        assert_eq!(
            route(&api_key, RequestClass::Data, false),
            Route::ContentCache
        );
    }

    #[test]
    fn header_credentials_do_not_move_a_direct_request_onto_the_cache() {
        let client = ::reqwest::Client::new();
        for class in [RequestClass::Write, RequestClass::ControlPlane] {
            let mut request = client
                .put("https://origin.example/object")
                .bearer_auth("principal-a")
                .build()
                .unwrap();
            assert_eq!(route(&request, class, true), Route::Direct, "{class:?}");
            prepare_transmit(&mut request, class).unwrap();
            assert_eq!(request.url().scheme(), "https", "{class:?}");
            assert_eq!(cache_control(&request), None, "{class:?}");
        }
    }
}
