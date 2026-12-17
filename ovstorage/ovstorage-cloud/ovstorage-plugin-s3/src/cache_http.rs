// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Cache-routed HTTP client for content-cache endpoints.
//!
//! This module builds the hyper-util legacy client that routes S3 requests
//! through a content-cache proxy. Its hyper-rustls connector serves both
//! verified and unverified cache hops:
//!
//! - **Verified** (`build_verified_proxy_client`): HTTPS caches with
//!   `content_cache_tls_verify = true`, and plaintext HTTP caches, use the
//!   combined WebPKI + native root store from `client::s3_tls_config()`.
//! - **Unverified** (`build_unverified_proxy_client`): HTTPS caches with
//!   `content_cache_tls_verify = false` use a permissive `ServerCertVerifier`
//!   that accepts any certificate chain and server name while still checking
//!   handshake signatures, mirroring storage-core's `AcceptAnyCertVerifier`
//!   for `UCC_PROXY_SSL_VERIFYCERT=false`.
//!
//! Both paths route every connection to the content-cache authority
//! whatever the request destination, marking it as proxied so hyper writes
//! absolute-form request targets. The direct S3 client
//! (`client::VerifiedS3HttpClient`) uses the same root store and connector
//! pattern.
//!
//! The reference content-cache image (nginx) presents a self-signed
//! `CN=localhost` certificate regenerated at every start and without a subject
//! alternative name, so no trust-store pin can accept it; the unverified
//! client is what lets the S3 backend run storage-core's proxy job shape
//! (`https://nginx:8443`, verification off).

use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_runtime_api::client::connection::CaptureSmithyConnection;
use aws_smithy_runtime_api::client::http::{
    HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpClient,
    SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponents;
use aws_smithy_types::body::SdkBody;
use aws_smithy_types::retry::ErrorKind;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::connect::{
    Connected, Connection, HttpConnector as TcpConnector, capture_connection,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ovstorage_plugin::content_cache::ContentCache;
use ovstorage_plugin::{Error, ErrorCode, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;

/// Build the Smithy HTTP client for cache-routed S3 requests when the cache
/// endpoint is HTTPS and proxy-hop certificate verification is disabled.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] when `cache` is not the one
/// configuration this client exists for (an `https://` endpoint with
/// `tls_verify = false`), so a caller cannot attach the relaxed verifier to a
/// verified or cleartext hop by mistake, or when the validated cache URL cannot
/// be expressed as an HTTP URI.
pub(crate) fn build_unverified_proxy_client(cache: &ContentCache) -> Result<SharedHttpClient> {
    if cache.proxy.scheme() != "https" || cache.tls_verify {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "the unverified proxy client is only for an https content cache with \
             `content_cache_tls_verify = false`",
        ));
    }
    let proxy: hyper::Uri = cache.proxy.as_str().parse().map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("content-cache URL is not a valid HTTP URI: {err}"),
        )
    })?;
    Ok(SharedHttpClient::new(CacheProxyClient {
        proxy,
        tls: unverified_tls_config(),
        https_only: true,
        tls_verified: false,
        connectors: Mutex::new(HashMap::new()),
    }))
}

/// Build the Smithy HTTP client for cache-routed S3 requests when the cache
/// endpoint is HTTP or verified HTTPS (`content_cache_tls_verify = true`).
///
/// Uses the same combined WebPKI + native root store ([`crate::client::s3_tls_config`])
/// as the direct S3 client.
pub(crate) fn build_verified_proxy_client(cache: &ContentCache) -> Result<SharedHttpClient> {
    if cache.proxy.scheme() == "https" && !cache.tls_verify {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "the verified proxy client requires `content_cache_tls_verify = true` \
             for an https content cache",
        ));
    }
    let proxy: hyper::Uri = cache.proxy.as_str().parse().map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("content-cache URL is not a valid HTTP URI: {err}"),
        )
    })?;
    Ok(SharedHttpClient::new(CacheProxyClient {
        proxy,
        tls: crate::client::s3_tls_config(),
        https_only: false,
        tls_verified: true,
        connectors: Mutex::new(HashMap::new()),
    }))
}

/// `(connect_timeout, read_timeout)` as the SDK hands them to the client.
type ConnectorKey = (Option<Duration>, Option<Duration>);

/// One hyper client per distinct timeout configuration, like Smithy's own
/// connector cache: the orchestrator asks for a connector on every operation,
/// and rebuilding one would discard the connection pool each time.
struct CacheProxyClient {
    proxy: hyper::Uri,
    tls: ClientConfig,
    https_only: bool,
    /// `false` when the TLS config uses the permissive `AcceptAnyCertVerifier`
    /// (the unverified cache path), `true` when it uses the combined-root
    /// verified config from `client::s3_tls_config()`.
    tls_verified: bool,
    connectors: Mutex<HashMap<ConnectorKey, SharedHttpConnector>>,
}

impl std::fmt::Debug for CacheProxyClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheProxyClient")
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl HttpClient for CacheProxyClient {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        _components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        let key = (settings.connect_timeout(), settings.read_timeout());
        let mut connectors = self
            .connectors
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        connectors
            .entry(key)
            .or_insert_with(|| {
                SharedHttpConnector::new(CacheProxyConnector::new(
                    self.proxy.clone(),
                    self.tls.clone(),
                    self.https_only,
                    self.tls_verified,
                    key.0,
                    key.1,
                ))
            })
            .clone()
    }
}

/// A hyper client whose every connection goes to the proxy over TLS (or HTTP
/// when `https_only` is false).
struct CacheProxyConnector {
    client: hyper_util::client::legacy::Client<ProxyConnector, SdkBody>,
    read_timeout: Option<Duration>,
}

impl std::fmt::Debug for CacheProxyConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheProxyConnector")
            .field("read_timeout", &self.read_timeout)
            .finish_non_exhaustive()
    }
}

impl CacheProxyConnector {
    fn new(
        proxy: hyper::Uri,
        tls: ClientConfig,
        https_only: bool,
        tls_verified: bool,
        connect_timeout: Option<Duration>,
        read_timeout: Option<Duration>,
    ) -> Self {
        // Same TCP shape as Smithy's connector: `enforce_http(false)` lets the
        // TCP layer dial an `https://` authority and TCP_NODELAY keeps small
        // metadata requests from waiting on Nagle.
        let mut tcp = TcpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        // `enable_http2` advertises `h2` then `http/1.1` on the proxy hop, the
        // same ALPN offer Smithy's connector makes; hyper-util switches to its
        // HTTP/2 client when the proxy negotiates it.
        let https_builder = HttpsConnectorBuilder::new().with_tls_config(tls);
        let https = if https_only {
            https_builder.https_only()
        } else {
            https_builder.https_or_http()
        }
        .enable_http1()
        .enable_http2()
        .wrap_connector(tcp);
        let connector = ProxyConnector {
            proxy,
            https,
            tls_verified,
            connect_timeout,
        };
        let mut builder = hyper_util::client::legacy::Client::builder(TokioExecutor::new());
        // Required for idle-pool timeouts to fire at all.
        builder.pool_timer(TokioTimer::new());
        Self {
            client: builder.build(connector),
            read_timeout,
        }
    }
}

impl HttpConnector for CacheProxyConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let mut request = match request.try_into_http1x() {
            Ok(request) => request,
            Err(err) => return HttpConnectorFuture::ready(Err(ConnectorError::user(err.into()))),
        };
        // Register a connection retriever so the SDK's
        // `ConnectionPoisoningInterceptor` can poison the pooled hyper
        // connection after a transient error instead of reusing it.
        let captured = capture_connection(&mut request);
        if let Some(capture_smithy_connection) =
            request.extensions().get::<CaptureSmithyConnection>()
        {
            capture_smithy_connection.set_connection_retriever(move || {
                crate::client::extract_smithy_connection(&captured)
            });
        }
        let response = self.client.request(request);
        let read_timeout = self.read_timeout;
        HttpConnectorFuture::new(async move {
            let response = match read_timeout {
                Some(limit) => match tokio::time::timeout(limit, response).await {
                    Ok(response) => response,
                    Err(_) => {
                        return Err(ConnectorError::timeout(Box::new(HttpTimedOut {
                            phase: "response headers",
                            limit,
                        })));
                    }
                },
                None => response.await,
            };
            let response = response
                .map_err(classify_client_error)?
                .map(SdkBody::from_body_1_x);
            HttpResponse::try_from(response).map_err(|err| ConnectorError::other(err.into(), None))
        })
    }
}

/// Map hyper-util's client error onto the Smithy connector error kinds that
/// `aws-smithy-http-client::downcast_error` produces for the same failures, so
/// the SDK's retry classifier and the plugin's error mapping see identical
/// shapes: deadlines are timeouts; connect failures, resets, closed channels
/// and HTTP/2 `GOAWAY` / `REFUSED_STREAM` are retryable I/O errors; a truncated
/// response is a transient "other".
pub(crate) fn classify_client_error(err: hyper_util::client::legacy::Error) -> ConnectorError {
    enum Kind {
        Io,
        Timeout,
        User,
        Incomplete,
        Other,
    }
    let kind = if find_source::<HttpTimedOut>(&err).is_some() {
        Kind::Timeout
    } else if err.is_connect() {
        Kind::Io
    } else if let Some(hyper_err) = find_source::<hyper::Error>(&err) {
        if hyper_err.is_timeout() {
            Kind::Timeout
        } else if hyper_err.is_user() {
            Kind::User
        } else if hyper_err.is_closed()
            || hyper_err.is_canceled()
            || find_source::<io::Error>(hyper_err).is_some()
            || find_source::<h2::Error>(hyper_err).is_some_and(|h2| {
                h2.is_go_away()
                    || (h2.is_reset() && h2.reason() == Some(h2::Reason::REFUSED_STREAM))
            })
        {
            Kind::Io
        } else if hyper_err.is_incomplete_message() {
            Kind::Incomplete
        } else {
            Kind::Other
        }
    } else if find_source::<io::Error>(&err).is_some() {
        Kind::Io
    } else {
        Kind::Other
    };
    let err: BoxError = err.into();
    match kind {
        Kind::Io => ConnectorError::io(err),
        Kind::Timeout => ConnectorError::timeout(err),
        Kind::User => ConnectorError::user(err),
        Kind::Incomplete => ConnectorError::other(err, Some(ErrorKind::TransientError)),
        Kind::Other => ConnectorError::other(err, None),
    }
}

/// Walk an error's source chain for the first error of type `E`.
fn find_source<'a, E: StdError + 'static>(err: &'a (dyn StdError + 'static)) -> Option<&'a E> {
    let mut next = Some(err);
    while let Some(current) = next {
        if let Some(matching) = current.downcast_ref::<E>() {
            return Some(matching);
        }
        next = current.source();
    }
    None
}

/// A connect or response-header deadline elapsed on the HTTP transport.
#[derive(Debug)]
pub(crate) struct HttpTimedOut {
    pub(crate) phase: &'static str,
    pub(crate) limit: Duration,
}

impl std::fmt::Display for HttpTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HTTP {} did not complete within {:?}",
            self.phase, self.limit
        )
    }
}

impl StdError for HttpTimedOut {}

/// Connects every request to the HTTP(S) content-cache authority and marks
/// the connection as proxied, which is what makes hyper send the origin URL in
/// absolute form (Smithy's `handle_http_through_proxy` does the same).
#[derive(Clone)]
struct ProxyConnector {
    proxy: hyper::Uri,
    https: HttpsConnector<TcpConnector>,
    /// `false` for the unverified cache path (permissive verifier),
    /// `true` for the verified path (combined-root `s3_tls_config`).
    tls_verified: bool,
    connect_timeout: Option<Duration>,
}

impl tower_service::Service<hyper::Uri> for ProxyConnector {
    type Response = ProxyConn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<ProxyConn, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), BoxError>> {
        self.https.poll_ready(cx)
    }

    fn call(&mut self, _destination: hyper::Uri) -> Self::Future {
        let connect = self.https.call(self.proxy.clone());
        let connect_timeout = self.connect_timeout;
        let tls_verified = self.tls_verified;
        Box::pin(async move {
            let stream = match connect_timeout {
                Some(limit) => match tokio::time::timeout(limit, connect).await {
                    Ok(connected) => connected?,
                    Err(_) => {
                        return Err(Box::new(HttpTimedOut {
                            phase: "connect",
                            limit,
                        }) as BoxError);
                    }
                },
                None => connect.await?,
            };
            let tls = matches!(stream, MaybeHttpsStream::Https(_));
            let conn = ProxyConn(stream);
            tracing::debug!(
                plugin = "s3",
                negotiated_h2 = conn.connected().is_negotiated_h2(),
                tls,
                tls_verified = tls.then_some(tls_verified),
                "content-cache proxy connection established"
            );
            Ok(conn)
        })
    }
}

/// The HTTP(S) stream to the proxy, reported to hyper as a proxied connection.
struct ProxyConn(MaybeHttpsStream<TokioIo<TcpStream>>);

impl Connection for ProxyConn {
    fn connected(&self) -> Connected {
        // `MaybeHttpsStream` already records a negotiated `h2` ALPN.
        self.0.connected().proxy(true)
    }
}

impl Read for ProxyConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl Write for ProxyConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A rustls client configuration that trusts whatever certificate the proxy
/// presents. Handshake signatures are still verified against the presented
/// certificate, so the session is still authenticated to *that* key; only the
/// chain-of-trust and name checks are skipped, which is exactly what
/// `tls_verify = false` asks for.
fn unverified_tls_config() -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports rustls's default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert { provider }))
        .with_no_client_auth()
}

#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cache_response_streaming_invariant() {
        crate::client::tests::assert_response_streaming_invariant(|uri| {
            SharedHttpConnector::new(CacheProxyConnector::new(
                uri.parse().unwrap(),
                crate::client::s3_tls_config(),
                false,
                true,
                Some(Duration::from_secs(3)),
                Some(Duration::from_secs(3)),
            ))
        })
        .await;
    }

    #[tokio::test]
    async fn cache_connector_registers_smithy_connection_poisoning() {
        crate::client::tests::assert_connection_poisoning(
            |uri| {
                SharedHttpConnector::new(CacheProxyConnector::new(
                    uri.parse().unwrap(),
                    crate::client::s3_tls_config(),
                    false,
                    true,
                    Some(Duration::from_secs(3)),
                    Some(Duration::from_secs(3)),
                ))
            },
            true,
        )
        .await;
    }

    #[test]
    fn builder_accepts_only_an_unverified_https_cache() {
        let cache = ContentCache::parse("https://cache.example:8443", false).unwrap();
        let client = build_unverified_proxy_client(&cache).unwrap();
        assert!(format!("{client:?}").contains("cache.example"));

        for (url, tls_verify) in [
            ("https://cache.example:8443", true),
            ("http://cache.example:8080", false),
            ("http://cache.example:8080", true),
        ] {
            let cache = ContentCache::parse(url, tls_verify).unwrap();
            let error = build_unverified_proxy_client(&cache)
                .expect_err("the relaxed verifier must not attach to a verified or cleartext hop");
            assert_eq!(
                error.code(),
                ErrorCode::InvalidArgument,
                "{url} {tls_verify}"
            );
        }
    }

    #[test]
    fn verified_builder_accepts_verified_https_or_http_cache() {
        for (url, tls_verify) in [
            ("https://cache.example:8443", true),
            ("http://cache.example:8080", false),
            ("http://cache.example:8080", true),
        ] {
            let cache = ContentCache::parse(url, tls_verify).unwrap();
            let client = build_verified_proxy_client(&cache).unwrap();
            assert!(format!("{client:?}").contains("cache.example"));
        }

        let unverified = ContentCache::parse("https://cache.example:8443", false).unwrap();
        let error = build_verified_proxy_client(&unverified)
            .expect_err("verified proxy client must reject unverified https cache");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    /// hyper writes absolute-form request targets only for connections that
    /// report themselves as proxied, which is the whole mechanism this client
    /// relies on.
    #[tokio::test]
    async fn proxy_conn_reports_a_proxied_http1_connection() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        let stream = TcpStream::connect(addr).await.unwrap();
        let conn = ProxyConn(MaybeHttpsStream::Http(TokioIo::new(stream)));
        let connected = conn.connected();
        assert!(connected.is_proxied());
        assert!(!connected.is_negotiated_h2());
        accept.await.unwrap().unwrap();
    }

    #[test]
    fn find_source_walks_the_whole_chain() {
        #[derive(Debug)]
        struct Outer(io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "outer")
            }
        }
        impl StdError for Outer {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(&self.0)
            }
        }
        let outer = Outer(io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        let found = find_source::<io::Error>(&outer).expect("nested io::Error is found");
        assert_eq!(found.kind(), io::ErrorKind::ConnectionReset);
        assert!(find_source::<HttpTimedOut>(&outer).is_none());
    }

    #[test]
    fn timeout_message_is_independent_of_the_routed_hop() {
        let timeout = HttpTimedOut {
            phase: "connect",
            limit: Duration::from_secs(2),
        };
        assert_eq!(
            timeout.to_string(),
            "HTTP connect did not complete within 2s"
        );
    }

    #[test]
    fn accept_any_verifier_trusts_any_chain_but_advertises_real_schemes() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = AcceptAnyServerCert { provider };
        // Signature verification is delegated to the provider's algorithms,
        // so the advertised schemes are the provider's, not an empty list that
        // would make every handshake fail.
        assert!(!verifier.supported_verify_schemes().is_empty());
        let bogus_cert = CertificateDer::from(vec![0u8; 8]);
        let server_name = ServerName::try_from("cache.example").unwrap();
        assert!(
            verifier
                .verify_server_cert(&bogus_cert, &[], &server_name, &[], UnixTime::now())
                .is_ok(),
            "chain and name checks are skipped by design"
        );
    }
}
