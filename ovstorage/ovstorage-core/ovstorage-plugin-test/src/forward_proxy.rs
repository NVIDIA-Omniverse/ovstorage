// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Absolute-form forward-proxy fixtures for HTTP transport tests.
//!
//! [`ScriptedForwardProxy`] stands in for the usd-content-cache (UCC) nginx
//! deployment that production storage reads traverse. It models the parts of
//! that proxy a transport test can observe, so hermetic suites assert the
//! same invariants the live tier does:
//!
//! - **Request shape.** Absolute-form request lines only; `CONNECT` is
//!   refused with `405` because the real proxy is a plain HTTP server block
//!   with no tunnelling. Requests reach the upstream in origin form with the
//!   `Host` header intact (`proxy_set_header Host $http_host`).
//! - **Host routing.** nginx forwards with `proxy_pass https://$http_host`,
//!   so the destination is whatever the client put in `Host`.
//!   [`ScriptedForwardProxy::route_host`] and
//!   [`ScriptedForwardProxy::expect_authority`] make the fixture route the
//!   same way and fail loudly (`502`, recorded in
//!   [`ScriptedForwardProxy::host_mismatches`]) when a client addresses the
//!   proxy itself instead of the origin.
//! - **Header stripping.** [`ScriptedForwardProxy::strip_unsafe_header_names`]
//!   drops the header names nginx's parser rejects, using the shared
//!   [`header_name_survives_proxy`] rule so the fixture and the plugins can
//!   never disagree about which names survive.
//! - **Cache semantics.** [`ProxyMode::CachingRelay`] keeps an in-memory store
//!   keyed and gated like the UCC `nginx.conf` and stamps `X-Cache-Status`
//!   with the value `$upstream_cache_status` would carry.
//! - **TLS.** [`ProxyTls::SelfSigned`] serves an untrusted certificate, as the
//!   UCC container generates one at start. It advertises no ALPN, so clients
//!   that offer `h2` fall back to HTTP/1.1 silently.
//!   [`ProxyTls::SelfSignedAlpnHttp1`] advertises `http/1.1` explicitly: a
//!   client offering `h2, http/1.1` negotiates HTTP/1.1 observably, and one
//!   offering only `h2` fails the handshake with a `no_application_protocol`
//!   alert. There is deliberately no h2 server.
//! - **Unavailability.** [`ScriptedForwardProxy::spawn_refusing`] keeps a port
//!   bound and closes every connection unanswered, so retry budgets can be
//!   counted deterministically via [`RefusingProxy::accepts`].

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::HANG_GUARD;

use ovstorage_plugin::content_cache::header_name_survives_proxy;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};

use crate::scripted_http::{CannedHttpResponse, read_http_request_from};

pub(crate) const TEST_CERTIFICATE_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC4jCCAcqgAwIBAgIUAhKeC8FLoH97fJpp5FKUoKzAFRYwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTIwMDEwMTAwMDAwMFoXDTM2MDEw
MTAwMDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAtlyVhSKcGzAWHEgQCealkY8xJFXNsEXuyO8d68SNNBmO
cGEjHKj97241RX6FoHWz/4S02Idt3WnlABGYdxLmO8JJiEwreQ/qWNEmQAaxfM5u
kjXHteS1KZ/eziokWzWG2HahdFsoQ0jQMZ+uD/t/R7086JXvaRLMILzM8NYFb4vt
JIdU/LDyzCNs0eWNAGbkMIKCSBjwTLBbeyvmUi/WdhUJv2/jMe/N5ztuNE2tcX9B
OuZ5g7ELBeOblt/wQrdoYfL7r0FaU7IhhGIxGbfEGhhGP6E2ECkECCY69BchddYn
yCQDYSyyNAKkIhy5h8ZRWYgZXfSHMKRO+yXJPlLJEQIDAQABoywwKjAMBgNVHRMB
Af8EAjAAMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATANBgkqhkiG9w0BAQsF
AAOCAQEAsLITm9HbB6IRyFr2LklRHcopDAP86XqE7X4WfWK5/r6ps9+gOpaAhRit
U86cIFL65GraAMdvgdYo6rBL4mJYCaq4wBoG8eZRWMIpefMaowXPOPgExaHac9UX
EF4v9/wSXN1CIzUK3fRcCVJzI3W5p6D22gJK2/QwRaZfEVoW0P4owFV83f/DlKvs
+Skc/Lpk6V4bux3goWqs4VsNQIXlLpElyJj9qWoZKZro+yLqBDr+3MlaP8TZ64tl
T1Yjg4WqQvL4HVP6qnhWFpoHeQVpac+yByagRW4m4oDeqa/ZehBg3mh6Og/wwFgB
k6jJRgBlxSdhI6HRGdtjKKxwt81kIA==
-----END CERTIFICATE-----"#;

const TEST_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC2XJWFIpwbMBYc
SBAJ5qWRjzEkVc2wRe7I7x3rxI00GY5wYSMcqP3vbjVFfoWgdbP/hLTYh23daeUA
EZh3EuY7wkmITCt5D+pY0SZABrF8zm6SNce15LUpn97OKiRbNYbYdqF0WyhDSNAx
n64P+39HvTzole9pEswgvMzw1gVvi+0kh1T8sPLMI2zR5Y0AZuQwgoJIGPBMsFt7
K+ZSL9Z2FQm/b+Mx783nO240Ta1xf0E65nmDsQsF45uW3/BCt2hh8vuvQVpTsiGE
YjEZt8QaGEY/oTYQKQQIJjr0FyF11ifIJANhLLI0AqQiHLmHxlFZiBld9IcwpE77
Jck+UskRAgMBAAECggEAJdT3P/N6JznGnH9mtGchGh12uG8EiPk5HH5e2ragBJr4
rd+5BQ0aAT3/1zb0SeGhQfUp/3G5HSIG3AjKdIl7MhKQZrJGoormtx5MrSO2VooM
7lAx6k5UNxpvgp3DhRiJrQaPYDA5HhxQ9LqHxdELCrr7k9TnIglAR9pjOeNspUMs
du4YJjqeKdEWMz4jXpmIklG3t/yAoOLh9WypXZUnbKOHtmafnlVgq5pZrvEoSVn5
2PNoHapxuTTG8uoUVU7pzFeqEpcf/hmYo2m0//Wk+Ek46l6Q2hhuZ90XIgqYXPj+
E6VUWnVdfhev1tSTZK8qKZ9TcqOHYplhufERWAds8QKBgQDdHRQRu69WJbDJgsE6
/36oSnBuu7Be1qtmeRCb+u7HAsFS1bC3NUx1xwFwGNLDgIW7zNPDHAQb8SWjf8dH
0+Y5GAFZwqYA24gwLTS4bdjK3DXg2m4frWxQsnv42QblpS382gm1kkaJjGCh/fc7
nYxX8gWDuo9yvm6pV10mUCNpRwKBgQDTIko7kMoYsBo3X+5YPauet2gf3kXpQO47
uXPPTp7ircrIbOdaSdGIKMF2XPOpC/h7W5jUqXQoLWYSdOvImr2ei4RNmlbDV0vI
k0+oPWhVPescMhHP89jvR+RFSQySvPlNHJWFeI3jmZoQVB13af1xEStsZzyFh/Ym
N6b7yG/m5wKBgQCRJARHe6alaso4DD9gxdNTDsHsvgEQz+LkufVgHgBc2/8gq6p7
KF5PNVlJRtIaiKPAWbxrZ1l/KfTl9PtPt9V4hrxkOjQTfgdQcGwZ3+kdiB1Jwrfk
zUa7Vd2wxG0Vky6zukADUshAg8furbF7DXjRRcm+5VhCHqSvPeykOJh2AwKBgHbf
sJH3BIJ/7FLPNWADYPRc6UhAGnao8zk3QkgvSO/xz+Gmx1+jflC+OabN0PaV4dJ6
kQLzYY4ZeYXcxMBOt4JjpRsYUc9sACQvJMNhx7NuyEg4vKSr87FNde24olagBXFw
LZNXe/PwkLiu02Rfja2ycBN50K6SDXoZDXBnuvFzAoGAS7QNpCFLpVfPEpQWMNZz
M1YwIPRUhNAs6unbuTBn+6PuGabELC2l8sV/H8w+IoAxtrEspwbyXeU/7Bc+ENnh
gqwfjf3sfw+4xzebqTH2dvV+QnbIB5Rd/e/Jht1+D/7Iggu2IOZJRs/TFuNQJS7f
vlSFjUram474fj9tCiwLGP8=
-----END PRIVATE KEY-----"#;

/// Lifetime of stored `200`, `206`, `301`, and `302` responses:
/// `proxy_cache_valid 200 206 301 302 30s` in the UCC `nginx.conf`.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(30);

/// Lifetime of stored `403` and `404` responses:
/// `proxy_cache_valid 403 404 1s` in the UCC `nginx.conf`.
pub const DEFAULT_CACHE_ERROR_TTL: Duration = Duration::from_secs(1);

/// How a [`ScriptedForwardProxy`] answers non-CONNECT requests.
#[derive(Clone, Debug)]
pub enum ProxyMode {
    /// Forward each request to this plaintext HTTP endpoint.
    Relay { upstream: String },
    /// Forward like [`ProxyMode::Relay`], but through an in-memory store that
    /// follows the UCC `nginx.conf` cache rules and stamps every relayed
    /// response with `X-Cache-Status`.
    ///
    /// The store key is nginx's: method, `Host` (port included, as
    /// `$http_host` keys it), request-target including the query, and the
    /// `Range`, `If-Match`, and `If-Modified-Since` values. The gate is
    /// usd-content-cache's default, `requiresVersioning: true`: only a `GET`
    /// carrying an `If-Match` value is looked up and stored, so a pinned read
    /// is cached under its validator. Every other request bypasses the lookup
    /// and is never stored: a `GET` without `If-Match`, any `HEAD`, a write
    /// (`POST`/`PUT`/`DELETE`/`PATCH`), and any request carrying a
    /// `Cache-Control` value. Eligible statuses live for [`DEFAULT_CACHE_TTL`]
    /// or [`DEFAULT_CACHE_ERROR_TTL`]; a stale entry that is refetched
    /// reports `EXPIRED`, not `MISS`, because nginx keeps stale entries for
    /// `inactive=1h`.
    CachingRelay { upstream: String },
    /// Answer directly with the supplied response.
    Canned(CannedHttpResponse),
}

/// Transport a [`ScriptedForwardProxy`] listens on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyTls {
    /// Plaintext HTTP.
    Plaintext,
    /// TLS with an intentionally untrusted self-signed certificate and **no
    /// ALPN**. Clients that offer `h2` receive no selected protocol and fall
    /// back to HTTP/1.1 silently, which is what a client sees from a server
    /// that never enabled ALPN; it cannot prove the client would have chosen
    /// HTTP/1.1 had the server answered.
    SelfSigned,
    /// Like [`ProxyTls::SelfSigned`] but advertising ALPN `http/1.1` only.
    /// A client offering `h2, http/1.1` negotiates `http/1.1` observably; a
    /// client offering only `h2` fails the handshake with a fatal
    /// `no_application_protocol` alert. Use it to prove a transport falls
    /// back cleanly rather than requiring h2.
    SelfSignedAlpnHttp1,
}

/// What nginx's `$upstream_cache_status` reports for one relayed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamCacheStatus {
    /// Served from the store without contacting the upstream.
    Hit,
    /// No stored entry; fetched from the upstream and stored when eligible.
    Miss,
    /// Not eligible for the store: a write method, any `Cache-Control`
    /// request header, or any read but a `GET` carrying `If-Match`.
    Bypass,
    /// A stored entry had outlived its TTL; fetched fresh from the upstream.
    Expired,
}

impl UpstreamCacheStatus {
    /// The `X-Cache-Status` value nginx emits for this status.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Bypass => "BYPASS",
            Self::Expired => "EXPIRED",
        }
    }
}

impl std::fmt::Display for UpstreamCacheStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A loopback forward proxy that captures absolute-form HTTP requests.
///
/// HTTPS tunnelling is deliberately unsupported: every `CONNECT` request is
/// answered with `405 Method Not Allowed`.
pub struct ScriptedForwardProxy {
    endpoint: String,
    inner: Arc<Inner>,
}

/// A loopback endpoint that refuses connections.
///
/// From [`ScriptedForwardProxy::reserve_down`]. The port is held by a
/// connected socket for as long as this value lives, so no parallel test can
/// take it, and nothing listens on it, so a connect is refused with a reset.
/// Holding it with a socket that was bound but never listened is not the
/// same: Linux refuses a SYN to such a socket, but XNU drops it without
/// answering, and on macOS the client then waits out its own timeout instead
/// of being refused.
pub struct DownProxy {
    endpoint: String,
    addr: SocketAddr,
    /// Connected, with the endpoint's port as its local port; kept, never
    /// read.
    _holder: socket2::Socket,
    /// The holder's peer and the listener that accepted it, on another port.
    _peer: TcpStream,
    _anchor: TcpListener,
}

impl DownProxy {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Keep the reservation for the life of the process and return its
    /// address. The whole value is leaked, so a field added later is kept
    /// with the rest rather than dropped on one path; every caller that
    /// wants the port held for good goes through here.
    fn hold_for_process(self) -> SocketAddr {
        let addr = self.addr;
        std::mem::forget(self);
        addr
    }

    /// Start listening on the reserved port, so a connect that used to be
    /// refused is now accepted. Must be called inside a Tokio runtime.
    ///
    /// The listener binds beside the holder, so the port is never free in
    /// between. Both sockets set `SO_REUSEPORT` (and `SO_REUSEADDR`) before
    /// binding, which is the documented condition under which Linux and the
    /// BSDs allow identical bindings; a SYN that matches no established
    /// connection then reaches the listener. The holder is kept for the life
    /// of the process, and is let go of before the fallible calls below, so a
    /// panic there cannot free the port either.
    pub fn listen(self) -> tokio::net::TcpListener {
        let addr = self.hold_for_process();
        let socket = tokio::net::TcpSocket::new_v4().expect("create proxy socket");
        socket
            .set_reuseaddr(true)
            .expect("set SO_REUSEADDR on the proxy socket");
        // Gated as Tokio's and socket2's setters are: `unix` less the targets
        // that have no `SO_REUSEPORT`.
        #[cfg(all(
            unix,
            not(any(
                target_os = "solaris",
                target_os = "illumos",
                target_os = "cygwin",
                target_os = "nuttx"
            ))
        ))]
        socket
            .set_reuseport(true)
            .expect("set SO_REUSEPORT on the proxy socket");
        socket
            .bind(addr)
            .expect("bind the proxy beside the down holder");
        socket.listen(128).expect("listen on the down proxy port")
    }
}

impl ScriptedForwardProxy {
    /// Bind a loopback ephemeral port and start serving in `mode`.
    pub fn spawn(mode: ProxyMode) -> Self {
        Self::spawn_with(mode, ProxyTls::Plaintext)
    }

    /// Bind a loopback HTTPS endpoint with an intentionally untrusted
    /// self-signed certificate and start serving in `mode`.
    ///
    /// No ALPN is advertised; see [`ProxyTls::SelfSigned`].
    pub fn spawn_https(mode: ProxyMode) -> Self {
        Self::spawn_with(mode, ProxyTls::SelfSigned)
    }

    /// Bind a loopback ephemeral port on the given transport and start
    /// serving in `mode`.
    pub fn spawn_with(mode: ProxyMode, tls: ProxyTls) -> Self {
        let default_upstream = match &mode {
            ProxyMode::Relay { upstream } | ProxyMode::CachingRelay { upstream } => {
                Some(upstream_authority(upstream))
            }
            ProxyMode::Canned(_) => None,
        };
        let tls_config = match tls {
            ProxyTls::Plaintext => None,
            ProxyTls::SelfSigned => Some(test_server_config(false)),
            ProxyTls::SelfSignedAlpnHttp1 => Some(test_server_config(true)),
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind proxy ephemeral");
        let scheme = if tls_config.is_some() {
            "https"
        } else {
            "http"
        };
        let endpoint = format!(
            "{scheme}://{}",
            listener.local_addr().expect("proxy local addr")
        );
        let inner = Arc::new(Inner::new(mode, default_upstream));

        let inner_for_thread = inner.clone();
        thread::Builder::new()
            .name("ovs-test-forward-proxy".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    // The hang guard, not a budget: these bound the TLS
                    // handshake and the request read, so a slow, live client
                    // must never see the proxy give up on it first.
                    let _ = stream.set_read_timeout(Some(HANG_GUARD));
                    let _ = stream.set_write_timeout(Some(HANG_GUARD));
                    match &tls_config {
                        Some(config) => {
                            let Ok(connection) = ServerConnection::new(config.clone()) else {
                                continue;
                            };
                            let mut stream = StreamOwned::new(connection, stream);
                            inner_for_thread.serve(&mut stream);
                            // A close_notify lets rustls clients see a clean
                            // EOF instead of an unexpected-EOF error.
                            if !stream.conn.is_handshaking() {
                                stream.conn.send_close_notify();
                                let _ = stream.flush();
                            }
                        }
                        None => {
                            let mut stream = stream;
                            inner_for_thread.serve(&mut stream);
                        }
                    }
                }
            })
            .expect("spawn forward proxy");

        Self { endpoint, inner }
    }

    /// Reserve a loopback endpoint that refuses every connection and return
    /// its URL.
    ///
    /// The port is held for the life of the process by a connected socket, so
    /// a test running in parallel can never take it and answer in its place,
    /// which a closed listener allowed; and nothing listens on it, so a
    /// connect is refused with a reset on every platform (see [`DownProxy`]).
    /// A test that later brings the proxy back up uses
    /// [`ScriptedForwardProxy::reserve_down`] instead.
    pub fn spawn_down() -> String {
        let down = Self::reserve_down();
        let endpoint = down.endpoint.clone();
        down.hold_for_process();
        endpoint
    }

    /// Reserve a loopback endpoint that refuses every connection until the
    /// test calls [`DownProxy::listen`] to bring it up on the same port.
    pub fn reserve_down() -> DownProxy {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        let anchor = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind down proxy anchor");
        let holder = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .expect("down proxy socket");
        holder
            .set_reuse_address(true)
            .expect("set SO_REUSEADDR on the down proxy holder");
        // Gated as socket2's and Tokio's setters are; see `DownProxy::listen`.
        #[cfg(all(
            unix,
            not(any(
                target_os = "solaris",
                target_os = "illumos",
                target_os = "cygwin",
                target_os = "nuttx"
            ))
        ))]
        holder
            .set_reuse_port(true)
            .expect("set SO_REUSEPORT on the down proxy holder");
        holder
            .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
            .expect("bind down proxy holder");
        holder
            .connect(&SockAddr::from(
                anchor.local_addr().expect("down proxy anchor addr"),
            ))
            .expect("connect the down proxy holder to its anchor");
        let (peer, _) = anchor.accept().expect("accept the down proxy holder");
        let addr = holder
            .local_addr()
            .expect("down proxy holder local addr")
            .as_socket()
            .expect("an IP socket address");
        DownProxy {
            endpoint: format!("http://{addr}"),
            addr,
            _holder: holder,
            _peer: peer,
            _anchor: anchor,
        }
    }

    /// Bind a loopback endpoint that accepts every connection and closes it
    /// at once without reading or answering.
    ///
    /// Clients observe a connection that opens and then dies before any
    /// response (EOF, or a reset when their request bytes were already in
    /// flight), never a status. Because the listener stays bound the
    /// behaviour is deterministic under parallel tests, and
    /// [`RefusingProxy::accepts`] counts the attempts so retry budgets can be
    /// asserted exactly.
    pub fn spawn_refusing() -> RefusingProxy {
        RefusingProxy::spawn()
    }

    /// Drop request headers whose names would not survive nginx's default
    /// header parsing (see [`header_name_survives_proxy`]) before relaying
    /// them upstream.
    pub fn strip_unsafe_header_names(self, enabled: bool) -> Self {
        self.inner
            .strip_unsafe_header_names
            .store(enabled, Ordering::SeqCst);
        self
    }

    /// Add a header to every response emitted by the proxy.
    ///
    /// [`ProxyMode::CachingRelay`] stamps its own `X-Cache-Status`; injecting
    /// one as well would produce two.
    pub fn inject_header(self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        assert!(
            header_name_survives_proxy(&name),
            "invalid injected header name"
        );
        assert!(
            !value.contains('\r') && !value.contains('\n'),
            "invalid injected header value"
        );
        self.inner
            .injected_headers
            .lock()
            .expect("proxy injected headers poisoned")
            .push((name, value));
        self
    }

    /// Route requests whose `Host` is `authority` to the plaintext
    /// `upstream` endpoint, the way `proxy_pass https://$http_host` picks
    /// the destination from the request.
    ///
    /// Once any route is configured the proxy relays **only** requests whose
    /// `Host` header (or, when `Host` is absent, absolute-form authority)
    /// matches a configured authority, compared case-insensitively. Anything
    /// else is answered `502 Bad Gateway` and recorded in
    /// [`ScriptedForwardProxy::host_mismatches`]. Without routes the mode's
    /// own upstream receives every request regardless of `Host`.
    ///
    /// The mode's upstream is ignored for routed requests; under
    /// [`ProxyMode::Canned`] a matching request still gets the canned
    /// response.
    pub fn route_host(self, authority: impl Into<String>, upstream: &str) -> Self {
        let authority = authority.into();
        assert!(!authority.is_empty(), "route_host needs an authority");
        self.inner.routes().push(HostRoute {
            authority,
            upstream: upstream_authority(upstream),
        });
        self
    }

    /// Relay only requests whose `Host` is `authority`, to the mode's own
    /// upstream; everything else is answered `502` and recorded in
    /// [`ScriptedForwardProxy::host_mismatches`].
    ///
    /// Shorthand for [`ScriptedForwardProxy::route_host`] with the upstream
    /// given at construction, so a test can pin the logical origin
    /// (`bucket.example`) a client must address while the bytes go to a
    /// loopback fixture. Requires a relay mode.
    pub fn expect_authority(self, authority: impl Into<String>) -> Self {
        let authority = authority.into();
        assert!(!authority.is_empty(), "expect_authority needs an authority");
        let Some(upstream) = self.inner.default_upstream.clone() else {
            panic!("expect_authority needs ProxyMode::Relay or ProxyMode::CachingRelay");
        };
        self.inner.routes().push(HostRoute {
            authority,
            upstream,
        });
        self
    }

    /// Lifetime of stored `200`/`206`/`301`/`302` responses under
    /// [`ProxyMode::CachingRelay`]; defaults to [`DEFAULT_CACHE_TTL`].
    pub fn cache_ttl(self, ttl: Duration) -> Self {
        self.inner.store().ttl = ttl;
        self
    }

    /// Lifetime of stored `403`/`404` responses under
    /// [`ProxyMode::CachingRelay`]; defaults to [`DEFAULT_CACHE_ERROR_TTL`].
    pub fn cache_error_ttl(self, ttl: Duration) -> Self {
        self.inner.store().error_ttl = ttl;
        self
    }

    /// Loopback proxy URL, using the transport selected at construction.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Number of requests accepted so far, including refused CONNECTs.
    pub fn hits(&self) -> usize {
        self.inner.hits.load(Ordering::SeqCst)
    }

    /// Snapshot of raw requests received by the proxy, in order.
    pub fn requests(&self) -> Vec<String> {
        self.inner
            .requests
            .lock()
            .expect("proxy requests poisoned")
            .clone()
    }

    /// Authorities of requests refused because they matched no configured
    /// host route, in order. A request with neither `Host` nor an
    /// absolute-form authority is recorded as an empty string.
    pub fn host_mismatches(&self) -> Vec<String> {
        self.inner
            .host_mismatches
            .lock()
            .expect("proxy host mismatches poisoned")
            .clone()
    }

    /// `X-Cache-Status` values stamped by [`ProxyMode::CachingRelay`], one per
    /// relayed request in order. Requests refused for a host mismatch never
    /// reach the store and are not recorded.
    pub fn cache_statuses(&self) -> Vec<UpstreamCacheStatus> {
        self.inner.store().statuses.clone()
    }

    /// Number of responses currently held by the [`ProxyMode::CachingRelay`]
    /// store, stale entries included.
    pub fn cached_entries(&self) -> usize {
        self.inner.store().entries.len()
    }
}

/// A bound loopback listener that closes every accepted connection unread.
///
/// Created by [`ScriptedForwardProxy::spawn_refusing`].
pub struct RefusingProxy {
    endpoint: String,
    accepts: Arc<AtomicUsize>,
}

impl RefusingProxy {
    fn spawn() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind refusing proxy");
        let endpoint = format!(
            "http://{}",
            listener.local_addr().expect("refusing proxy local addr")
        );
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_for_thread = accepts.clone();
        thread::Builder::new()
            .name("ovs-test-refusing-proxy".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stream.is_ok() {
                        accepts_for_thread.fetch_add(1, Ordering::SeqCst);
                    }
                    // `stream` drops here, closing the socket before any
                    // byte is read; the count is already visible by then.
                }
            })
            .expect("spawn refusing proxy");
        Self { endpoint, accepts }
    }

    /// `http://127.0.0.1:<port>` for the bound listener.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The same listener as an `https://` URL, for clients that must attempt
    /// a TLS handshake against a dead proxy hop.
    pub fn https_endpoint(&self) -> String {
        self.endpoint.replacen("http://", "https://", 1)
    }

    /// Number of connections accepted (and closed) so far.
    pub fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

/// State shared between the accept thread and the test's handle.
struct Inner {
    mode: ProxyMode,
    /// `host:port` of the mode's upstream; `None` under [`ProxyMode::Canned`].
    default_upstream: Option<String>,
    hits: AtomicUsize,
    requests: Mutex<Vec<String>>,
    strip_unsafe_header_names: AtomicBool,
    injected_headers: Mutex<Vec<(String, String)>>,
    host_routes: Mutex<Vec<HostRoute>>,
    host_mismatches: Mutex<Vec<String>>,
    cache: Mutex<CacheStore>,
}

struct HostRoute {
    authority: String,
    /// `host:port` to connect to.
    upstream: String,
}

struct CacheStore {
    ttl: Duration,
    error_ttl: Duration,
    entries: HashMap<CacheKey, CacheEntry>,
    statuses: Vec<UpstreamCacheStatus>,
}

/// `$request_method$http_host$request_uri$is_args$args$http_range$http_if_match$http_if_modified_since`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    method: String,
    host: String,
    target: String,
    range: String,
    if_match: String,
    if_modified_since: String,
}

struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

impl Inner {
    fn new(mode: ProxyMode, default_upstream: Option<String>) -> Self {
        Self {
            mode,
            default_upstream,
            hits: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            strip_unsafe_header_names: AtomicBool::new(false),
            injected_headers: Mutex::new(Vec::new()),
            host_routes: Mutex::new(Vec::new()),
            host_mismatches: Mutex::new(Vec::new()),
            cache: Mutex::new(CacheStore {
                ttl: DEFAULT_CACHE_TTL,
                error_ttl: DEFAULT_CACHE_ERROR_TTL,
                entries: HashMap::new(),
                statuses: Vec::new(),
            }),
        }
    }

    fn store(&self) -> MutexGuard<'_, CacheStore> {
        self.cache.lock().expect("proxy cache poisoned")
    }

    fn routes(&self) -> MutexGuard<'_, Vec<HostRoute>> {
        self.host_routes.lock().expect("proxy host routes poisoned")
    }

    fn serve<S: Read + Write>(&self, stream: &mut S) {
        let Some(raw) = read_http_request_from(stream) else {
            return;
        };
        self.hits.fetch_add(1, Ordering::SeqCst);
        self.requests
            .lock()
            .expect("proxy requests poisoned")
            .push(raw.clone());

        let response = self.respond(&raw);
        let injected = self
            .injected_headers
            .lock()
            .expect("proxy injected headers poisoned")
            .clone();
        let response = inject_response_headers(
            response,
            injected
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        let _ = stream.write_all(&response);
        let _ = stream.flush();
    }

    fn respond(&self, raw: &str) -> Vec<u8> {
        if request_method(raw).is_some_and(|method| method.eq_ignore_ascii_case("CONNECT")) {
            return method_not_allowed();
        }
        let Some(request) = ParsedRequest::parse(raw) else {
            return bad_gateway();
        };
        let upstream = match self.route(&request) {
            Ok(upstream) => upstream,
            Err(authority) => {
                self.host_mismatches
                    .lock()
                    .expect("proxy host mismatches poisoned")
                    .push(authority);
                return bad_gateway();
            }
        };
        match &self.mode {
            ProxyMode::Canned(response) => response.render(),
            ProxyMode::Relay { .. } => {
                self.relay(&request, upstream.as_deref().expect("relay upstream"))
            }
            ProxyMode::CachingRelay { .. } => {
                self.relay_through_cache(&request, upstream.as_deref().expect("relay upstream"))
            }
        }
    }

    /// Pick the upstream for this request: with host routes configured the
    /// request's authority must name one (`Err` carries the authority that
    /// did not); otherwise the mode's own upstream applies.
    fn route(&self, request: &ParsedRequest<'_>) -> Result<Option<String>, String> {
        let routes = self.routes();
        if routes.is_empty() {
            return Ok(self.default_upstream.clone());
        }
        let authority = request.authority().unwrap_or_default();
        routes
            .iter()
            .find(|route| route.authority.eq_ignore_ascii_case(authority))
            .map(|route| Some(route.upstream.clone()))
            .ok_or_else(|| authority.to_owned())
    }

    fn relay(&self, request: &ParsedRequest<'_>, upstream: &str) -> Vec<u8> {
        let strip = self.strip_unsafe_header_names.load(Ordering::SeqCst);
        let Some(origin_form) = request.origin_form(strip) else {
            return bad_gateway();
        };
        forward(&origin_form, upstream)
    }

    fn relay_through_cache(&self, request: &ParsedRequest<'_>, upstream: &str) -> Vec<u8> {
        let key = CacheKey::from_request(request);
        let is_write = matches!(key.method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
        let has_cache_control = request.header_has_value("cache-control");
        // `$no_if_match_get`: anything but a GET carrying If-Match.
        let no_if_match_get = key.method != "GET" || !request.header_has_value("if-match");
        // `proxy_cache_bypass` and `proxy_no_cache` list the same three
        // variables, so a bypassed response is never stored either.
        let bypass = is_write || has_cache_control || no_if_match_get;
        let now = Instant::now();

        let (status, stored) = {
            let store = self.store();
            match store.entries.get(&key) {
                _ if bypass => (UpstreamCacheStatus::Bypass, None),
                Some(entry) if entry.expires_at > now => {
                    (UpstreamCacheStatus::Hit, Some(entry.response.clone()))
                }
                Some(_) => (UpstreamCacheStatus::Expired, None),
                None => (UpstreamCacheStatus::Miss, None),
            }
        };
        let response = match stored {
            Some(response) => response,
            None => {
                let response = self.relay(request, upstream);
                let mut store = self.store();
                if !bypass {
                    match cache_lifetime(&store, response_status(&response)) {
                        Some(ttl) => {
                            store.entries.insert(
                                key,
                                CacheEntry {
                                    response: response.clone(),
                                    expires_at: now + ttl,
                                },
                            );
                        }
                        // The fresh answer is not cacheable, so a stale entry
                        // must not be served on the next lookup either.
                        None => {
                            store.entries.remove(&key);
                        }
                    }
                }
                response
            }
        };
        self.store().statuses.push(status);
        inject_response_headers(response, [("X-Cache-Status", status.as_str())])
    }
}

impl CacheKey {
    fn from_request(request: &ParsedRequest<'_>) -> Self {
        let header = |name: &str| request.header(name).unwrap_or_default().to_owned();
        Self {
            method: request.method.to_ascii_uppercase(),
            host: request.authority().unwrap_or_default().to_ascii_lowercase(),
            target: origin_form_target(request.target).unwrap_or_else(|| request.target.to_owned()),
            range: header("range"),
            if_match: header("if-match"),
            if_modified_since: header("if-modified-since"),
        }
    }
}

/// The parts of a raw HTTP/1.x request the fixture routes, keys, and relays.
struct ParsedRequest<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    /// Header lines exactly as received, so the relay re-emits them verbatim.
    header_lines: Vec<&'a str>,
    body: &'a str,
}

impl<'a> ParsedRequest<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut words = request_line.split_whitespace();
        let method = words.next()?;
        let target = words.next()?;
        let version = words.next()?;
        Some(Self {
            method,
            target,
            version,
            header_lines: lines.collect(),
            body,
        })
    }

    /// Trimmed value of the first header named `name` (case-insensitive).
    fn header(&self, name: &str) -> Option<&'a str> {
        self.header_lines.iter().find_map(|line| {
            let (candidate, value) = line.split_once(':')?;
            candidate
                .trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim())
        })
    }

    /// nginx's "has a value" test (`$http_x` non-empty, `~.`): present with
    /// at least one non-blank character.
    fn header_has_value(&self, name: &str) -> bool {
        self.header(name).is_some_and(|value| !value.is_empty())
    }

    /// The authority nginx routes on: the `Host` header, else the authority
    /// of an absolute-form target.
    fn authority(&self) -> Option<&'a str> {
        self.header("host")
            .or_else(|| absolute_form_authority(self.target))
    }

    /// Origin-form request for the upstream, optionally dropping header
    /// names the real proxy rejects.
    fn origin_form(&self, strip_unsafe_headers: bool) -> Option<String> {
        let target = origin_form_target(self.target)?;
        let mut request = format!("{} {target} {}\r\n", self.method, self.version);
        for line in &self.header_lines {
            if !strip_unsafe_headers
                || line
                    .split_once(':')
                    .is_some_and(|(name, _)| header_name_survives_proxy(name))
            {
                request.push_str(line);
                request.push_str("\r\n");
            }
        }
        request.push_str("\r\n");
        request.push_str(self.body);
        Some(request)
    }
}

pub(crate) fn test_server_config(alpn_http1: bool) -> Arc<ServerConfig> {
    let certificates = CertificateDer::pem_slice_iter(TEST_CERTIFICATE_PEM.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("test certificate parses");
    let key = PrivateKeyDer::from_pem_slice(TEST_PRIVATE_KEY_PEM.as_bytes())
        .expect("test private key parses");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("test TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .expect("test TLS certificate and key match");
    if alpn_http1 {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Arc::new(config)
}

/// `host:port` of a plaintext upstream endpoint; relaying re-connects per
/// request, so an `https://` upstream is a fixture misuse.
fn upstream_authority(upstream: &str) -> String {
    let authority = upstream
        .strip_prefix("http://")
        .and_then(absolute_form_authority_of_remainder);
    authority
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("relay upstream must be an http:// endpoint: {upstream}"))
}

fn absolute_form_authority(target: &str) -> Option<&str> {
    target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .and_then(absolute_form_authority_of_remainder)
}

fn absolute_form_authority_of_remainder(remainder: &str) -> Option<&str> {
    let end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    (end > 0).then_some(&remainder[..end])
}

fn request_method(raw: &str) -> Option<&str> {
    raw.lines().next()?.split_whitespace().next()
}

fn forward(request: &str, upstream: &str) -> Vec<u8> {
    let Ok(mut upstream) = TcpStream::connect(upstream) else {
        return bad_gateway();
    };
    // The hang guard: a slow, live upstream is relayed, never turned into a
    // `502` by the proxy's own clock.
    let _ = upstream.set_read_timeout(Some(HANG_GUARD));
    let _ = upstream.set_write_timeout(Some(HANG_GUARD));
    if upstream.write_all(request.as_bytes()).is_err() || upstream.flush().is_err() {
        return bad_gateway();
    }
    let mut response = Vec::new();
    match upstream.read_to_end(&mut response) {
        Ok(_) if !response.is_empty() => response,
        _ => bad_gateway(),
    }
}

fn origin_form_target(target: &str) -> Option<String> {
    let remainder = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    let delimiter = remainder.find(['/', '?']);
    match delimiter {
        Some(index) if remainder.as_bytes()[index] == b'/' => Some(remainder[index..].to_owned()),
        Some(index) => Some(format!("/{}", &remainder[index..])),
        None if !remainder.is_empty() => Some("/".to_owned()),
        None => None,
    }
}

fn response_status(response: &[u8]) -> Option<u16> {
    let line_end = response.windows(2).position(|window| window == b"\r\n")?;
    std::str::from_utf8(&response[..line_end])
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `proxy_cache_valid 200 206 301 302 30s; proxy_cache_valid 403 404 1s;`
fn cache_lifetime(store: &CacheStore, status: Option<u16>) -> Option<Duration> {
    match status? {
        200 | 206 | 301 | 302 => Some(store.ttl),
        403 | 404 => Some(store.error_ttl),
        _ => None,
    }
}

fn inject_response_headers<'h>(
    mut response: Vec<u8>,
    headers: impl IntoIterator<Item = (&'h str, &'h str)>,
) -> Vec<u8> {
    let mut injected = Vec::new();
    for (name, value) in headers {
        injected.extend_from_slice(name.as_bytes());
        injected.extend_from_slice(b": ");
        injected.extend_from_slice(value.as_bytes());
        injected.extend_from_slice(b"\r\n");
    }
    if injected.is_empty() {
        return response;
    }
    let Some(status_end) = response.windows(2).position(|window| window == b"\r\n") else {
        return response;
    };
    response.splice(status_end + 2..status_end + 2, injected);
    response
}

fn method_not_allowed() -> Vec<u8> {
    b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
}

fn bad_gateway() -> Vec<u8> {
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripted_http::{
        ScriptedHttpServer, request_has_header, request_header_names, request_target,
    };
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
    use rustls_pki_types::{ServerName, UnixTime};

    const H2_THEN_HTTP1: &[&[u8]] = &[b"h2", b"http/1.1"];
    const H2_ONLY: &[&[u8]] = &[b"h2"];

    fn send(endpoint: &str, request: &str) -> String {
        let authority = endpoint.strip_prefix("http://").expect("http endpoint");
        let mut stream = TcpStream::connect(authority).expect("connect fixture");
        stream.write_all(request.as_bytes()).expect("write request");
        stream.flush().expect("flush request");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("read response");
        String::from_utf8_lossy(&response).into_owned()
    }

    /// Absolute-form request through `proxy` for `path` on `upstream`, with
    /// `Host` set to the upstream's authority as a real client would.
    fn request(
        proxy: &ScriptedForwardProxy,
        upstream: &ScriptedHttpServer,
        method: &str,
        path: &str,
        extra_headers: &str,
        body: &str,
    ) -> String {
        let authority = upstream
            .endpoint()
            .strip_prefix("http://")
            .expect("http upstream");
        send(
            proxy.endpoint(),
            &format!(
                "{method} {}{path} HTTP/1.1\r\nHost: {authority}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                upstream.endpoint(),
                body.len(),
            ),
        )
    }

    fn get(
        proxy: &ScriptedForwardProxy,
        upstream: &ScriptedHttpServer,
        path: &str,
        extra_headers: &str,
    ) -> String {
        request(proxy, upstream, "GET", path, extra_headers, "")
    }

    fn cache_status(response: &str) -> Option<&str> {
        response
            .split("\r\n\r\n")
            .next()?
            .lines()
            .find_map(|line| line.strip_prefix("X-Cache-Status: "))
    }

    /// The `If-Match` header of a pinned read: the one GET the store keeps.
    const PINNED: &str = "If-Match: \"v1\"\r\n";

    /// `X-Cache-Status` of a GET for `path` pinned with [`PINNED`] through
    /// `proxy`.
    fn pinned_get_status(
        proxy: &ScriptedForwardProxy,
        upstream: &ScriptedHttpServer,
        path: &str,
    ) -> String {
        let response = get(proxy, upstream, path, PINNED);
        cache_status(&response)
            .unwrap_or_else(|| panic!("no X-Cache-Status in {response}"))
            .to_owned()
    }

    #[test]
    fn relays_absolute_form_with_host_intact_and_refuses_connect() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "relayed"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: upstream.endpoint().to_owned(),
        });
        let target = format!("{}/path?part=1", upstream.endpoint());
        let response = send(
            proxy.endpoint(),
            &format!(
                "GET {target} HTTP/1.1\r\nHost: origin.example\r\nX-Probe: yes\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(response.ends_with("relayed"), "{response}");
        let upstream_requests = upstream.requests();
        assert_eq!(request_target(&upstream_requests[0]), Some("/path?part=1"));
        assert!(request_has_header(
            &upstream_requests[0],
            "Host",
            "origin.example"
        ));
        assert!(request_has_header(&upstream_requests[0], "X-Probe", "yes"));
        assert_eq!(request_target(&proxy.requests()[0]), Some(target.as_str()));

        let connect = send(
            proxy.endpoint(),
            "CONNECT origin.example:443 HTTP/1.1\r\nHost: origin.example:443\r\n\r\n",
        );
        assert!(connect.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert_eq!(proxy.hits(), 2);
        assert_eq!(upstream.hits(), 1);
    }

    #[test]
    fn filters_unsafe_names_and_injects_cache_status() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "ok"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: upstream.endpoint().to_owned(),
        })
        .strip_unsafe_header_names(true)
        .inject_header("X-Cache-Status", "HIT");
        let target = format!("{}/filtered", upstream.endpoint());
        let response = send(
            proxy.endpoint(),
            &format!(
                "GET {target} HTTP/1.1\r\nHost: origin.example\r\nSafe-Name: yes\r\nDotted.Name: no\r\nUnder_Score: maybe\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(response.contains("X-Cache-Status: HIT\r\n"), "{response}");
        let upstream_requests = upstream.requests();
        let names = request_header_names(&upstream_requests[0]);
        assert!(names.iter().any(|name| name == "Safe-Name"));
        // nginx's default parser never accepts '.' in a header name.
        assert!(!names.iter().any(|name| name == "Dotted.Name"));
        // '_' is whatever the shared rule says, so the fixture and the
        // plugins cannot drift apart on it.
        assert_eq!(
            names.iter().any(|name| name == "Under_Score"),
            header_name_survives_proxy("Under_Score")
        );
    }

    #[test]
    fn canned_response_can_close_mid_body() {
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(
            CannedHttpResponse::new("200 OK", "abcdef").truncate_body_after(3),
        ));
        let response = send(
            proxy.endpoint(),
            "GET http://origin.example/object HTTP/1.1\r\nHost: origin.example\r\n\r\n",
        );
        assert!(response.contains("Content-Length: 6\r\n"), "{response}");
        assert!(response.ends_with("abc"), "{response}");
    }

    #[test]
    fn routes_by_host_like_nginx_and_refuses_unknown_authorities() {
        let alpha = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "alpha"));
        let beta = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "beta"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: alpha.endpoint().to_owned(),
        })
        .route_host("alpha.example", alpha.endpoint())
        .route_host("beta.example", beta.endpoint());
        let fetch = |authority: &str, host: &str| {
            send(
                proxy.endpoint(),
                &format!(
                    "GET http://{authority}/object HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                ),
            )
        };

        let response = fetch("alpha.example", "alpha.example");
        assert!(response.ends_with("alpha"), "{response}");
        // `$http_host` decides, not the request-line authority, and host
        // names compare case-insensitively.
        let response = fetch("alpha.example", "BETA.example");
        assert!(response.ends_with("beta"), "{response}");
        assert!(request_has_header(
            &beta.requests()[0],
            "Host",
            "BETA.example"
        ));

        let refused = fetch("gamma.example", "gamma.example");
        assert!(
            refused.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{refused}"
        );
        assert_eq!(proxy.host_mismatches(), vec!["gamma.example".to_owned()]);
        assert_eq!(alpha.hits(), 1);
        assert_eq!(beta.hits(), 1);
        assert_eq!(proxy.hits(), 3);
    }

    #[test]
    fn expect_authority_refuses_requests_addressed_elsewhere() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: upstream.endpoint().to_owned(),
        })
        .expect_authority("bucket.example");

        let response = send(
            proxy.endpoint(),
            "GET http://bucket.example/key HTTP/1.1\r\nHost: bucket.example\r\nConnection: close\r\n\r\n",
        );
        assert!(response.ends_with("origin"), "{response}");

        // A client that addressed the proxy itself instead of the origin.
        let proxy_authority = proxy
            .endpoint()
            .strip_prefix("http://")
            .expect("http proxy")
            .to_owned();
        let refused = send(
            proxy.endpoint(),
            &format!(
                "GET http://{proxy_authority}/key HTTP/1.1\r\nHost: {proxy_authority}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(refused.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert_eq!(proxy.host_mismatches(), vec![proxy_authority]);

        // Without a Host header the absolute-form authority stands in.
        let response = send(
            proxy.endpoint(),
            "GET http://bucket.example/key HTTP/1.1\r\nConnection: close\r\n\r\n",
        );
        assert!(response.ends_with("origin"), "{response}");
        assert_eq!(upstream.hits(), 2);
    }

    #[test]
    fn refusing_proxy_closes_every_connection_unanswered_and_counts_them() {
        let refusing = ScriptedForwardProxy::spawn_refusing();
        let authority = refusing
            .endpoint()
            .strip_prefix("http://")
            .expect("http endpoint")
            .to_owned();
        assert_eq!(refusing.https_endpoint(), format!("https://{authority}"));

        for _ in 0..3 {
            let mut stream = TcpStream::connect(&authority).expect("connect refusing proxy");
            // The write may race the close; either way nothing comes back.
            let _ = stream
                .write_all(b"GET http://origin.example/ HTTP/1.1\r\nHost: origin.example\r\n\r\n");
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response);
            assert!(response.is_empty());
        }
        assert_eq!(refusing.accepts(), 3);
    }

    #[test]
    fn caching_relay_serves_repeat_pinned_reads_from_the_store() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "payload"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: upstream.endpoint().to_owned(),
        });

        let first = get(&proxy, &upstream, "/object", PINNED);
        let second = get(&proxy, &upstream, "/object", PINNED);
        assert_eq!(cache_status(&first), Some("MISS"), "{first}");
        assert_eq!(cache_status(&second), Some("HIT"), "{second}");
        assert!(second.ends_with("payload"), "{second}");
        assert_eq!(upstream.hits(), 1);
        assert_eq!(proxy.cached_entries(), 1);

        // Range, query, and the If-Match value are all part of the key, so
        // each of these is a fresh entry.
        let range = get(
            &proxy,
            &upstream,
            "/object",
            &format!("{PINNED}Range: bytes=0-1\r\n"),
        );
        assert_eq!(cache_status(&range), Some("MISS"), "{range}");
        let versioned = get(&proxy, &upstream, "/object?versionId=2", PINNED);
        assert_eq!(cache_status(&versioned), Some("MISS"), "{versioned}");
        let repinned = get(&proxy, &upstream, "/object", "If-Match: \"v2\"\r\n");
        assert_eq!(cache_status(&repinned), Some("MISS"), "{repinned}");
        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "HIT");
        assert_eq!(upstream.hits(), 4);
        assert_eq!(proxy.cached_entries(), 4);
        assert_eq!(
            proxy.cache_statuses(),
            vec![
                UpstreamCacheStatus::Miss,
                UpstreamCacheStatus::Hit,
                UpstreamCacheStatus::Miss,
                UpstreamCacheStatus::Miss,
                UpstreamCacheStatus::Miss,
                UpstreamCacheStatus::Hit,
            ]
        );
    }

    #[test]
    fn caching_relay_bypasses_and_withholds_storage_like_nginx() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "payload"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: upstream.endpoint().to_owned(),
        });

        // A GET without If-Match is usd-content-cache's default bypass:
        // fetched fresh from the origin every time and never stored.
        for _ in 0..2 {
            let response = get(&proxy, &upstream, "/object", "");
            assert_eq!(cache_status(&response), Some("BYPASS"), "{response}");
        }
        assert_eq!(upstream.hits(), 2);
        assert_eq!(proxy.cached_entries(), 0);

        // Any Cache-Control value skips both the lookup and the store, even
        // on a pinned GET.
        for _ in 0..2 {
            let response = get(
                &proxy,
                &upstream,
                "/object",
                &format!("{PINNED}Cache-Control: no-cache, no-store\r\n"),
            );
            assert_eq!(cache_status(&response), Some("BYPASS"), "{response}");
        }
        assert_eq!(upstream.hits(), 4);
        assert_eq!(proxy.cached_entries(), 0);

        // So does a HEAD, pinned or not.
        for headers in ["", PINNED] {
            let head = request(&proxy, &upstream, "HEAD", "/object", headers, "");
            assert_eq!(cache_status(&head), Some("BYPASS"), "{headers}: {head}");
        }
        assert_eq!(upstream.hits(), 6);
        assert_eq!(proxy.cached_entries(), 0);

        // Writes bypass and are never stored, so the pinned read that
        // follows still has to go to the origin.
        let put = request(&proxy, &upstream, "PUT", "/object", PINNED, "abc");
        assert_eq!(cache_status(&put), Some("BYPASS"), "{put}");
        assert!(upstream.requests()[6].ends_with("abc"));
        assert_eq!(proxy.cached_entries(), 0);
        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "MISS");
        assert_eq!(upstream.hits(), 8);
        let mut expected = vec![UpstreamCacheStatus::Bypass; 7];
        expected.push(UpstreamCacheStatus::Miss);
        assert_eq!(proxy.cache_statuses(), expected);
    }

    #[test]
    fn caching_relay_keys_on_the_host_and_its_port() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "payload"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: upstream.endpoint().to_owned(),
        });
        let fetch = |authority: &str| {
            let response = send(
                proxy.endpoint(),
                &format!(
                    "GET http://{authority}/object HTTP/1.1\r\nHost: {authority}\r\n{PINNED}Connection: close\r\n\r\n"
                ),
            );
            cache_status(&response)
                .unwrap_or_else(|| panic!("no X-Cache-Status in {response}"))
                .to_owned()
        };

        // `$http_host`, not `$host`: one host on two ports is two origins.
        assert_eq!(fetch("origin.example:8080"), "MISS");
        assert_eq!(fetch("origin.example:8080"), "HIT");
        assert_eq!(fetch("origin.example:9090"), "MISS");
        assert_eq!(fetch("origin.example"), "MISS");
        assert_eq!(upstream.hits(), 3);
        assert_eq!(proxy.cached_entries(), 3);
    }

    #[test]
    fn caching_relay_reports_expired_after_the_ttl_and_refreshes() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "payload"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: upstream.endpoint().to_owned(),
        })
        .cache_ttl(Duration::from_millis(300));

        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "MISS");
        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "HIT");
        thread::sleep(Duration::from_millis(500));
        // nginx keeps stale entries (`inactive=1h`), so the refetch is
        // EXPIRED rather than MISS.
        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "EXPIRED");
        assert_eq!(pinned_get_status(&proxy, &upstream, "/object"), "HIT");
        assert_eq!(upstream.hits(), 2);
        assert_eq!(proxy.cached_entries(), 1);
    }

    #[test]
    fn caching_relay_stores_errors_briefly_and_never_stores_other_statuses() {
        let missing = ScriptedHttpServer::spawn(CannedHttpResponse::new("404 Not Found", "nope"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: missing.endpoint().to_owned(),
        })
        .cache_error_ttl(Duration::from_millis(300));
        let first = get(&proxy, &missing, "/absent", PINNED);
        assert!(first.starts_with("HTTP/1.1 404 Not Found\r\n"), "{first}");
        assert_eq!(cache_status(&first), Some("MISS"));
        assert_eq!(pinned_get_status(&proxy, &missing, "/absent"), "HIT");
        thread::sleep(Duration::from_millis(500));
        assert_eq!(pinned_get_status(&proxy, &missing, "/absent"), "EXPIRED");
        assert_eq!(missing.hits(), 2);

        let failing =
            ScriptedHttpServer::spawn(CannedHttpResponse::new("500 Server Error", "boom"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: failing.endpoint().to_owned(),
        });
        assert_eq!(pinned_get_status(&proxy, &failing, "/object"), "MISS");
        assert_eq!(pinned_get_status(&proxy, &failing, "/object"), "MISS");
        assert_eq!(failing.hits(), 2);
        assert_eq!(proxy.cached_entries(), 0);
    }

    /// Accepts the fixture's self-signed certificate; the proxy hop is the
    /// only place production relaxes verification too.
    #[derive(Debug)]
    struct TrustAnything {
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for TrustAnything {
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

    /// One HTTPS exchange with `proxy` offering `alpn`; returns whatever came
    /// back (empty when the handshake failed) and the negotiated protocol.
    fn tls_exchange(
        proxy: &ScriptedForwardProxy,
        alpn: &[&[u8]],
        request: &str,
    ) -> (String, Option<Vec<u8>>) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("client TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAnything { provider }))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        let server_name = ServerName::try_from("localhost").expect("server name");
        let connection =
            ClientConnection::new(Arc::new(config), server_name).expect("client connection");
        let authority = proxy
            .endpoint()
            .strip_prefix("https://")
            .expect("https endpoint");
        let tcp = TcpStream::connect(authority).expect("connect https proxy");
        let mut stream = StreamOwned::new(connection, tcp);
        let mut response = Vec::new();
        if stream.write_all(request.as_bytes()).is_ok() && stream.flush().is_ok() {
            let _ = stream.read_to_end(&mut response);
        }
        let alpn = stream.conn.alpn_protocol().map(<[u8]>::to_vec);
        (String::from_utf8_lossy(&response).into_owned(), alpn)
    }

    #[test]
    fn https_advertises_alpn_only_when_asked() {
        let upstream = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "secure"));
        let authority = upstream
            .endpoint()
            .strip_prefix("http://")
            .expect("http upstream");
        let request = format!(
            "GET {}/object HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n",
            upstream.endpoint()
        );
        let mode = ProxyMode::Relay {
            upstream: upstream.endpoint().to_owned(),
        };

        // Default HTTPS: the client offers h2 but nothing is selected, so it
        // falls back to HTTP/1.1 on its own.
        let silent = ScriptedForwardProxy::spawn_https(mode.clone());
        let (response, alpn) = tls_exchange(&silent, H2_THEN_HTTP1, &request);
        assert!(response.ends_with("secure"), "{response}");
        assert_eq!(alpn, None);

        // Explicit ALPN: http/1.1 is negotiated observably...
        let explicit = ScriptedForwardProxy::spawn_with(mode, ProxyTls::SelfSignedAlpnHttp1);
        let (response, alpn) = tls_exchange(&explicit, H2_THEN_HTTP1, &request);
        assert!(response.ends_with("secure"), "{response}");
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));

        // ...and a client that insists on h2 cannot complete the handshake.
        let (response, alpn) = tls_exchange(&explicit, H2_ONLY, &request);
        assert!(response.is_empty(), "{response}");
        assert_eq!(alpn, None);
        assert_eq!(upstream.hits(), 2);
    }
}
