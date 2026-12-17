// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reusable TLS fixtures for outbound client trust tests.

use std::ffi::OsString;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::forward_proxy::{TEST_CERTIFICATE_PEM, test_server_config};

const LIST_BUCKET_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
<Name>bkt</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys>\
<IsTruncated>false</IsTruncated></ListBucketResult>";

/// Serialise certificate/proxy environment mutations in a dedicated TLS test
/// binary. Hold this lock across guard lifetimes, client construction and root
/// loading; every environment reader in that binary must cooperate.
pub static SSL_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Save and restore certificate and proxy environment settings for a TLS test.
///
/// Callers must hold [`SSL_ENV_LOCK`] until this guard is dropped and confine
/// environment readers to the test's controlled client construction/root loading.
/// Use this helper only in dedicated integration-test binaries: the lock cannot
/// protect unrelated threads that access the process environment.
pub struct SslCertFileGuard {
    prev_file: Option<OsString>,
    prev_dir: Option<OsString>,
    prev_proxies: Vec<(&'static str, Option<OsString>)>,
}

impl SslCertFileGuard {
    #[allow(unsafe_code)]
    /// Select a native certificate file, clear certificate directories and all
    /// ambient proxy settings, and remember the previous environment.
    pub fn set(cert_file: &Path) -> Self {
        let prev_file = std::env::var_os("SSL_CERT_FILE");
        let prev_dir = std::env::var_os("SSL_CERT_DIR");
        let prev_proxies = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ]
        .into_iter()
        .map(|name| (name, std::env::var_os(name)))
        .collect::<Vec<_>>();
        // SAFETY: callers hold `SSL_ENV_LOCK` across client construction and
        // root loading in this dedicated test binary.
        unsafe {
            std::env::set_var("SSL_CERT_FILE", cert_file);
            std::env::remove_var("SSL_CERT_DIR");
            for (name, _) in &prev_proxies {
                std::env::remove_var(name);
            }
        }
        Self {
            prev_file,
            prev_dir,
            prev_proxies,
        }
    }

    #[allow(unsafe_code)]
    /// Route HTTPS requests through a fixture proxy while the guard is alive.
    pub fn https_proxy(&self, endpoint: &str) {
        // SAFETY: callers hold `SSL_ENV_LOCK` in this dedicated test binary.
        unsafe {
            std::env::set_var("HTTPS_PROXY", endpoint);
        }
    }
}

impl Drop for SslCertFileGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: callers hold `SSL_ENV_LOCK`.
        unsafe {
            match &self.prev_file {
                Some(val) => std::env::set_var("SSL_CERT_FILE", val),
                None => std::env::remove_var("SSL_CERT_FILE"),
            }
            match &self.prev_dir {
                Some(val) => std::env::set_var("SSL_CERT_DIR", val),
                None => std::env::remove_var("SSL_CERT_DIR"),
            }
            for (name, previous) in &self.prev_proxies {
                match previous {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// Assert that a failed TLS request reached certificate verification rather
/// than failing for an unrelated network, protocol or configuration reason.
pub fn assert_certificate_error(debug_err: &str) {
    let lower = debug_err.to_ascii_lowercase();
    assert!(
        lower.contains("certificate")
            || lower.contains("unknownissuer")
            || lower.contains("invalid peer certificate"),
        "expected certificate verification failure, got: {debug_err}"
    );
}

/// A loopback TLS server using the shared localhost test certificate.
/// Dropping the server shuts down its listener, connections and worker thread.
pub struct TlsTestServer {
    address: SocketAddr,
    endpoint: String,
    protocols: Arc<Mutex<Vec<Vec<u8>>>>,
    shutdown: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Copy)]
enum TlsService {
    ListBucket,
    WebSocket,
    Connect(SocketAddr),
    Relay(SocketAddr),
}

impl TlsTestServer {
    /// Start serving minimal HTTP/1.1 200 XML and HTTP/2 SETTINGS responses over TLS.
    pub fn spawn() -> Self {
        Self::start(TlsService::ListBucket)
    }

    /// Start a TLS WebSocket endpoint using the same certificate and shutdown
    /// machinery as the HTTP fixture. The endpoint URL has the `wss` scheme.
    pub fn spawn_websocket() -> Self {
        Self::start(TlsService::WebSocket)
    }

    /// Serve a loopback HTTP fixture over TLS, forwarding every request and response byte.
    pub fn relay_to(upstream: SocketAddr) -> Self {
        assert!(upstream.ip().is_loopback());
        Self::start(TlsService::Relay(upstream))
    }

    fn start(service: TlsService) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TLS test server");
        #[expect(
            clippy::disallowed_methods,
            reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
        )]
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("local addr");
        let scheme = if matches!(service, TlsService::WebSocket) {
            "wss"
        } else {
            "https"
        };
        let endpoint = format!("{scheme}://{address}");
        let mut config = (*test_server_config(true)).clone();
        config.alpn_protocols = if matches!(service, TlsService::Connect(_)) {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec(), b"h2".to_vec()]
        };
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let protocols = Arc::new(Mutex::new(Vec::new()));
        let captured = protocols.clone();
        let (shutdown, mut stopped) = oneshot::channel();
        let worker = thread::Builder::new()
            .name("ovs-test-tls-server".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("TLS fixture runtime");
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).expect("TLS listener");
                    let mut connections = tokio::task::JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = &mut stopped => break,
                            Some(_) = connections.join_next(), if !connections.is_empty() => {},
                            incoming = listener.accept() => {
                                let Ok((stream, _)) = incoming else { break };
                                let acceptor = acceptor.clone();
                                let captured = captured.clone();
                                connections.spawn(async move {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                                        let mut tls = acceptor.accept(stream).await?;
                                        let protocol = tls.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
                                        captured.lock().unwrap().push(protocol.clone());
                                        if let TlsService::Relay(target) = service {
                                            let mut origin = tokio::net::TcpStream::connect(target).await?;
                                            tokio::io::copy_bidirectional(&mut tls, &mut origin).await?;
                                            return Ok(());
                                        }
                                        if matches!(service, TlsService::WebSocket) {
                                            use futures::StreamExt as _;
                                            let mut ws = tokio_tungstenite::accept_async(tls)
                                                .await.map_err(std::io::Error::other)?;
                                            while ws.next().await.is_some() {}
                                            return Ok(());
                                        }
                                        let mut request = Vec::new();
                                        if protocol == b"h2" {
                                            tls.read_buf(&mut request).await?;
                                            tls.write_all(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00").await?;
                                            tls.read_buf(&mut request).await?;
                                        } else {
                                            while !request.ends_with(b"\r\n\r\n") && request.len() < 16384 {
                                                let byte = tls.read_u8().await?;
                                                request.push(byte);
                                            }
                                            if let TlsService::Connect(target) = service {
                                                if !request.starts_with(format!("CONNECT {target} HTTP/1.1\r\n").as_bytes()) {
                                                    return Err(std::io::Error::other("expected CONNECT to fixture origin"));
                                                }
                                                let mut origin = tokio::net::TcpStream::connect(target).await?;
                                                tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                                                tokio::io::copy_bidirectional(&mut tls, &mut origin).await?;
                                            } else {
                                                let response = format!(
                                                    "HTTP/1.1 200 OK\r\n\
                                                     Content-Type: application/xml\r\n\
                                                     x-amz-request-id: tls-test\r\n\
                                                     Content-Length: {}\r\n\
                                                     Connection: close\r\n\r\n\
                                                     {LIST_BUCKET_XML}", LIST_BUCKET_XML.len()
                                                );
                                                tls.write_all(response.as_bytes()).await?;
                                                tls.shutdown().await?;
                                            }
                                        }
                                        Ok::<_, std::io::Error>(())
                                    }).await;
                                });
                            }
                        }
                    }
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                });
            })
            .expect("spawn TLS test server");
        Self {
            address,
            endpoint,
            protocols,
            shutdown: Some(shutdown),
            worker: Some(worker),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for TlsTestServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(worker) = self.worker.take() {
            worker.join().expect("TLS fixture worker panicked");
        }
    }
}

/// A TLS forward proxy that prefers h2 but only implements HTTP/1.1 CONNECT.
/// Tunnels are restricted to the supplied fixture origin.
pub struct TlsConnectProxy(TlsTestServer);

impl TlsConnectProxy {
    pub fn spawn(origin: &TlsTestServer) -> Self {
        Self(TlsTestServer::start(TlsService::Connect(origin.address)))
    }

    pub fn endpoint(&self) -> &str {
        self.0.endpoint()
    }

    pub fn negotiated_protocols(&self) -> Vec<Vec<u8>> {
        self.0.protocols.lock().unwrap().clone()
    }
}

/// Store the fixture certificate in a temporary PEM file suitable for
/// `SSL_CERT_FILE`; keep the returned file alive while clients load roots.
pub fn certificate_pem_file() -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("create temporary CA PEM");
    file.write_all(TEST_CERTIFICATE_PEM.as_bytes())
        .expect("write test CA PEM");
    file.flush().expect("flush test CA PEM");
    file
}
