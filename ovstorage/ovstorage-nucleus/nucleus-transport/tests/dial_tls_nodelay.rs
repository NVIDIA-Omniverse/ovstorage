// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! This integration binary contains one test because it changes the process
//! environment to trust the loopback TLS certificate.

use std::time::Duration;

use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};
use tokio_tungstenite::MaybeTlsStream;

#[tokio::test(flavor = "current_thread")]
async fn tls_websocket_has_tcp_nodelay() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pem = certificate_pem_file();
    let empty_dir = tempfile::TempDir::new().unwrap();

    // SAFETY: this binary has one test on a current-thread runtime. Both writes
    // finish before the fixture starts its worker and the client loads its roots.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", pem.path());
        std::env::set_var("SSL_CERT_DIR", empty_dir.path());
    }
    let server = TlsTestServer::spawn_websocket();

    let ws = tokio::time::timeout(
        Duration::from_secs(5),
        nucleus_transport::dial::websocket(server.endpoint()),
    )
    .await
    .expect("TLS WebSocket dial completes")
    .expect("TLS WebSocket client trusts SSL_CERT_FILE");

    match ws.get_ref() {
        MaybeTlsStream::Rustls(tls) => assert!(
            tls.get_ref().0.nodelay().unwrap(),
            "TLS websocket socket must have TCP_NODELAY"
        ),
        other => panic!("expected a rustls stream, got {other:?}"),
    }
}
