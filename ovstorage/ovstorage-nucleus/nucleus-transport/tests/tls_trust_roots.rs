// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Both production WebSocket transports use the same combined-root connector.
//! Environment mutation is confined to this single-test integration binary.

#![expect(
    clippy::disallowed_methods,
    reason = "the transport's own tests dial loopback fixtures directly"
)]

use std::time::Duration;

use nucleus_transport::{ConnLibTransport, SowsTransport};
use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};

#[tokio::test(flavor = "current_thread")]
async fn websocket_transports_honour_ssl_cert_file_and_tolerate_empty_native_roots() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pem = certificate_pem_file();
    let empty_pem = tempfile::NamedTempFile::new().unwrap();
    let empty_dir = tempfile::TempDir::new().unwrap();
    let server = TlsTestServer::spawn_websocket();

    // SAFETY: this binary has one test. The fixture only serves TLS/WebSocket
    // connections; each transport completes synchronous root loading before
    // its connect future returns and the environment changes again.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", pem.path());
        std::env::set_var("SSL_CERT_DIR", empty_dir.path());
    }
    let connlib = tokio::time::timeout(
        Duration::from_secs(5),
        ConnLibTransport::connect(server.endpoint()),
    )
    .await
    .expect("ConnLib connect completes")
    .expect("ConnLib trusts SSL_CERT_FILE");
    let sows = tokio::time::timeout(
        Duration::from_secs(5),
        SowsTransport::connect(server.endpoint()),
    )
    .await
    .expect("SOWS connect completes")
    .expect("SOWS trusts SSL_CERT_FILE");
    drop((connlib, sows));

    // SAFETY: same isolated, sequential root-loading reasoning as above.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", empty_pem.path());
    }
    let connlib_error = tokio::time::timeout(
        Duration::from_secs(5),
        ConnLibTransport::connect(server.endpoint()),
    )
    .await
    .expect("untrusted ConnLib connect completes")
    .err()
    .expect("ConnLib rejects an untrusted certificate");
    let sows_error = tokio::time::timeout(
        Duration::from_secs(5),
        SowsTransport::connect(server.endpoint()),
    )
    .await
    .expect("untrusted SOWS connect completes")
    .err()
    .expect("SOWS rejects an untrusted certificate");
    for error in [connlib_error, sows_error] {
        assert!(
            format!("{error:?}").contains("UnknownIssuer"),
            "empty native roots must reach certificate verification, not fail during root loading: {error:?}"
        );
    }
}
