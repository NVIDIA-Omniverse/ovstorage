// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exercises the shared OTLP HTTP client's roots and provider installation in isolation.

use ovstorage::{ErrorCode, TracingConfig, build_otlp_http_client, init_tracing};
use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};
use tempfile::{NamedTempFile, TempDir};

#[test]
fn otlp_client_honours_ssl_cert_file_and_tracer_builds_without_native_roots() {
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().unwrap();
    let empty_dir = TempDir::new().unwrap();
    // SAFETY: this dedicated binary has one test. Client root loading is
    // synchronous and completes before each environment change; the TLS
    // fixture thread only serves connections and does not read the environment.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", trusted_pem.path());
        std::env::set_var("SSL_CERT_DIR", empty_dir.path());
    }
    let server = TlsTestServer::spawn();
    {
        let client = build_otlp_http_client("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT").unwrap();
        let response = client
            .get(server.endpoint())
            .send()
            .expect("OTLP HTTP client should trust the certificate in SSL_CERT_FILE");
        assert_eq!(response.status(), reqwest_otlp::StatusCode::OK);
    }

    // SAFETY: same isolated, sequential root-loading reasoning as above.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", empty_pem.path());
    }
    {
        let client = build_otlp_http_client("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT")
            .expect("OTLP HTTP client should build without native roots");
        let error = client
            .get(server.endpoint())
            .send()
            .expect_err("OTLP HTTP client must reject a certificate absent from its roots");
        assert!(
            format!("{error:?}").contains("UnknownIssuer"),
            "expected a certificate verification error, got {error:?}"
        );
    }

    // SAFETY: the endpoint is read only during the following construction.
    unsafe {
        std::env::set_var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "https://127.0.0.1:1/");
    }
    let result = init_tracing(TracingConfig {
        service_name: "otlp-tls-test".to_string(),
        service_version: "test".to_string(),
        otlp_traces: true,
    });
    // Plugin test setup can already own the subscriber. AlreadyExists occurs
    // only after the exporter builds; any TLS construction error is a failure.
    if let Err(error) = result {
        assert_eq!(
            error.code(),
            ErrorCode::AlreadyExists,
            "the production tracer builder should accept HTTPS without native roots: {error}"
        );
    }
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "the production OTLP tracer builder must install a TLS provider"
    );
}
