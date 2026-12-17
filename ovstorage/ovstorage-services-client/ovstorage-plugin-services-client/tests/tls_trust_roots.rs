// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Outbound TLS trust-root tests for the services-client plugin's outbound paths:
//!   (a) the `reqwest` client used for discovery and token grants
//!       (the `ovstorage_http` combined-root builder),
//!   (b) the tonic 0.14 gRPC channel built with the crate's
//!       `combined_tls_config` (bundled WebPKI roots plus native roots
//!       honouring `SSL_CERT_FILE`).
//!
//! `SSL_CERT_FILE` is process-global and read at root-store load time, so this
//! file lives in its own integration test binary and serialises environment
//! mutations behind `SSL_ENV_LOCK`.

use ovstorage_plugin_test::{
    SSL_ENV_LOCK, SslCertFileGuard, TlsTestServer, assert_certificate_error, certificate_pem_file,
};
use std::io::Write;
use tempfile::NamedTempFile;

#[tokio::test]
async fn services_client_reqwest_honours_ssl_cert_file_and_rejects_untrusted_cert() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let server = TlsTestServer::spawn();
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().expect("create empty PEM file");

    {
        let _env = SslCertFileGuard::set(trusted_pem.path());
        let client = ovstorage_http::client_builder()
            .no_proxy()
            .build()
            .expect("build reqwest client with trusted SSL_CERT_FILE");
        let response = client
            .get(server.endpoint())
            .send()
            .await
            .expect("reqwest GET should succeed when server PEM is in SSL_CERT_FILE");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    {
        let _env = SslCertFileGuard::set(empty_pem.path());
        let client = ovstorage_http::client_builder()
            .no_proxy()
            .build()
            .expect("build reqwest client without trusted SSL_CERT_FILE");
        let err = client
            .get(server.endpoint())
            .send()
            .await
            .expect_err("reqwest GET must reject server when PEM is absent from SSL_CERT_FILE");
        assert_certificate_error(&format!("{err:?}"));
    }
}

#[tokio::test]
async fn services_client_grpc_channel_honours_ssl_cert_file_and_rejects_untrusted_cert() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let server = TlsTestServer::spawn();
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().expect("create empty PEM file");

    {
        let _env = SslCertFileGuard::set(trusted_pem.path());
        let endpoint = tonic::transport::Endpoint::from_shared(server.endpoint().to_owned())
            .expect("valid endpoint")
            .tls_config(ovstorage_plugin_services_client::tls_test::combined_tls_config())
            .expect("configure services-client gRPC TLS with combined roots");
        endpoint.connect().await.expect(
            "services-client gRPC connect should succeed when server PEM is in SSL_CERT_FILE",
        );
    }

    {
        let _env = SslCertFileGuard::set(empty_pem.path());
        let endpoint = tonic::transport::Endpoint::from_shared(server.endpoint().to_owned())
            .expect("valid endpoint")
            .tls_config(ovstorage_plugin_services_client::tls_test::combined_tls_config())
            .expect("configure services-client gRPC TLS with combined roots (untrusted)");
        let err = endpoint.connect().await.expect_err(
            "services-client gRPC connect must reject server when PEM is absent from SSL_CERT_FILE",
        );
        assert_certificate_error(&format!("{err:?}"));
    }

    {
        // Native loading decodes PEM but does not validate the contained DER.
        // An unusable certificate must not discard the valid native roots.
        let mut mixed_pem = certificate_pem_file();
        mixed_pem
            .write_all(b"\n-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n")
            .expect("append invalid DER certificate");
        mixed_pem.flush().expect("flush mixed PEM file");
        let _env = SslCertFileGuard::set(mixed_pem.path());
        let endpoint = tonic::transport::Endpoint::from_shared(server.endpoint().to_owned())
            .expect("valid endpoint")
            .tls_config(ovstorage_plugin_services_client::tls_test::combined_tls_config())
            .expect("invalid native DER must not prevent services-client gRPC TLS configuration");
        endpoint
            .connect()
            .await
            .expect("valid SSL_CERT_FILE roots remain usable alongside invalid DER");
    }
}
