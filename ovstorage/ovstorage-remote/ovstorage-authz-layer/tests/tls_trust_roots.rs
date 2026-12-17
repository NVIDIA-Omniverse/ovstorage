// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Representative workspace reqwest trust test with the authz layer dependencies.
//!
//! The layer uses the `ovstorage_http` combined-root builder for its reqwest
//! JWKS fetch client. These tests assert the client accepts a server whose
//! certificate PEM is in `SSL_CERT_FILE` and rejects it when absent. They test
//! transport trust, not JWKS parsing or the application authentication flow.
//! Invalid-only native DER must not prevent construction; a mixed bundle must
//! retain its usable native roots.
//!
//! `SSL_CERT_FILE` is process-global and read at root-store load time, so this
//! file lives in its own integration test binary and serialises environment
//! mutations behind `SSL_ENV_LOCK`.

use ovstorage_plugin_test::{
    SSL_ENV_LOCK, SslCertFileGuard, TlsTestServer, assert_certificate_error, certificate_pem_file,
};
use std::io::Write;
use tempfile::NamedTempFile;

// PEM framing is valid, but its decoded DER is not an X.509 certificate.
const INVALID_CERTIFICATE: &str =
    "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n";

#[tokio::test]
async fn invalid_native_der_is_best_effort() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let server = TlsTestServer::spawn();
    let mut invalid_only = NamedTempFile::new().unwrap();
    invalid_only
        .write_all(INVALID_CERTIFICATE.as_bytes())
        .unwrap();
    let mut mixed = certificate_pem_file();
    mixed.write_all(INVALID_CERTIFICATE.as_bytes()).unwrap();

    {
        let _env = SslCertFileGuard::set(invalid_only.path());
        let client = ovstorage_http::client_builder()
            .no_proxy()
            .build()
            .expect("invalid-only native store must not prevent client construction");
        let error = client.get(server.endpoint()).send().await.unwrap_err();
        assert_certificate_error(&format!("{error:?}"));
    }
    {
        let _env = SslCertFileGuard::set(mixed.path());
        let client = ovstorage_http::client_builder().no_proxy().build().unwrap();
        let response = client.get(server.endpoint()).send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }
}

#[tokio::test]
async fn authz_reqwest_client_honours_ssl_cert_file_and_rejects_untrusted_cert() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let server = TlsTestServer::spawn();
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().expect("create empty PEM file");

    {
        let _env = SslCertFileGuard::set(trusted_pem.path());
        // Use the same combined-root builder as the JWKS fetch in `authn/jwt.rs`.
        let client = ovstorage_http::client_builder()
            .no_proxy()
            .build()
            .expect("build JWKS reqwest client with trusted SSL_CERT_FILE");
        let response = client
            .get(server.endpoint())
            .send()
            .await
            .expect("reqwest request should succeed when server PEM is in SSL_CERT_FILE");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    {
        let _env = SslCertFileGuard::set(empty_pem.path());
        let client = ovstorage_http::client_builder()
            .no_proxy()
            .build()
            .expect("build JWKS reqwest client without trusted SSL_CERT_FILE");
        let err =
            client.get(server.endpoint()).send().await.expect_err(
                "reqwest request must reject server when PEM is absent from SSL_CERT_FILE",
            );
        assert_certificate_error(&format!("{err:?}"));
    }
}
