// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared outbound HTTP trust policy: bundled WebPKI roots plus best-effort
//! native certificates, including `SSL_CERT_FILE` and `SSL_CERT_DIR`.

/// Create a reqwest builder with combined roots and best-effort native loading.
///
/// Reqwest 0.12's built-in native loader fails client construction if every
/// native certificate has unusable DER, even with bundled roots enabled.
/// The workspace enables only bundled roots in reqwest; this helper validates
/// native certificates with rustls before adding them explicitly. Bundled
/// WebPKI trust and the builder's normal proxy, protocol, redirect and timeout
/// settings remain available.
pub fn client_builder() -> reqwest::ClientBuilder {
    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.errors.is_empty() {
        tracing::warn!(errors = ?loaded.errors, "native root CA certificate loading errors");
    }
    with_native_certificates(reqwest::Client::builder(), loaded.certs)
}

fn with_native_certificates(
    builder: reqwest::ClientBuilder,
    certificates: impl IntoIterator<Item = rustls::pki_types::CertificateDer<'static>>,
) -> reqwest::ClientBuilder {
    let mut builder = builder;
    let mut native_roots = rustls::RootCertStore::empty();
    let mut invalid = 0;
    for der in certificates {
        // Certificate::from_der only wraps bytes for rustls; it does not
        // validate them. Use the same parser reqwest uses at build time.
        if native_roots.add(der.clone()).is_err() {
            invalid += 1;
            continue;
        }
        match reqwest::Certificate::from_der(der.as_ref()) {
            Ok(certificate) => builder = builder.add_root_certificate(certificate),
            Err(error) => tracing::warn!(%error, "native root CA certificate was skipped"),
        }
    }
    if native_roots.is_empty() {
        tracing::warn!("no usable native root CA certificates were added for the HTTP client");
    }
    if invalid > 0 {
        tracing::warn!(
            invalid,
            "invalid native root CA certificates were skipped for the HTTP client"
        );
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_native_der_does_not_fail_client_construction() {
        let invalid = rustls::pki_types::CertificateDer::from(b"not a certificate".to_vec());
        let client = with_native_certificates(reqwest::Client::builder(), [invalid]).build();
        assert!(
            client.is_ok(),
            "invalid-only native DER must not break the builder: {client:?}"
        );
    }
}
