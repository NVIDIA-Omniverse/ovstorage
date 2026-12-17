// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! gRPC TLS trust-root configuration for the storage service gRPC channel.
//!
//! The combined-root policy starts from bundled WebPKI roots and adds
//! whatever native certificates are available (honouring `SSL_CERT_FILE`
//! and `SSL_CERT_DIR` via `rustls-native-certs`). Native loading is
//! best-effort, so an empty or partially broken platform store does not
//! prevent channel construction — the bundled roots remain.
//!
//! Tonic's `with_native_roots()` returns `NativeCertsNotFound` when the
//! native store is empty, even when webpki roots are also enabled, because
//! it checks `certs.is_empty()` before adding the webpki set. To avoid
//! that, the helper uses `with_webpki_roots()` (which never errors) and
//! supplies native certificates as additional trust anchors. Parsing those
//! certificates with `add_parsable_certificates` skips unusable DER before
//! configuring tonic and avoids a DER-to-PEM round trip.

/// Build a tonic `ClientTlsConfig` with bundled WebPKI roots plus
/// available native root certificates.
#[cfg_attr(not(feature = "_test_support"), allow(unreachable_pub))]
pub fn combined_tls_config() -> tonic::transport::ClientTlsConfig {
    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.errors.is_empty() {
        tracing::warn!(errors = ?loaded.errors, "native root CA certificate loading errors");
    }
    let mut native_roots = rustls::RootCertStore::empty();
    let (valid, invalid) = native_roots.add_parsable_certificates(loaded.certs);
    tracing::debug!(
        valid,
        invalid,
        "parsed native root CA certificates for the storage service gRPC channel"
    );
    if valid == 0 {
        tracing::warn!(
            "no native root CA certificates were added for the storage service gRPC channel"
        );
    }
    if invalid > 0 {
        tracing::warn!(
            invalid,
            "invalid native root CA certificates were skipped for the storage service gRPC channel"
        );
    }
    tonic::transport::ClientTlsConfig::new()
        .with_webpki_roots()
        .trust_anchors(native_roots.roots)
}
