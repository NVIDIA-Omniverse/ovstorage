// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exercises the broker's OTLP TLS provider installation in isolation.

use ovstorage_broker::{BrokerObservabilityConfig, install_recorders};

#[tokio::test(flavor = "current_thread")]
async fn otlp_meter_builder_installs_tls_provider_without_native_roots() {
    let empty_pem = tempfile::NamedTempFile::new().unwrap();
    let empty_dir = tempfile::TempDir::new().unwrap();
    // SAFETY: this dedicated test binary has one test, and the variables are
    // set before any client loads native roots.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", empty_pem.path());
        std::env::set_var("SSL_CERT_DIR", empty_dir.path());
    }
    // This integration test is its own process, so no earlier test can have
    // installed a rustls provider and masked a missing production install.
    let config = BrokerObservabilityConfig {
        prometheus_bind: None,
        otlp_endpoint: Some("https://127.0.0.1:1/".to_string()),
    };

    let (_handle, guard) = install_recorders(Some(&config))
        .expect("the production meter builder should accept HTTPS without native roots");

    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "the production OTLP meter builder must install a TLS provider"
    );

    drop(guard);
}
