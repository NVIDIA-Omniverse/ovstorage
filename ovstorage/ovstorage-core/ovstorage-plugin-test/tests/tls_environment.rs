// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Environment restoration is isolated from all other test binaries.

use ovstorage_plugin_test::{SSL_ENV_LOCK, SslCertFileGuard, certificate_pem_file};

#[tokio::test]
async fn certificate_and_proxy_environment_is_isolated_and_restored() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let names = [
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];
    let original = names.map(std::env::var_os);
    let trusted_pem = certificate_pem_file();
    let empty_pem = tempfile::NamedTempFile::new().unwrap();
    {
        let outer = SslCertFileGuard::set(trusted_pem.path());
        assert_eq!(
            std::env::var_os("SSL_CERT_FILE").as_deref(),
            Some(trusted_pem.path().as_os_str())
        );
        for name in &names[1..] {
            assert_eq!(std::env::var_os(name), None, "{name} must be cleared");
        }
        outer.https_proxy("https://localhost:1234");
        {
            let _inner = SslCertFileGuard::set(empty_pem.path());
            assert_eq!(
                std::env::var_os("SSL_CERT_FILE").as_deref(),
                Some(empty_pem.path().as_os_str())
            );
            assert_eq!(std::env::var_os("HTTPS_PROXY"), None);
        }
        assert_eq!(
            std::env::var_os("SSL_CERT_FILE").as_deref(),
            Some(trusted_pem.path().as_os_str())
        );
        assert_eq!(
            std::env::var_os("HTTPS_PROXY").as_deref(),
            Some(std::ffi::OsStr::new("https://localhost:1234"))
        );
    }
    for (name, expected) in names.into_iter().zip(original) {
        assert_eq!(std::env::var_os(name), expected, "{name} must be restored");
    }
}
