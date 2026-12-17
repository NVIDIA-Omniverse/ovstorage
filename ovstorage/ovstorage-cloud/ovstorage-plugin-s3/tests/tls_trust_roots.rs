// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Outbound TLS trust-root tests for the S3 Smithy HTTP client, covering direct
//! requests, verified `ContentCache` proxy requests, and HTTPS CONNECT proxies.
//!
//! `SSL_CERT_FILE` is process-global and read at root-store load time by
//! `rustls-native-certs`, so this file lives in its own integration test
//! binary and serialises environment mutations behind `SSL_ENV_LOCK`.

use std::collections::HashMap;

use ovstorage_plugin::{BackendId, ConfigValue, ListOptions, ResolvedTarget, address};
use ovstorage_plugin_s3::{AwsCredentials, S3Backend, S3Config};
use ovstorage_plugin_test::tls::TlsConnectProxy;
use ovstorage_plugin_test::{
    SSL_ENV_LOCK, SslCertFileGuard, TlsTestServer, assert_certificate_error, certificate_pem_file,
};
use tempfile::NamedTempFile;

fn parse_s3_config(endpoint: &str, content_cache_url: Option<&str>) -> S3Config {
    let mut raw = HashMap::new();
    raw.insert("bucket".into(), ConfigValue::String("bkt".into()));
    raw.insert("region".into(), ConfigValue::String("us-east-1".into()));
    raw.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    raw.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    raw.insert("force_path_style".into(), ConfigValue::Bool(true));
    if let Some(cache_url) = content_cache_url {
        raw.insert(
            ovstorage_plugin::content_cache::URL_KEY.into(),
            ConfigValue::String(cache_url.into()),
        );
        raw.insert(
            ovstorage_plugin::content_cache::TLS_VERIFY_KEY.into(),
            ConfigValue::Bool(true),
        );
    }
    ovstorage_plugin_s3::__test_only_parse_config(&raw).expect("parse S3 test config")
}

fn root_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse("s3://bkt/").expect("valid s3 root URL"),
    }
}

#[tokio::test]
async fn s3_smithy_client_honours_ssl_cert_file_and_rejects_untrusted_cert() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let server = TlsTestServer::spawn();
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().expect("create empty PEM file");

    let direct_config = parse_s3_config(server.endpoint(), None);
    let verified_cache_config = parse_s3_config(
        "https://s3.us-east-1.amazonaws.com",
        Some(server.endpoint()),
    );

    let creds = AwsCredentials {
        access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        session_token: None,
    };

    {
        let _env = SslCertFileGuard::set(trusted_pem.path());
        let direct_backend = S3Backend::with_credentials(direct_config.clone(), creds.clone())
            .expect("build direct S3Backend");
        let entries = direct_backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect("direct S3 client should accept server when PEM is in SSL_CERT_FILE");
        assert!(entries.is_empty());

        let cache_backend =
            S3Backend::with_credentials(verified_cache_config.clone(), creds.clone())
                .expect("build verified-cache S3Backend");
        let cache_entries = cache_backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect("verified-cache S3 client should accept server when PEM is in SSL_CERT_FILE");
        assert!(cache_entries.is_empty());
    }

    {
        let _env = SslCertFileGuard::set(empty_pem.path());
        let direct_backend = S3Backend::with_credentials(direct_config, creds.clone())
            .expect("build direct S3Backend without trusted SSL_CERT_FILE");
        let direct_err = direct_backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect_err(
                "direct S3 client must reject server when PEM is absent from SSL_CERT_FILE",
            );
        assert_certificate_error(&format!("{direct_err:?}"));

        let cache_backend = S3Backend::with_credentials(verified_cache_config, creds)
            .expect("build verified-cache S3Backend without trusted SSL_CERT_FILE");
        let cache_err = cache_backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect_err(
                "verified-cache S3 client must reject server when PEM is absent from SSL_CERT_FILE",
            );
        assert_certificate_error(&format!("{cache_err:?}"));
    }
}

#[tokio::test]
async fn s3_https_proxy_uses_http1_connect_and_verifies_proxy_certificate() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let origin = TlsTestServer::spawn();
    let proxy = TlsConnectProxy::spawn(&origin);
    let trusted_pem = certificate_pem_file();
    let empty_pem = NamedTempFile::new().expect("create empty PEM file");
    let config = parse_s3_config(origin.endpoint(), None);
    let creds = AwsCredentials {
        access_key_id: "test-access-key".into(),
        secret_access_key: "test-secret-key".into(),
        session_token: None,
    };
    {
        let env = SslCertFileGuard::set(trusted_pem.path());
        env.https_proxy(proxy.endpoint());
        let backend = S3Backend::with_credentials(config.clone(), creds.clone())
            .expect("build proxied S3 client");
        let entries = backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect("HTTPS origin through HTTPS CONNECT proxy");
        assert!(entries.is_empty());
        // hyper-rustls omits ALPN for an HTTP/1-only connector.
        assert_eq!(proxy.negotiated_protocols(), vec![Vec::<u8>::new()]);
    }
    {
        let env = SslCertFileGuard::set(empty_pem.path());
        env.https_proxy(proxy.endpoint());
        let backend =
            S3Backend::with_credentials(config, creds).expect("build untrusted proxied S3 client");
        let err = backend
            .list(root_target(), ListOptions::default(), None)
            .await
            .expect_err("proxy certificate must be verified");
        assert_certificate_error(&format!("{err:?}"));
        // Only the trusted run completed proxy TLS. Otherwise an origin
        // certificate failure could mask skipped verification of the proxy.
        assert_eq!(proxy.negotiated_protocols(), vec![Vec::<u8>::new()]);
    }
}
