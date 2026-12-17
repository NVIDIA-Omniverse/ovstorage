// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table (`ovstorage_plugin_test::redirect_table`), run for the
//! GCS plugin's own requests: a JSON API `stat`, anonymous and with a
//! service-account bearer.
//!
//! Every hop of every chain must be followed. The origin the request
//! started on receives the bearer on each request, a return hop included,
//! and any other origin receives no `Authorization` and nothing outside the
//! credential-free header list.
//!
//! The TLS origins are trusted through `SSL_CERT_FILE`, which is process
//! environment: the test holds `SSL_ENV_LOCK` for its whole body, and this
//! binary holds nothing else.

use std::collections::HashMap;

use ovstorage_plugin::{
    BackendId, ConfigValue, ResolvedTarget, SecretBundle, SecretBytes, SecretValue, StatOptions,
    address,
};
use ovstorage_plugin_gcs::GcsBackend;
use ovstorage_plugin_test::{
    CannedHttpResponse, Carried, REDIRECT_CASES, RedirectRun, SSL_ENV_LOCK, ScriptedHttpServer,
    SslCertFileGuard, certificate_pem_file,
};

const BUCKET: &str = "assets";
const OBJECT: &str = "models/scene.usd";
const OBJECT_BODY: &str = r#"{
  "bucket": "assets",
  "name": "models/scene.usd",
  "size": "9",
  "etag": "object-etag",
  "generation": "42",
  "updated": "2026-01-02T03:04:05.000Z"
}"#;
const TOKEN_BODY: &str =
    r#"{"access_token":"table-bearer","token_type":"Bearer","expires_in":3600}"#;
const SYNTHETIC_PEM: &str = include_str!("synthetic_rsa_pkcs8.pem");

fn backend(endpoint: &str, credentials: SecretBundle) -> GcsBackend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    let config =
        ovstorage_plugin_gcs::__test_only_parse_config(&config).expect("GCS config parses");
    ovstorage_plugin_gcs::__test_only_backend(config, credentials).expect("GCS backend builds")
}

fn service_account_bundle(token_endpoint: &str) -> SecretBundle {
    let json = serde_json::json!({
        "type": "service_account",
        "client_email": "tester@example.iam.gserviceaccount.com",
        "private_key": SYNTHETIC_PEM,
        "token_uri": format!("{token_endpoint}/token"),
        "private_key_id": "kid-1",
    });
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "service_account_key".into(),
        SecretValue::Bytes(SecretBytes(json.to_string().into_bytes())),
    );
    bundle
}

#[tokio::test]
async fn a_gcs_request_follows_every_chain_and_keeps_its_bearer_on_its_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    // The token endpoint is not part of any chain: it only mints the bearer.
    let token_endpoint = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", TOKEN_BODY));

    for case in REDIRECT_CASES {
        for (name, credentials, carried) in [
            ("anonymous", SecretBundle::default(), Carried::default()),
            (
                "service-account bearer",
                service_account_bundle(token_endpoint.endpoint()),
                Carried {
                    credentials: &[("authorization", Some("Bearer table-bearer"))],
                    ..Carried::default()
                },
            ),
        ] {
            let run = RedirectRun::start(case, CannedHttpResponse::json("200 OK", OBJECT_BODY));
            let backend = backend(run.home(), credentials);
            let info = backend
                .stat(
                    ResolvedTarget {
                        backend_id: BackendId(format!("gcs:gs://{BUCKET}/")),
                        resolved_address: address::parse(&format!("gs://{BUCKET}/{OBJECT}"))
                            .expect("GCS address parses"),
                    },
                    StatOptions::default(),
                    None,
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("{}, {name}: the chain is followed: {error:?}", case.name)
                });
            assert_eq!(info.size, Some(9), "{}, {name}", case.name);
            run.assert_followed(&carried);
        }
    }
}

const STS_BODY: &str =
    r#"{"access_token":"sts-federated-token","token_type":"Bearer","expires_in":3599}"#;

/// The same table, run for a workload identity's URL-sourced subject token:
/// the `GET` that fetches the token carries the headers the operator
/// configured for the issuer, an `Authorization`, a `Cookie` and one under a
/// name of their own. The issuer's origin receives them on every request, a
/// return hop included, and no other origin receives any of them. The token
/// the chain ends on is exchanged, and the stat it authorizes succeeds.
#[tokio::test]
async fn a_subject_token_fetch_follows_every_chain_and_keeps_its_headers_on_the_issuer() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    // Neither is part of a chain: the exchange and the storage request.
    let sts = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", STS_BODY));
    let storage = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));

    for case in REDIRECT_CASES {
        let run = RedirectRun::start(
            case,
            CannedHttpResponse::json("200 OK", r#"{"value": "issued-oidc-jwt"}"#),
        );
        let json = serde_json::json!({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/v",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": sts.endpoint(),
            "credential_source": {
                "url": format!("{}/token", run.home()),
                "headers": {
                    "Authorization": "Bearer runner-request-token",
                    "Cookie": "session=abc",
                    "X-Custom-Credential": "k1",
                },
                "format": {"type": "json", "subject_token_field_name": "value"},
            },
        });
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "service_account_key".into(),
            SecretValue::Bytes(SecretBytes(json.to_string().into_bytes())),
        );
        let exchanges = sts.hits();
        let backend = backend(storage.endpoint(), bundle);
        let info = backend
            .stat(
                ResolvedTarget {
                    backend_id: BackendId(format!("gcs:gs://{BUCKET}/")),
                    resolved_address: address::parse(&format!("gs://{BUCKET}/{OBJECT}"))
                        .expect("GCS address parses"),
                },
                StatOptions::default(),
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{}: the chain is followed: {error:?}", case.name));
        assert_eq!(info.size, Some(9), "{}", case.name);
        run.assert_followed(&Carried {
            credentials: &[
                ("authorization", Some("Bearer runner-request-token")),
                ("cookie", Some("session=abc")),
                ("x-custom-credential", Some("k1")),
            ],
            ..Carried::default()
        });
        let exchanged = sts.requests();
        assert!(
            exchanged[exchanges..]
                .iter()
                .any(|raw| raw.contains("issued-oidc-jwt")),
            "{}: the token the chain ended on is the one exchanged",
            case.name
        );
    }
}

/// The same table, run for the Pub/Sub subscription lookup a watch makes
/// before it starts pulling: a `GET` with the connection's bearer. Every hop
/// is followed to exactly the URL its redirect named; the Pub/Sub origin
/// receives the bearer on each request to it, a return hop included, and
/// every other origin receives only the credential-free header list.
///
/// The watch goes on to pull from the same endpoint, so only the lookup's
/// `GET` requests are judged here.
#[tokio::test]
async fn a_pubsub_subscription_lookup_follows_every_chain_and_keeps_its_bearer_on_its_origin() {
    // The test crate's own copy of the list, not the one the code under
    // test forwards by: a name added to that one by mistake must not be
    // accepted here.
    use ovstorage_plugin::{CancellationToken, WatchDirectoryOptions};
    use ovstorage_plugin_test::redirect_table::CROSS_ORIGIN_HEADERS;
    use ovstorage_plugin_test::{request_has_header, request_header_names, request_target};

    const SUBSCRIPTION: &str = "projects/p/subscriptions/s";
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    let token_endpoint = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", TOKEN_BODY));

    for case in REDIRECT_CASES {
        let home = case.chain[0];
        let run = RedirectRun::start(
            case,
            CannedHttpResponse::json("200 OK", r#"{"ackDeadlineSeconds": 10}"#),
        );
        let mut config = HashMap::new();
        config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
        config.insert(
            "pubsub_subscription".into(),
            ConfigValue::String(SUBSCRIPTION.into()),
        );
        config.insert(
            "pubsub_endpoint".into(),
            ConfigValue::String(run.home().into()),
        );
        let config =
            ovstorage_plugin_gcs::__test_only_parse_config(&config).expect("GCS config parses");
        let backend = ovstorage_plugin_gcs::__test_only_backend(
            config,
            service_account_bundle(token_endpoint.endpoint()),
        )
        .expect("GCS backend builds");

        let cancel = CancellationToken::new();
        let stream = backend
            .watch_directory(
                ResolvedTarget {
                    backend_id: BackendId(format!("gcs:gs://{BUCKET}/")),
                    resolved_address: address::parse(&format!("gs://{BUCKET}/models/"))
                        .expect("GCS address parses"),
                },
                WatchDirectoryOptions::default(),
                Some(cancel.clone()),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{}: the lookup's chain is followed: {error:?}", case.name)
            });
        cancel.cancel();
        drop(stream);

        let gets: Vec<_> = run
            .requests()
            .into_iter()
            .filter(|(_, raw)| raw.starts_with("GET "))
            .collect();
        let lookup = format!("/v1/{SUBSCRIPTION}");
        assert!(
            gets.iter().any(|(site, raw)| {
                *site == home
                    && request_target(raw) == Some(lookup.as_str())
                    && request_has_header(raw, "authorization", "Bearer table-bearer")
            }),
            "{}: the lookup reached the Pub/Sub origin with its bearer: {gets:?}",
            case.name
        );
        for index in 1..case.chain.len() {
            let named = run.hop_target(index);
            let (site, raw) = gets
                .iter()
                .find(|(site, raw)| {
                    *site == case.chain[index] && request_target(raw) == Some(named.as_str())
                })
                .unwrap_or_else(|| {
                    panic!("{}: hop {index} was sent `{named}`: {gets:?}", case.name)
                });
            if *site == home {
                assert!(
                    request_has_header(raw, "authorization", "Bearer table-bearer"),
                    "{}: hop {index} returns to the Pub/Sub origin with the bearer: {raw}",
                    case.name
                );
            } else {
                // The rule is a list of what may go, not of what may not:
                // beside the transport's own `Host`, another origin receives
                // only the listed headers.
                for name in request_header_names(raw) {
                    let name = name.to_ascii_lowercase();
                    assert!(
                        name == "host" || CROSS_ORIGIN_HEADERS.contains(&name.as_str()),
                        "{}: hop {index} to another origin carried `{name}`: {raw}",
                        case.name
                    );
                }
            }
        }
    }
}
