// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table (`ovstorage_plugin_test::redirect_table`), run for the
//! Azure plugin's own requests: a blob `stat` signed with a Shared Key, and
//! one authorized by a SAS.
//!
//! Every hop of every chain must be followed. The origin the request
//! started on receives its credential on each request, a return hop
//! included: the `Authorization` signature and the `x-ms-*` headers it was
//! signed with, or the SAS in the query. Any other origin receives none of
//! them: nothing outside the credential-free header list, and exactly the
//! URL its redirect named.
//!
//! The TLS origins are trusted through `SSL_CERT_FILE`, which is process
//! environment: the test holds `SSL_ENV_LOCK` for its whole body, and this
//! binary holds nothing else.

use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue, StatOptions};
use ovstorage_plugin_test::{
    CannedHttpResponse, Carried, REDIRECT_CASES, RedirectRun, SSL_ENV_LOCK, SslCertFileGuard,
    certificate_pem_file,
};

mod support;
use support::{
    SharedKeySigner, SharedKeyVerdict, build_backend_with_endpoint, config_map, target,
    verify_shared_key,
};

/// A container SAS, the credential that travels in the URL.
const SAS: &str = "sv=2022-11-02&sr=c&sp=r&se=2030-01-01T00%3A00%3A00Z&sig=table-sas";

/// A blob's properties, as the service answers a `HEAD`.
fn blob_properties() -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", "nine byte")
        .with_header("x-ms-request-id", "5e4d6c0e-201e-0042-3a1f-1f0b7c000000")
        .with_header("x-ms-blob-type", "BlockBlob")
        .with_header("ETag", "\"0x8DCF\"")
        .with_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
}

#[tokio::test]
async fn an_azure_request_follows_every_chain_and_keeps_its_signature_on_its_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    // The signature is computed per request, so the headers are matched by
    // name: each must reach the account's origin and no other.
    let carried = Carried {
        credentials: &[
            ("authorization", None),
            ("x-ms-date", None),
            ("x-ms-version", None),
        ],
        ..Carried::default()
    };
    for case in REDIRECT_CASES {
        // The account key signs a redirected read only inside the container
        // the read was for, so the table's hops are placed in it.
        let run = RedirectRun::start_under(case, blob_properties(), "/bkt");
        let backend = build_backend_with_endpoint("acct", "bkt", run.home());
        let info = backend
            .stat(
                target("acct", "bkt", "obj.txt"),
                StatOptions::default(),
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{}: the chain is followed: {error:?}", case.name));
        assert_eq!(info.size, Some(9), "{}", case.name);
        run.assert_followed(&carried);
        // A Shared Key signature covers the method, path and query it was
        // computed for. Every request to the account's origin, a hop to a
        // different path and a return hop included, must carry one that
        // verifies against what that request actually sends.
        let signer = SharedKeySigner::new("acct");
        for (site, raw) in run.requests() {
            if site != case.chain[0] {
                continue;
            }
            assert!(
                matches!(verify_shared_key(&raw, &signer), SharedKeyVerdict::Valid),
                "{}: the signature does not cover the request it is on: {raw}",
                case.name
            );
        }
    }
}

/// A SAS is the credential the header rule cannot carry: it is part of the
/// first request's URL, and a `Location` does not have to repeat it. A hop
/// back onto the account's origin must be sent it again, or a chain that
/// leaves and returns reaches a private blob anonymously.
#[tokio::test]
async fn an_azure_sas_request_follows_every_chain_and_keeps_its_sas_on_its_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    let carried = Carried {
        credentials: &[("x-ms-date", None), ("x-ms-version", None)],
        query: Some(SAS),
        everywhere: &[],
    };
    for case in REDIRECT_CASES {
        let run = RedirectRun::start(case, blob_properties());
        let parsed =
            ovstorage_plugin_azure::__test_only_parse_config(&config_map("acct", "bkt", &[]))
                .expect("parse azure config");
        let parsed = ovstorage_plugin_azure::__test_only_with_endpoint_override(
            parsed,
            run.home().to_string(),
        )
        .expect("loopback endpoint override parses");
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "sas_token".into(),
            SecretValue::Bytes(SecretBytes(SAS.as_bytes().to_vec())),
        );
        let backend = ovstorage_plugin_azure::__test_only_with_credentials(parsed, bundle)
            .expect("backend init");
        let info = backend
            .stat(
                target("acct", "bkt", "obj.txt"),
                StatOptions::default(),
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{}: the chain is followed: {error:?}", case.name));
        assert_eq!(info.size, Some(9), "{}", case.name);
        run.assert_followed(&carried);
        // The SAS is added once: a hop on the account's origin carries one
        // signature, never two.
        for (_, raw) in run.requests() {
            assert!(raw.matches("sig=").count() <= 1, "{}: {raw}", case.name);
        }
    }
}

/// A request that still mutates does not get its credential back once the
/// chain has been to another origin: that origin named the resource the hop
/// would change. For a SAS that means the return hop is sent the `Location`
/// as written, without the SAS, while a read in the same position gets it
/// back (the table above).
#[tokio::test]
async fn a_redirected_azure_mutation_does_not_get_its_sas_back() {
    use ovstorage_plugin::DeleteOptions;
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    let away_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let away_endpoint = format!("http://{}", away_listener.local_addr().expect("addr"));
    let home = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", format!("{away_endpoint}/bounce")),
        ),
        Some(
            CannedHttpResponse::new("202 Accepted", "")
                .with_header("x-ms-request-id", "5e4d6c0e-201e-0042-3a1f-1f0b7c000000"),
        ),
    ]);
    // The other origin sends the mutation back to a different blob on the
    // account.
    let back = format!("{}/bkt/another.txt", home.endpoint());
    let away_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = away_requests.clone();
    // One connection is expected. Its request is read to the end of the
    // head before it is recorded, so the check below sees every header.
    let away = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let Ok((mut stream, _)) = away_listener.accept() else {
            return;
        };
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(read) => raw.extend_from_slice(&buf[..read]),
            }
        }
        seen.lock()
            .expect("poisoned")
            .push(String::from_utf8_lossy(&raw).into_owned());
        let reply = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {back}\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        );
        let _ = stream.write_all(reply.as_bytes());
    });

    let parsed = ovstorage_plugin_azure::__test_only_parse_config(&config_map("acct", "bkt", &[]))
        .expect("parse azure config");
    let parsed = ovstorage_plugin_azure::__test_only_with_endpoint_override(
        parsed,
        home.endpoint().to_string(),
    )
    .expect("loopback endpoint override parses");
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "sas_token".into(),
        SecretValue::Bytes(SecretBytes(SAS.as_bytes().to_vec())),
    );
    let backend =
        ovstorage_plugin_azure::__test_only_with_credentials(parsed, bundle).expect("backend init");
    backend
        .delete(
            target("acct", "bkt", "obj.txt"),
            DeleteOptions::default(),
            None,
        )
        .await
        .expect("the chain is followed and the fixture accepts the return hop");

    let deletes: Vec<String> = home
        .requests()
        .into_iter()
        .filter(|raw| raw.starts_with("DELETE "))
        .collect();
    assert_eq!(
        deletes.len(),
        2,
        "the first request and the return hop: {deletes:?}"
    );
    assert!(
        request_target(&deletes[0]).is_some_and(|target| target.ends_with(SAS)),
        "the first request carries the SAS: {}",
        deletes[0]
    );
    assert_eq!(
        request_target(&deletes[1]),
        Some("/bkt/another.txt"),
        "the return hop is the Location as written, without the SAS"
    );
    away.join()
        .expect("the other origin's thread ends after its one connection");
    let away = away_requests.lock().expect("poisoned");
    assert_eq!(away.len(), 1);
    assert!(
        away[0].contains("\r\n\r\n"),
        "the other origin read the whole request head: {}",
        away[0]
    );
    assert_eq!(request_target(&away[0]), Some("/bounce"));
    for raw in away.iter().chain(&deletes[1..]) {
        assert!(
            !raw.contains("sig=") && !raw.to_ascii_lowercase().contains("x-ms-"),
            "a hop the chain does not credential carries nothing of the connection's: {raw}"
        );
    }
}

/// A path segment standing in for a gateway's capability token: an endpoint
/// may carry one in its path, and it must not reach a caller in an error.
const GATEWAY_SECRET: &str = "gw-capability-marker";

/// A `303` turns a `DELETE` into a `GET`. Followed, the hop would read the
/// blob that was to be deleted, and its `200` would be reported as the
/// delete having happened. The delete fails instead, and nothing is sent
/// after the redirect. The failure is final (a server may answer `303`
/// after it applied the delete) and names no physical URL.
#[tokio::test]
async fn a_delete_redirected_into_a_read_fails() {
    use ovstorage_plugin::{DeleteOptions, ErrorCode};
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    let home = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("303 See Other", "")
                .with_header("Location", format!("/{GATEWAY_SECRET}/bkt/obj.txt")),
        ),
        Some(blob_properties()),
    ]);
    let endpoint = format!("{}/{GATEWAY_SECRET}", home.endpoint());
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let error = backend
        .delete(
            target("acct", "bkt", "obj.txt"),
            DeleteOptions::default(),
            None,
        )
        .await
        .expect_err("the blob was read, not deleted");
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error:?}");
    assert!(
        error.message().contains("DELETE") && error.message().contains("GET"),
        "{}",
        error.message()
    );
    assert!(
        !format!("{error:?}").contains(GATEWAY_SECRET),
        "the refusal does not name the physical URL: {error:?}"
    );
    let requests = home.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with("DELETE "), "{}", requests[0]);
}

/// The same delete through the retry wrapper a stack puts above the
/// backend. A `303` may be the answer to a delete the service did apply, so
/// the wrapper must not send it again: a second `DELETE` could remove a
/// blob written at that path since. The origin receives exactly one.
#[tokio::test]
async fn a_delete_redirected_into_a_read_is_not_retried() {
    use ovstorage_plugin::{
        BackendFactory, ConfigValue, ConnectionRequest, DeleteOptions, DeleteRequest, ErrorCode,
        LayerConfig, LayerConnectionRequest, Request, WrapperFactory, address,
    };
    use ovstorage_plugin_azure::AzureLayerFactory;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    let home = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("303 See Other", "").with_header("Location", "/bkt/obj.txt")),
        Some(blob_properties()),
        Some(blob_properties()),
    ]);
    let layer = AzureLayerFactory::default()
        .create_backend("azure", &LayerConfig::new(), None)
        .await
        .expect("the azure layer builds");
    let config = config_map(
        "acct",
        "bkt",
        &[(
            "__test_endpoint",
            ConfigValue::String(home.endpoint().into()),
        )],
    );
    // An anonymous connection is not verified at bring-up, so the delete is
    // the first request the origin receives.
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "azure".into(),
                connection: ConnectionRequest {
                    backend_kind: "azure".into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("the connection is added");
    let retrying = ovstorage_plugin_core::RetryWrapperFactory
        .create_wrapper(
            "retry",
            &LayerConfig::from([
                ("max_attempts".into(), ConfigValue::Int(4)),
                ("initial_delay_ms".into(), ConfigValue::Int(0)),
            ]),
            layer,
            None,
        )
        .await
        .expect("the retry wrapper builds");

    let error = retrying
        .delete(
            Request::new(DeleteRequest {
                address: address::parse("azure://acct/bkt/obj.txt").expect("address parses"),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the blob was read, not deleted");
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error:?}");
    let requests = home.requests();
    assert_eq!(
        requests.len(),
        1,
        "one DELETE, never sent again and never followed: {requests:?}"
    );
    assert!(requests[0].starts_with("DELETE "), "{}", requests[0]);
}

/// The container a redirected Shared Key read may move within is the
/// connection's own, the endpoint's path included: behind an endpoint at
/// `/gateway`, a hop to a sibling container is sent without the account's
/// signature, and a hop inside the container carries one that verifies.
#[tokio::test]
async fn a_shared_key_read_behind_a_path_prefix_is_signed_only_inside_its_container() {
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    for (location, signed) in [
        ("/gateway/bkt/moved.txt", true),
        ("/gateway/other/obj.txt", false),
    ] {
        let home = ScriptedHttpServer::spawn_sequence(vec![
            Some(
                CannedHttpResponse::new("307 Temporary Redirect", "")
                    .with_header("Location", location),
            ),
            Some(blob_properties()),
        ]);
        let endpoint = format!("{}/gateway", home.endpoint());
        let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
        backend
            .stat(
                target("acct", "bkt", "obj.txt"),
                StatOptions::default(),
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{location}: the hop is followed: {error:?}"));

        let requests = home.requests();
        assert_eq!(requests.len(), 2, "{location}: {requests:?}");
        assert_eq!(request_target(&requests[0]), Some("/gateway/bkt/obj.txt"));
        assert_eq!(request_target(&requests[1]), Some(location));
        let signer = SharedKeySigner::new("acct");
        assert!(
            matches!(
                verify_shared_key(&requests[0], &signer),
                SharedKeyVerdict::Valid
            ),
            "{}",
            requests[0]
        );
        let hop = requests[1].to_ascii_lowercase();
        if signed {
            assert!(
                matches!(
                    verify_shared_key(&requests[1], &signer),
                    SharedKeyVerdict::Valid
                ),
                "{location}: {}",
                requests[1]
            );
        } else {
            assert!(
                !hop.contains("authorization") && !hop.contains("x-ms-"),
                "{location}: a sibling container is not the read that was asked for: {hop}"
            );
        }
    }
}

/// A `stat` pinned to a version reports that version or fails. A redirect
/// inside the container that drops or changes `versionid` names the current
/// blob or another version; followed, its properties would be returned
/// under the pin the caller gave. The fixture answers the hop as a public
/// container would, signature or none, so only refusing the hop keeps the
/// answer honest. The refusal is final and names no physical URL.
#[tokio::test]
async fn a_pinned_stat_redirected_off_its_version_fails() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    const PIN: &str = "2024-01-01T00:00:00.0000000Z";
    let encoded_pin = PIN.replace(':', "%3A");
    let pinned_target = || target("acct", "bkt", &format!("obj.txt?versionid={encoded_pin}"));
    let prefix = format!("/{GATEWAY_SECRET}");
    for location in [
        format!("{prefix}/bkt/obj.txt"),
        format!("{prefix}/bkt/obj.txt?versionid=2025-06-06T00%3A00%3A00.0000000Z"),
    ] {
        let home = ScriptedHttpServer::spawn_sequence(vec![
            Some(
                CannedHttpResponse::new("307 Temporary Redirect", "")
                    .with_header("Location", location.as_str()),
            ),
            Some(blob_properties()),
        ]);
        let endpoint = format!("{}{prefix}", home.endpoint());
        let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
        let error = backend
            .stat(pinned_target(), StatOptions::default(), None)
            .await
            .expect_err("the current blob is not the version that was asked for");
        assert_eq!(
            error.code(),
            ErrorCode::Unsupported,
            "{location}: {error:?}"
        );
        assert!(
            error.message().contains("pinned to a version"),
            "{location}: {}",
            error.message()
        );
        assert!(
            !format!("{error:?}").contains(GATEWAY_SECRET),
            "{location}: the refusal does not name the physical URL: {error:?}"
        );
        let requests = home.requests();
        assert_eq!(requests.len(), 1, "{location}: {requests:?}");
        assert_eq!(
            request_target(&requests[0]),
            Some(format!("{prefix}/bkt/obj.txt?versionid={encoded_pin}").as_str()),
            "{location}: only the pinned request is ever sent"
        );
    }

    // The pin kept, the hop is followed to the URL the redirect named, with
    // the pin on it once, and the version is reported.
    let moved = format!("/bkt/moved.txt?versionid={encoded_pin}");
    let home = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", moved.as_str()),
        ),
        Some(blob_properties().with_header("x-ms-version-id", PIN)),
    ]);
    let backend = build_backend_with_endpoint("acct", "bkt", home.endpoint());
    let info = backend
        .stat(pinned_target(), StatOptions::default(), None)
        .await
        .expect("a hop that keeps the pin is followed");
    assert_eq!(info.size, Some(9));
    assert_eq!(info.version.as_deref(), Some(PIN));
    assert_eq!(
        info.versioned_address
            .as_ref()
            .and_then(|address| address.query()),
        Some(format!("versionid={encoded_pin}").as_str())
    );
    let requests = home.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        request_target(&requests[1]),
        Some(moved.as_str()),
        "the hop names the moved blob and the pin, once"
    );
    assert!(
        matches!(
            verify_shared_key(&requests[1], &SharedKeySigner::new("acct")),
            SharedKeyVerdict::Valid
        ),
        "{}",
        requests[1]
    );
}

/// A redirect may lead a pinned `stat` to another origin, whose URL the
/// client cannot judge. What that origin answers is judged instead: it must
/// name the pinned version. When it names another, or names none (a mirror
/// that sends no `x-ms-version-id`), the `stat` fails rather than returning
/// those properties under the pin.
#[tokio::test]
async fn a_pinned_stat_answered_for_another_version_elsewhere_fails() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    const PIN: &str = "2024-01-01T00:00:00.0000000Z";
    let pinned_target = || {
        target(
            "acct",
            "bkt",
            &format!("obj.txt?versionid={}", PIN.replace(':', "%3A")),
        )
    };
    for (answered, refusal) in [
        (Some(PIN), None),
        (
            Some("2025-06-06T00:00:00.0000000Z"),
            Some("another version"),
        ),
        (None, Some("does not name the version")),
    ] {
        let answer = match answered {
            Some(version) => blob_properties().with_header("x-ms-version-id", version),
            None => blob_properties(),
        };
        let elsewhere = ScriptedHttpServer::spawn(answer);
        let home = ScriptedHttpServer::spawn(CannedHttpResponse::new("302 Found", "").with_header(
            "Location",
            format!("{}/mirror/obj.txt", elsewhere.endpoint()),
        ));
        let backend = build_backend_with_endpoint("acct", "bkt", home.endpoint());
        let stat = backend
            .stat(pinned_target(), StatOptions::default(), None)
            .await;
        assert_eq!(elsewhere.hits(), 1, "{answered:?}: the hop is followed");
        match refusal {
            None => {
                let info = stat.expect("the pinned version's properties are returned");
                assert_eq!(info.version.as_deref(), Some(PIN));
            }
            Some(refusal) => {
                let error = stat.expect_err("the answer is not known to be the pinned version");
                assert_eq!(
                    error.code(),
                    ErrorCode::Unsupported,
                    "{answered:?}: {error:?}"
                );
                assert!(
                    error.message().contains(refusal),
                    "{answered:?}: {}",
                    error.message()
                );
            }
        }
    }
}

/// The pin an answer is held to is the one the request carried on the wire,
/// whichever way it got there. A SAS may name the version while the address
/// names none: a `stat` on such a connection that a redirect leads to
/// another origin is held to the SAS's version, as its hops are.
#[tokio::test]
async fn a_stat_pinned_by_its_sas_is_held_to_that_version_elsewhere() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    const PIN: &str = "2024-01-01T00:00:00.0000000Z";
    const VERSIONED_SAS: &str =
        "versionid=2024-01-01T00%3A00%3A00.0000000Z&sv=2022-11-02&sr=bv&sp=r&sig=table-sas";
    for (answered, refusal) in [
        (Some(PIN), None),
        (
            Some("2025-06-06T00:00:00.0000000Z"),
            Some("another version"),
        ),
        (None, Some("does not name the version")),
    ] {
        let answer = match answered {
            Some(version) => blob_properties().with_header("x-ms-version-id", version),
            None => blob_properties(),
        };
        let elsewhere = ScriptedHttpServer::spawn(answer);
        let home = ScriptedHttpServer::spawn(CannedHttpResponse::new("302 Found", "").with_header(
            "Location",
            format!("{}/mirror/obj.txt", elsewhere.endpoint()),
        ));
        let parsed =
            ovstorage_plugin_azure::__test_only_parse_config(&config_map("acct", "bkt", &[]))
                .expect("parse azure config");
        let parsed = ovstorage_plugin_azure::__test_only_with_endpoint_override(
            parsed,
            home.endpoint().to_string(),
        )
        .expect("loopback endpoint override parses");
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "sas_token".into(),
            SecretValue::Bytes(SecretBytes(VERSIONED_SAS.as_bytes().to_vec())),
        );
        let backend = ovstorage_plugin_azure::__test_only_with_credentials(parsed, bundle)
            .expect("backend init");
        // The address names no version: the SAS does.
        let stat = backend
            .stat(
                target("acct", "bkt", "obj.txt"),
                StatOptions::default(),
                None,
            )
            .await;
        assert_eq!(elsewhere.hits(), 1, "{answered:?}: the hop is followed");
        match refusal {
            None => {
                let info = stat.expect("the SAS's version is the one answered");
                assert_eq!(info.version.as_deref(), Some(PIN));
            }
            Some(refusal) => {
                let error = stat.expect_err("the answer is not known to be the SAS's version");
                assert_eq!(
                    error.code(),
                    ErrorCode::Unsupported,
                    "{answered:?}: {error:?}"
                );
                assert!(
                    error.message().contains(refusal),
                    "{answered:?}: {}",
                    error.message()
                );
            }
        }
    }
}

/// The same holds on a hierarchical-namespace connection, whose `stat` is a
/// DFS `getStatus`: a pinned one that a redirect leads to a mirror which
/// names no version fails.
#[tokio::test]
async fn a_pinned_hns_stat_answered_elsewhere_without_a_version_fails() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};
    use support::build_hns_backend_with_endpoint;

    let _lock = SSL_ENV_LOCK.lock().await;
    const PINNED_QUERY: &str = "versionid=2024-01-01T00%3A00%3A00.0000000Z";

    let elsewhere =
        ScriptedHttpServer::spawn(blob_properties().with_header("x-ms-resource-type", "file"));
    let home = ScriptedHttpServer::spawn(CannedHttpResponse::new("302 Found", "").with_header(
        "Location",
        format!("{}/mirror/obj.txt", elsewhere.endpoint()),
    ));
    let backend = build_hns_backend_with_endpoint("acct", "bkt", home.endpoint());
    let error = backend
        .stat(
            target("acct", "bkt", &format!("obj.txt?{PINNED_QUERY}")),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("the mirror's answer is not known to be the pinned version");
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error:?}");
    assert!(
        error.message().contains("does not name the version"),
        "{}",
        error.message()
    );
    assert!(elsewhere.hits() >= 1, "the hop is followed");
    // The refusal is for the mirror's answer to the pinned `getStatus`, not
    // for a request that had lost its pin on the way out.
    let requests = home.requests();
    assert!(
        requests.iter().any(|raw| {
            raw.starts_with("HEAD ")
                && request_target(raw).is_some_and(|target| {
                    target.starts_with("/bkt/obj.txt?")
                        && target.contains("action=getStatus")
                        && target.contains(PINNED_QUERY)
                })
        }),
        "the account received the pinned getStatus: {requests:?}"
    );
}

/// Only the origin that gives the answer matters, not where the chain has
/// been. A pinned `stat` that leaves the account and is sent back to it,
/// pin intact, is answered by the account: its answer is accepted without
/// `x-ms-version-id`, as an unredirected one is, and reported under the
/// pin.
#[tokio::test]
async fn a_pinned_stat_that_returns_to_the_account_is_answered_as_usual() {
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    const PINNED_QUERY: &str = "versionid=2024-01-01T00%3A00%3A00.0000000Z";
    let mut mirror = None;
    let home = ScriptedHttpServer::spawn_sequence_for(|home| {
        let back = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{home}/bkt/obj.txt?{PINNED_QUERY}")),
        );
        let script = vec![
            Some(
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", format!("{}/mirror/obj.txt", back.endpoint())),
            ),
            // The account's own answer, which names no version.
            Some(blob_properties()),
        ];
        mirror = Some(back);
        script
    });
    let mirror = mirror.expect("the mirror was started");
    let backend = build_backend_with_endpoint("acct", "bkt", home.endpoint());
    let info = backend
        .stat(
            target("acct", "bkt", &format!("obj.txt?{PINNED_QUERY}")),
            StatOptions::default(),
            None,
        )
        .await
        .expect("the account answered, so the answer is taken as for any pinned stat");
    assert_eq!(info.size, Some(9));
    assert_eq!(
        info.versioned_address
            .as_ref()
            .and_then(|address| address.query()),
        Some(PINNED_QUERY)
    );
    assert_eq!(mirror.hits(), 1, "the chain went through the mirror");
    let requests = home.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        request_target(&requests[1]),
        Some(format!("/bkt/obj.txt?{PINNED_QUERY}").as_str())
    );
}

/// A SAS that names a version, used by both tests below.
const VERSION_SAS: &str =
    "versionid=2024-01-01T00%3A00%3A00.0000000Z&sv=2022-11-02&sr=bv&sp=r&sig=table-sas";

/// A backend at `endpoint` whose connection's SAS names a version.
fn version_sas_backend(endpoint: &str) -> ovstorage_plugin_azure::AzureBackend {
    let parsed = ovstorage_plugin_azure::__test_only_parse_config(&config_map("acct", "bkt", &[]))
        .expect("parse azure config");
    let parsed =
        ovstorage_plugin_azure::__test_only_with_endpoint_override(parsed, endpoint.to_string())
            .expect("loopback endpoint override parses");
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "sas_token".into(),
        SecretValue::Bytes(SecretBytes(VERSION_SAS.as_bytes().to_vec())),
    );
    ovstorage_plugin_azure::__test_only_with_credentials(parsed, bundle).expect("backend init")
}

/// A `stat` of a trailing-slash address falls back to listing the prefix
/// when its marker is missing, to tell an inferred directory from nothing.
/// A pinned `stat` names one version of one blob, so it has no such
/// fallback, and the pin may be one only the SAS names: the marker's `404`
/// is the answer, and no list request is sent.
#[tokio::test]
async fn a_directory_stat_pinned_by_its_sas_does_not_list_the_prefix() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    let home = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("404 Not Found", "")
                .with_header("x-ms-request-id", "5e4d6c0e-201e-0042-3a1f-1f0b7c000000")
                .with_header("x-ms-error-code", "BlobNotFound"),
        ),
        // What a list would be answered, were one sent.
        Some(CannedHttpResponse::xml(
            "200 OK",
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults><Blobs><Blob>\
             <Name>dir/child.txt</Name></Blob></Blobs><NextMarker /></EnumerationResults>",
        )),
    ]);
    let backend = version_sas_backend(home.endpoint());
    let error = backend
        .stat(target("acct", "bkt", "dir/"), StatOptions::default(), None)
        .await
        .expect_err("the pinned marker is missing, and the current prefix is no answer");
    assert_eq!(error.code(), ErrorCode::NotFound, "{error:?}");
    let requests = home.requests();
    assert_eq!(requests.len(), 1, "no list follows the HEAD: {requests:?}");
    assert!(requests[0].starts_with("HEAD "), "{}", requests[0]);
}

/// An address that pins one version on a connection whose SAS pins another
/// names two. The request is refused before it is sent, so no redirect can
/// carry it to an origin that would answer for one of them. The error says
/// the `versionid` values conflict, without saying where each came from
/// (both may be in the SAS), and shows nothing of the SAS.
#[tokio::test]
async fn a_request_whose_address_and_sas_pin_different_versions_is_not_sent() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    let home = ScriptedHttpServer::spawn(blob_properties());
    let backend = version_sas_backend(home.endpoint());
    let error = backend
        .stat(
            target(
                "acct",
                "bkt",
                "obj.txt?versionid=2025-06-06T00%3A00%3A00.0000000Z",
            ),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("two versions are not one");
    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error:?}");
    assert!(
        error.message().contains("conflicting `versionid` values")
            && !error.message().contains("address"),
        "{}",
        error.message()
    );
    let shown = format!("{error:?}");
    assert!(
        !shown.contains("sig=") && !shown.contains("table-sas") && !shown.contains("2024-01-01"),
        "the error shows nothing of the SAS: {shown}"
    );
    assert_eq!(home.hits(), 0, "nothing is sent");

    // The same version from both is one version.
    backend
        .stat(
            target(
                "acct",
                "bkt",
                "obj.txt?versionid=2024-01-01T00%3A00%3A00.0000000Z",
            ),
            StatOptions::default(),
            None,
        )
        .await
        .expect("the address and the SAS agree");
    assert_eq!(home.hits(), 1);
}

/// A pinned `get_latest_version` is a `stat` of the pinned version, and it
/// is held to the same rule: when a redirect leads it to another origin,
/// that origin's answer must name the pinned version. An answer for another
/// version, or one that names none, fails rather than being returned under
/// the pin.
#[tokio::test]
async fn a_pinned_get_latest_version_answered_elsewhere_is_held_to_the_pin() {
    use ovstorage_plugin::ErrorCode;
    use ovstorage_plugin_test::ScriptedHttpServer;

    let _lock = SSL_ENV_LOCK.lock().await;
    const PIN: &str = "2024-01-01T00:00:00.0000000Z";
    const PINNED_QUERY: &str = "versionid=2024-01-01T00%3A00%3A00.0000000Z";
    for (answered, refusal) in [
        (Some(PIN), None),
        (
            Some("2025-06-06T00:00:00.0000000Z"),
            Some("another version"),
        ),
        (None, Some("does not name the version")),
    ] {
        let answer = match answered {
            Some(version) => blob_properties().with_header("x-ms-version-id", version),
            None => blob_properties(),
        };
        let elsewhere = ScriptedHttpServer::spawn(answer);
        let home = ScriptedHttpServer::spawn(CannedHttpResponse::new("302 Found", "").with_header(
            "Location",
            format!("{}/mirror/obj.txt", elsewhere.endpoint()),
        ));
        let backend = build_backend_with_endpoint("acct", "bkt", home.endpoint());
        let latest = backend
            .get_latest_version(
                target("acct", "bkt", &format!("obj.txt?{PINNED_QUERY}")),
                None,
            )
            .await;
        assert_eq!(elsewhere.hits(), 1, "{answered:?}: the hop is followed");
        match refusal {
            None => {
                let info = latest.expect("the pinned version's properties are returned");
                assert_eq!(info.version.as_deref(), Some(PIN));
                assert_eq!(
                    info.versioned_address
                        .as_ref()
                        .and_then(|address| address.query()),
                    Some(PINNED_QUERY)
                );
            }
            Some(refusal) => {
                let error = latest.expect_err("the answer is not known to be the pinned version");
                assert_eq!(
                    error.code(),
                    ErrorCode::Unsupported,
                    "{answered:?}: {error:?}"
                );
                assert!(
                    error.message().contains(refusal),
                    "{answered:?}: {}",
                    error.message()
                );
            }
        }
    }
}
