// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table (`ovstorage_plugin_test::redirect_table`), run for the
//! two paths this crate owns: an `http` connection's own redirect loop
//! under its default configuration, and the shared follower
//! (`ovstorage_plugin::redirect_chain`) every other in-tree HTTP client
//! follows through. The redirect follower's read of a physical URL a
//! backend minted is not one of them: a `3xx` from such a URL ends the
//! read.
//!
//! Each row is a chain of loopback origins, half of them TLS: a same-origin
//! hop, `https` to `https`, `https` to cleartext `http`, a port change, a
//! chain that leaves the first origin and returns. Each is run with and
//! without `Authorization`, `Cookie`, a header under a name of the
//! operator's own, and a query the connection adds. Every hop must be
//! followed; the origin the chain started on receives all of it on every
//! request, a return hop included, and any other origin receives only the
//! credential-free headers on the list and the URL its redirect named.
//!
//! The TLS origins are trusted through `SSL_CERT_FILE`, which is process
//! environment: every test here holds `SSL_ENV_LOCK` for its whole body, and
//! this binary holds nothing else.

use std::collections::HashMap;

use futures::StreamExt as _;
use ovstorage_plugin::redirect_chain::{
    FollowOptions, execute_following_redirects, execute_following_redirects_on,
};
use ovstorage_plugin::{
    BackendFactory, ByteRange, ConfigValue, ConnectionRequest, LayerConfig, LayerConnectionRequest,
    LayerHandle, ReadOptions, ReadRequest, ReadResult, Request, SecretBundle, SecretBytes,
    SecretValue, address,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, Carried, REDIRECT_CASES, RedirectRun, SSL_ENV_LOCK, SslCertFileGuard,
    certificate_pem_file,
};

/// The first four bytes of a six-byte object, as the last hop answers the
/// ranged read every row issues.
fn ranged_answer() -> CannedHttpResponse {
    CannedHttpResponse::new("206 Partial Content", "answ")
        .with_header("Content-Range", "bytes 0-3/6")
        .with_header("ETag", "\"v1\"")
}

const RANGE: (&str, &str) = ("range", "bytes=0-3");

/// A prefix-scoped signed query, the shape a connection may hold.
const SIGNED_QUERY: &str = "sv=2022-11-02&sr=c&sp=r&se=2030-01-01T00%3A00%3A00Z&sig=held";

/// One way of configuring the connection, and what that makes it send.
struct Credentialed {
    name: &'static str,
    /// Userinfo spliced into `root_url`, as `user:password@`.
    userinfo: &'static str,
    config: &'static [(&'static str, &'static str)],
    secrets: &'static [(&'static str, &'static str)],
    carried: Carried<'static>,
}

const CONNECTIONS: &[Credentialed] = &[
    Credentialed {
        name: "anonymous",
        userinfo: "",
        config: &[],
        secrets: &[],
        carried: Carried {
            credentials: &[],
            query: None,
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "bearer Authorization",
        userinfo: "",
        config: &[],
        secrets: &[("bearer_token", "tok")],
        carried: Carried {
            credentials: &[("authorization", Some("Bearer tok"))],
            query: None,
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "Basic Authorization",
        userinfo: "",
        config: &[],
        secrets: &[("username", "u"), ("password", "p")],
        carried: Carried {
            credentials: &[("authorization", Some("Basic dTpw"))],
            query: None,
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "root_url userinfo",
        userinfo: "u:p@",
        config: &[],
        secrets: &[],
        carried: Carried {
            credentials: &[("authorization", Some("Basic dTpw"))],
            query: None,
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "Cookie and an API-key header in secret_headers",
        userinfo: "",
        config: &[],
        secrets: &[("secret_headers", "Cookie: session=abc\nX-Api-Key: k1")],
        carried: Carried {
            credentials: &[("cookie", Some("session=abc")), ("x-api-key", Some("k1"))],
            query: None,
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "pinned default_headers",
        userinfo: "",
        config: &[(
            "default_headers",
            "X-Tenant=corp,Accept=application/octet-stream",
        )],
        secrets: &[],
        carried: Carried {
            credentials: &[("x-tenant", Some("corp"))],
            query: None,
            // A pinned header on the list is not a credential: it rides
            // every hop.
            everywhere: &[RANGE, ("accept", "application/octet-stream")],
        },
    },
    Credentialed {
        name: "signed_query",
        userinfo: "",
        config: &[("signed_query_scope", "prefix")],
        secrets: &[("signed_query", SIGNED_QUERY)],
        carried: Carried {
            credentials: &[],
            query: Some(SIGNED_QUERY),
            everywhere: &[RANGE],
        },
    },
    Credentialed {
        name: "every channel at once",
        userinfo: "",
        config: &[
            ("default_headers", "X-Tenant=corp"),
            ("signed_query_scope", "prefix"),
        ],
        secrets: &[
            ("bearer_token", "tok"),
            ("secret_headers", "Cookie: session=abc\nX-Api-Key: k1"),
            ("signed_query", SIGNED_QUERY),
        ],
        carried: Carried {
            credentials: &[
                ("authorization", Some("Bearer tok")),
                ("cookie", Some("session=abc")),
                ("x-api-key", Some("k1")),
                ("x-tenant", Some("corp")),
            ],
            query: Some(SIGNED_QUERY),
            everywhere: &[RANGE],
        },
    },
];

fn bundle(pairs: &[(&str, &str)]) -> SecretBundle {
    SecretBundle {
        fields: pairs
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_string(),
                    SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
                )
            })
            .collect(),
    }
}

/// A layer holding one connection rooted at `root_url`, with nothing set that
/// the row does not name: `redirect_policy` is left at its default.
async fn connected(root_url: &str, row: &Credentialed) -> LayerHandle {
    let _ = ovstorage::init_auth_substrate(None);
    let layer = HttpBackendLayerFactory::default()
        .create_backend("http", &LayerConfig::new(), None)
        .await
        .expect("the HTTP layer factory builds an empty layer");
    let mut config = HashMap::from([(
        "root_url".to_string(),
        ConfigValue::String(root_url.to_string()),
    )]);
    for (key, value) in row.config {
        config.insert(
            (*key).to_string(),
            ConfigValue::String((*value).to_string()),
        );
    }
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials: bundle(row.secrets),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap_or_else(|error| panic!("{}: add_connection: {error:?}", row.name));
    layer
}

async fn anonymous_fallback_layer(content_cache: Option<&str>) -> LayerHandle {
    let mut config = LayerConfig::from([(
        "anonymous_fallback".to_string(),
        ConfigValue::Toml("anonymous_fallback = [\"http\", \"https\"]\n".into()),
    )]);
    if let Some(cache) = content_cache {
        config.insert(
            ovstorage_plugin::content_cache::URL_KEY.into(),
            ConfigValue::String(cache.into()),
        );
    }
    HttpBackendLayerFactory::default()
        .create_backend("http", &config, None)
        .await
        .expect("the HTTP layer accepts the anonymous fallback grant")
}

async fn read_range(layer: &LayerHandle, url: &str) -> ovstorage_plugin::Result<Vec<u8>> {
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(url)?,
                options: ReadOptions {
                    range: Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(3),
                    }),
                    ..ReadOptions::default()
                },
            }),
            None,
        )
        .await?;
    match result {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk?);
            }
            Ok(out)
        }
        other => panic!("a read returns bytes or a stream, got {other:?}"),
    }
}

/// The `http` plugin's redirect loop, with the connection's default
/// configuration: no `redirect_policy` is set anywhere in this test.
#[tokio::test]
async fn an_http_connection_follows_every_chain_and_keeps_credentials_on_their_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    for case in REDIRECT_CASES {
        for row in CONNECTIONS {
            let run = RedirectRun::start(case, ranged_answer());
            let (scheme, authority) = run.home().split_once("://").expect("an endpoint URL");
            // The published prefix carries no userinfo, so reads are addressed
            // without it whatever the root spells.
            let root_url = format!("{scheme}://{}{authority}/files/", row.userinfo);
            let layer = connected(&root_url, row).await;
            // A credentialed connection is probed at bring-up. The probe is
            // not the read under test, and it never leaves the root's origin.
            for (site, raw) in run.requests() {
                assert_eq!(
                    site, case.chain[0],
                    "{}, {}: the credential probe left the origin: {raw}",
                    case.name, row.name
                );
            }
            run.forget_requests();
            let bytes = read_range(&layer, &format!("{}/files/object.bin", run.home()))
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{}, {}: the chain is followed: {error:?}",
                        case.name, row.name
                    )
                });
            assert_eq!(bytes, b"answ", "{}, {}", case.name, row.name);
            run.assert_followed(&row.carried);
        }
    }
}

/// The fallback mints the backend during the read, so the certificate guard
/// must stay in scope across the read for chains with TLS origins.
#[tokio::test]
async fn the_anonymous_fallback_follows_every_chain_and_sends_no_credential() {
    use ovstorage_plugin_test::request_header_names;

    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    for case in REDIRECT_CASES {
        let run = RedirectRun::start(case, ranged_answer());
        let layer = anonymous_fallback_layer(None).await;
        let bytes = read_range(&layer, &format!("{}/object.bin", run.home()))
            .await
            .unwrap_or_else(|error| panic!("{}: fallback read failed: {error:?}", case.name));
        assert_eq!(bytes, b"answ", "{}", case.name);
        run.assert_followed(&Carried {
            credentials: &[],
            query: None,
            everywhere: &[RANGE],
        });
        for (site, raw) in run.requests() {
            for name in request_header_names(&raw) {
                assert!(
                    !name.eq_ignore_ascii_case("authorization")
                        && !name.eq_ignore_ascii_case("cookie"),
                    "{}: {site:?} received the `{name}` header",
                    case.name
                );
            }
        }
    }
}

#[tokio::test]
async fn fallback_queries_bypass_the_content_cache_on_initial_and_redirected_https_requests() {
    use ovstorage_plugin::StatRequest;
    use ovstorage_plugin_test::{
        ScriptedHttpServer, TlsTestServer, request_has_header, request_target,
    };

    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    let cache = ScriptedHttpServer::spawn(CannedHttpResponse::new("403 Forbidden", ""));
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("403 Forbidden", "")),
        Some(
            CannedHttpResponse::new("206 Partial Content", "a")
                .with_header("Content-Range", "bytes 0-0/6"),
        ),
        Some(ranged_answer()),
    ]);
    let tls = TlsTestServer::relay_to(
        origin
            .endpoint()
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap(),
    );
    let layer = anonymous_fallback_layer(Some(cache.endpoint())).await;
    let signed_target = "/object.bin?X-Amz-Signature=signed";
    let signed = format!("{}{signed_target}", tls.endpoint());
    let stat = layer
        .stat(
            Request::new(StatRequest {
                address: address::parse(&signed).unwrap(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(stat.size, Some(6));
    assert_eq!(read_range(&layer, &signed).await.unwrap(), b"answ");

    let redirect_target = "/moved.bin?unlisted=opaque";
    let redirect = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", format!("{}{redirect_target}", tls.endpoint())),
    );
    assert_eq!(
        read_range(&layer, redirect.endpoint()).await.unwrap(),
        b"answ"
    );

    let requests = origin.requests();
    let targets: Vec<_> = requests
        .iter()
        .map(|raw| request_target(raw).unwrap())
        .collect();
    assert_eq!(
        targets,
        [signed_target, signed_target, signed_target, redirect_target]
    );
    assert!(requests[0].starts_with("HEAD "));
    assert!(request_has_header(&requests[1], "range", "bytes=0-0"));
    assert_eq!(cache.hits(), 0);
}

/// The shape a Hugging Face `resolve/` URL answers with, read anonymously
/// through an `http` connection that sets nothing but `root_url`: the Hub
/// redirects to its own resolve cache by a relative `Location`, and that
/// redirects to a signed URL on a CDN host, which serves the bytes.
#[tokio::test]
async fn a_hugging_face_resolve_url_reads_anonymously_through_the_default_config() {
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    let cdn = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "splat bytes").with_header("ETag", "\"cdn-tag\""),
    );
    let signed = "/xet-bridge-us/621f/63be?X-Xet-Cas-Uid=public&Expires=1&Signature=sig";
    let hub = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "").with_header(
                "Location",
                "/api/resolve-cache/datasets/acme/splats/0123abcd/scene.ply",
            ),
        ),
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{}{signed}", cdn.endpoint()))
                .with_header("x-linked-etag", "\"248dfc39\"")
                .with_header("x-linked-size", "11"),
        ),
    ]);
    let layer = connected(
        &format!("{}/", hub.endpoint()),
        &Credentialed {
            name: "the default http config",
            userinfo: "",
            config: &[],
            secrets: &[],
            carried: Carried::default(),
        },
    )
    .await;
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(&format!(
                    "{}/datasets/acme/splats/resolve/main/scene.ply",
                    hub.endpoint()
                ))
                .expect("address parses"),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
        .expect("the resolve URL is read through both redirects");
    let ReadResult::Stream { mut stream, .. } = result else {
        panic!("an http read streams");
    };
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.expect("chunk"));
    }
    assert_eq!(bytes, b"splat bytes");
    let hub_targets: Vec<_> = hub
        .requests()
        .iter()
        .map(|raw| request_target(raw).unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        hub_targets,
        [
            "/datasets/acme/splats/resolve/main/scene.ply",
            "/api/resolve-cache/datasets/acme/splats/0123abcd/scene.ply",
        ]
    );
    // The CDN is sent the signed URL the Hub named, byte for byte.
    let cdn_requests = cdn.requests();
    assert_eq!(cdn_requests.len(), 1);
    assert_eq!(request_target(&cdn_requests[0]), Some(signed));
}

/// A `Location` on another origin is sent as the server wrote it, even when
/// its query ends with the very grant the connection holds: the plugin never
/// added the held query there, so it has nothing to take back. On the
/// connection's own origin the echoed grant is removed and re-added, so it
/// arrives once.
#[tokio::test]
async fn a_location_on_another_origin_keeps_a_query_equal_to_the_held_grant() {
    use ovstorage_plugin_test::{ScriptedHttpServer, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    let mirror = ScriptedHttpServer::spawn(ranged_answer());
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        // The bring-up credential probe.
        Some(CannedHttpResponse::new("200 OK", "")),
        // Echoes the held grant on its own origin...
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("/files/moved.bin?{SIGNED_QUERY}")),
        ),
        // ...then names a mirror whose URL ends with the same grant.
        Some(CannedHttpResponse::new("302 Found", "").with_header(
            "Location",
            format!("{}/mirror/object.bin?{SIGNED_QUERY}", mirror.endpoint()),
        )),
    ]);
    let row = CONNECTIONS
        .iter()
        .find(|row| row.name == "signed_query")
        .expect("the signed_query row");
    let layer = connected(&format!("{}/files/", origin.endpoint()), row).await;
    let bytes = read_range(&layer, &format!("{}/files/object.bin", origin.endpoint()))
        .await
        .expect("the chain is followed");
    assert_eq!(bytes, b"answ");

    let sent: Vec<_> = origin
        .requests()
        .iter()
        .map(|raw| request_target(raw).unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        sent[1..],
        [
            format!("/files/object.bin?{SIGNED_QUERY}"),
            format!("/files/moved.bin?{SIGNED_QUERY}"),
        ],
        "the origin receives the grant once per request"
    );
    let mirrored = mirror.requests();
    assert_eq!(mirrored.len(), 1);
    assert_eq!(
        request_target(&mirrored[0]),
        Some(format!("/mirror/object.bin?{SIGNED_QUERY}").as_str()),
        "the mirror receives the URL its redirect named, query included"
    );
}

/// With and without each kind of header the rule tells apart.
fn header_sets() -> Vec<Vec<(&'static str, &'static str)>> {
    const KINDS: [(&str, &str); 3] = [
        ("authorization", "Bearer tok"),
        ("cookie", "session=abc"),
        ("x-custom-credential", "k1"),
    ];
    (0..1_u8 << KINDS.len())
        .map(|mask| {
            KINDS
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, header)| *header)
                .collect()
        })
        .collect()
}

/// The shared follower: the path GCS, Azure and every token request follow
/// through. It is handed a built request, so it is run here with headers no
/// one plugin would send together.
#[tokio::test]
async fn the_shared_follower_follows_every_chain_and_keeps_credentials_on_their_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    let client = ovstorage_http::client_builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client builds");

    const EVERYWHERE: [(&str, &str); 5] = [
        RANGE,
        ("if-match", "\"v1\""),
        ("if-none-match", "\"v0\""),
        ("if-modified-since", "Sat, 01 Jan 2000 00:00:00 GMT"),
        ("user-agent", "ovstorage-redirect-table/1"),
    ];
    for case in REDIRECT_CASES {
        for credentials in header_sets() {
            let run = RedirectRun::start(case, ranged_answer());
            let mut request = client.get(format!("{}/object.bin", run.home()));
            for (name, value) in credentials.iter().chain(&EVERYWHERE) {
                request = request.header(*name, *value);
            }
            // What the callback is told for each followed hop, in order.
            let mut hops = Vec::new();
            let response = execute_following_redirects(
                &client,
                request.build().expect("request builds"),
                FollowOptions::default(),
                |credentialed| hops.push(credentialed),
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{}, {credentials:?}: the chain is followed: {error}",
                    case.name
                )
            });
            assert_eq!(response.status(), 206, "{}", case.name);
            assert_eq!(
                response.bytes().await.expect("body").as_ref(),
                b"answ",
                "{}",
                case.name
            );
            // One call per followed hop: a `GET` carries its credentials
            // on every hop to the origin it started on, a return hop
            // included, and on no other.
            let expected: Vec<bool> = case.chain[1..]
                .iter()
                .map(|site| *site == case.chain[0])
                .collect();
            assert_eq!(
                hops, expected,
                "{}: the hop callback reports each hop's credential state",
                case.name
            );
            let credentials: Vec<_> = credentials
                .iter()
                .map(|(name, value)| (*name, Some(*value)))
                .collect();
            run.assert_followed(&Carried {
                credentials: &credentials,
                query: None,
                everywhere: &EVERYWHERE,
            });
        }
    }
}

/// A client's default headers are added by reqwest to every request the
/// client executes, after the chain has filtered the hop. A connection that
/// pins a credential that way sends its own origin's requests on that
/// client and every other hop on one without the defaults: the origin
/// receives the pinned credentials on each request, a return hop included,
/// and no other origin receives them.
#[tokio::test]
async fn default_headers_of_the_origins_client_do_not_reach_another_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    const PINNED: [(&str, &str); 3] = [
        ("authorization", "Bearer pinned"),
        ("cookie", "session=pinned"),
        ("x-api-key", "k-pinned"),
    ];
    let mut defaults = reqwest::header::HeaderMap::new();
    for (name, value) in PINNED {
        defaults.insert(
            reqwest::header::HeaderName::from_static(name),
            reqwest::header::HeaderValue::from_static(value),
        );
    }
    let builder = || {
        ovstorage_http::client_builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
    };
    let origin = builder()
        .default_headers(defaults)
        .build()
        .expect("client builds");
    let elsewhere = builder().build().expect("client builds");

    for case in REDIRECT_CASES {
        let run = RedirectRun::start(case, ranged_answer());
        let request = origin
            .get(format!("{}/object.bin", run.home()))
            .header(RANGE.0, RANGE.1)
            .build()
            .expect("request builds");
        let response = execute_following_redirects_on(
            &origin,
            &elsewhere,
            request,
            FollowOptions::default(),
            |_| (),
        )
        .await
        .unwrap_or_else(|error| panic!("{}: the chain is followed: {error}", case.name));
        assert_eq!(response.status(), 206, "{}", case.name);
        let credentials: Vec<_> = PINNED
            .iter()
            .map(|(name, value)| (*name, Some(*value)))
            .collect();
        run.assert_followed(&Carried {
            credentials: &credentials,
            query: None,
            everywhere: &[RANGE],
        });
    }
}

/// The client goes with the chain's decision, not with the URL. A `DELETE`
/// redirected to another origin and from there back to a different resource
/// on the first one returns without its credentials: the other origin named
/// what the hop would delete. Sent on the first origin's client, that hop
/// would get the pinned defaults back from reqwest and delete it with the
/// connection's authority. On the wire, only the first request carries
/// them.
#[tokio::test]
async fn a_returning_mutation_does_not_get_the_origin_clients_default_headers_back() {
    use ovstorage_plugin_test::{ScriptedHttpServer, request_header_names, request_target};

    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    const PINNED: [&str; 3] = ["authorization", "cookie", "x-api-key"];
    let mut defaults = reqwest::header::HeaderMap::new();
    for name in PINNED {
        defaults.insert(
            reqwest::header::HeaderName::from_static(name),
            reqwest::header::HeaderValue::from_static("pinned"),
        );
    }
    let builder = || {
        ovstorage_http::client_builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
    };
    let origin = builder()
        .default_headers(defaults)
        .build()
        .expect("client builds");
    let elsewhere = builder().build().expect("client builds");

    // The other origin sends the request back to another object.
    let mut away = None;
    let home = ScriptedHttpServer::spawn_sequence_for(|home| {
        let bounce = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", format!("{home}/another.bin")),
        );
        let script = vec![
            Some(
                CannedHttpResponse::new("307 Temporary Redirect", "")
                    .with_header("Location", format!("{}/bounce", bounce.endpoint())),
            ),
            Some(CannedHttpResponse::new("204 No Content", "")),
        ];
        away = Some(bounce);
        script
    });
    let away = away.expect("the other origin was started");

    let request = origin
        .delete(format!("{}/object.bin", home.endpoint()))
        .build()
        .expect("request builds");
    let mut hops = Vec::new();
    let response = execute_following_redirects_on(
        &origin,
        &elsewhere,
        request,
        FollowOptions::default(),
        |credentialed| hops.push(credentialed),
    )
    .await
    .expect("the chain is followed");
    assert_eq!(response.status(), 204);
    assert_eq!(hops, [false, false], "neither later hop is credentialed");

    let carries_pinned = |raw: &str| {
        let names: Vec<String> = request_header_names(raw)
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        PINNED
            .iter()
            .filter(|name| names.iter().any(|sent| sent == *name))
            .count()
    };
    let (home_requests, away_requests) = (home.requests(), away.requests());
    assert_eq!(home_requests.len(), 2, "{home_requests:?}");
    assert_eq!(away_requests.len(), 1, "{away_requests:?}");
    assert_eq!(request_target(&home_requests[0]), Some("/object.bin"));
    assert_eq!(
        carries_pinned(&home_requests[0]),
        PINNED.len(),
        "the first request carries every pinned default: {}",
        home_requests[0]
    );
    assert_eq!(
        carries_pinned(&away_requests[0]),
        0,
        "the other origin receives none: {}",
        away_requests[0]
    );
    assert!(
        home_requests[1].starts_with("DELETE "),
        "{}",
        home_requests[1]
    );
    assert_eq!(request_target(&home_requests[1]), Some("/another.bin"));
    assert_eq!(
        carries_pinned(&home_requests[1]),
        0,
        "the return hop names a resource the other origin chose and carries none: {}",
        home_requests[1]
    );
}
