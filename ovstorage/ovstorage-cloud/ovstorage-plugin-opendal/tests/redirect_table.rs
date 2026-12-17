// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table (`ovstorage_plugin_test::redirect_table`), run for the
//! requests OpenDAL sends through this plugin's HTTP client, and the two
//! things that client does not do on a redirect.
//!
//! A request whose credential does not depend on the path (WebDAV's Basic
//! `Authorization`, a cookie, a header under a name of the operator's own)
//! follows every hop of every chain: the endpoint's origin receives it on
//! each request, a return hop included, and any other origin receives
//! nothing outside the credential-free header list. An anonymous s3-profile
//! `stat` follows every chain through the layer.
//!
//! A SigV4 signature covers one path and query, and OpenDAL's signer is out
//! of this client's reach, so a signed request is followed only where no
//! stale signature would be sent: to another origin without it, and back to
//! the exact URL it was computed for. A redirect that would carry it to a
//! different path or query is handed back as the answer. And a request body
//! is never sent a second time, to any origin.
//!
//! The TLS origins are trusted through `SSL_CERT_FILE`, which is process
//! environment: every test holds `SSL_ENV_LOCK` for its whole body, and
//! this binary holds nothing else.

use std::collections::HashMap;

use opendal::Buffer;
use ovstorage_plugin::{
    BackendFactory, ConfigValue, ConnectionRequest, LayerConfig, LayerConnectionRequest,
    LayerHandle, Request, SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest,
    address,
};
use ovstorage_plugin_opendal::OpenDalLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, Carried, REDIRECT_CASES, RedirectRun, SSL_ENV_LOCK, ScriptedHttpServer,
    SslCertFileGuard, certificate_pem_file, request_has_header, request_target,
};

/// An empty bucket listing. It answers the bring-up check, which lists, and
/// its headers answer the `HEAD` a `stat` sends, whose size is this body's
/// length.
const EMPTY_S3_LIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
    <Name>bkt</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys>\
    <IsTruncated>false</IsTruncated></ListBucketResult>";

/// A SigV4 `Authorization` value, as OpenDAL's s3 service attaches one.
const SIGV4: &str = "AWS4-HMAC-SHA256 Credential=AKIATESTFIXTURE/20260101/us-east-1/s3/aws4_request, \
     SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=0123abcd";

fn s3_answer() -> CannedHttpResponse {
    CannedHttpResponse::xml("200 OK", EMPTY_S3_LIST)
        .with_header("ETag", "\"v1\"")
        .with_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
}

async fn s3_layer(
    endpoint: &str,
    credentials: SecretBundle,
) -> ovstorage_plugin::Result<LayerHandle> {
    let mut config = HashMap::new();
    config.insert("service".into(), ConfigValue::String("s3".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert(
        "prefix".into(),
        ConfigValue::String("opendal://s3-bkt/".into()),
    );
    let layer = OpenDalLayerFactory::default()
        .create_backend("opendal", &LayerConfig::new(), None)
        .await?;
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "opendal".into(),
                connection: ConnectionRequest {
                    backend_kind: "opendal".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await?;
    Ok(layer)
}

async fn stat(layer: &LayerHandle) -> ovstorage_plugin::Result<ovstorage_plugin::ObjectInfo> {
    layer
        .stat(
            Request::new(StatRequest {
                address: address::parse("opendal://s3-bkt/obj.txt")?,
                options: StatOptions::default(),
            }),
            None,
        )
        .await
}

fn key_bundle() -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "access_key_id".into(),
        SecretValue::Bytes(SecretBytes(b"AKIATESTFIXTURE".to_vec())),
    );
    bundle.fields.insert(
        "secret_access_key".into(),
        SecretValue::Bytes(SecretBytes(
            b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_vec(),
        )),
    );
    bundle
}

fn get(url: &str, headers: &[(&str, &str)]) -> http::Request<Buffer> {
    let mut request = http::Request::builder().method("GET").uri(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Buffer::new()).expect("request builds")
}

/// An anonymous s3-profile `stat` through the layer: no signature to go
/// stale, so every hop of every chain is followed.
#[tokio::test]
async fn an_anonymous_opendal_request_follows_every_chain() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    for case in REDIRECT_CASES {
        let run = RedirectRun::start(case, s3_answer());
        let layer = s3_layer(run.home(), SecretBundle::default())
            .await
            .unwrap_or_else(|error| panic!("{}: add: {error:?}", case.name));
        run.forget_requests();
        let info = stat(&layer)
            .await
            .unwrap_or_else(|error| panic!("{}: the chain is followed: {error:?}", case.name));
        assert_eq!(info.size, Some(EMPTY_S3_LIST.len() as u64), "{}", case.name);
        run.assert_followed(&Carried::default());
    }
}

/// The client OpenDAL sends through, with credentials that do not depend on
/// the path: every chain is followed and they stay on the endpoint's origin.
#[tokio::test]
async fn the_opendal_client_follows_every_chain_and_keeps_credentials_on_their_origin() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());
    let client = ovstorage_plugin_opendal::__test_only_http_client(None).expect("client builds");

    const CREDENTIALS: [(&str, &str); 3] = [
        ("authorization", "Basic ZGF2LXVzZXI6aHVudGVyMg=="),
        ("cookie", "session=abc"),
        ("x-custom-credential", "k1"),
    ];
    for case in REDIRECT_CASES {
        for credentials in [&CREDENTIALS[..0], &CREDENTIALS[..1], &CREDENTIALS[..]] {
            let run = RedirectRun::start(case, s3_answer());
            let mut headers = credentials.to_vec();
            headers.push(("range", "bytes=0-3"));
            let response = client
                .fetch(get(&format!("{}/dav/object.bin", run.home()), &headers))
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{}, {credentials:?}: the chain is followed: {error:?}",
                        case.name
                    )
                });
            assert_eq!(response.status(), 200, "{}", case.name);
            let credentials: Vec<_> = credentials
                .iter()
                .map(|(name, value)| (*name, Some(*value)))
                .collect();
            run.assert_followed(&Carried {
                credentials: &credentials,
                query: None,
                everywhere: &[("range", "bytes=0-3")],
            });
        }
    }
}

/// A signed s3-profile `stat` through the layer. A chain whose later hops
/// all go to other origins is followed, and those origins receive neither
/// the signature nor an `x-amz-*` header. A chain with a later hop on the
/// endpoint's origin would need a signature for that hop's path, which this
/// client cannot compute: the `stat` fails and that hop is never sent.
///
/// Adding a keyed connection verifies it with a signed request of its own.
/// The origin answers that one directly, so the connection is added
/// whatever the chain is, and the chain answers the `stat` and nothing
/// else.
#[tokio::test]
async fn a_signed_opendal_request_never_sends_a_stale_signature() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let pem = certificate_pem_file();
    let _trust = SslCertFileGuard::set(pem.path());

    for case in REDIRECT_CASES {
        let home = case.chain[0];
        let leaves_for_good = case.chain[1..].iter().all(|site| *site != home);
        let run = RedirectRun::start_after_setup(case, s3_answer(), s3_answer());
        let layer = s3_layer(run.home(), key_bundle())
            .await
            .unwrap_or_else(|error| panic!("{}: add: {error:?}", case.name));
        assert!(
            run.requests().iter().any(|(site, _)| *site == home),
            "{}: the connection was verified against its endpoint",
            case.name
        );
        run.begin();
        if leaves_for_good {
            let info = stat(&layer)
                .await
                .unwrap_or_else(|error| panic!("{}: the chain is followed: {error:?}", case.name));
            assert_eq!(info.size, Some(EMPTY_S3_LIST.len() as u64), "{}", case.name);
            run.assert_followed(&Carried {
                credentials: &[
                    ("authorization", None),
                    ("x-amz-date", None),
                    ("x-amz-content-sha256", None),
                ],
                ..Carried::default()
            });
            continue;
        }
        let error = stat(&layer).await.err().unwrap_or_else(|| {
            panic!(
                "{}: a hop that needs a new signature is not followed",
                case.name
            )
        });
        // The `stat` itself went out, signed, to the endpoint's origin: the
        // checks below are about that request's redirect and no other.
        let requests = run.requests();
        let signed_stat = requests.iter().any(|(site, raw)| {
            *site == home
                && raw.starts_with("HEAD ")
                && request_target(raw).is_some_and(|target| target.ends_with("/obj.txt"))
                && raw
                    .to_ascii_lowercase()
                    .contains("authorization: aws4-hmac-sha256")
        });
        assert!(
            signed_stat,
            "{}: the signed HEAD for the object reached its origin ({error:?}): {requests:?}",
            case.name
        );
        // The chain was followed up to the hop that returns to the
        // endpoint's origin: every origin on the way there received its
        // hop, unsigned (checked below), so the failure is the return hop's
        // and not an earlier one's.
        let returns_at = (1..case.chain.len())
            .find(|index| case.chain[*index] == home)
            .expect("the chain returns to the endpoint's origin");
        for index in 1..returns_at {
            // The URL the redirect named, whole: a hop to another origin is
            // sent exactly that, with nothing added to its query.
            let named = run.hop_target(index);
            assert!(
                requests.iter().any(|(site, raw)| {
                    *site == case.chain[index]
                        && raw.starts_with("HEAD ")
                        && request_target(raw) == Some(named.as_str())
                }),
                "{}: hop {index} was sent `{named}` before the return hop was refused: \
                 {requests:?}",
                case.name
            );
        }
        for (site, raw) in requests {
            let target = request_target(&raw).unwrap_or_default();
            assert!(
                site != home || !target.starts_with("/__redirect_hop/"),
                "{}: a signed request was replayed on another path of its origin: {raw}",
                case.name
            );
            if site != home {
                let lowered = raw.to_ascii_lowercase();
                assert!(
                    !lowered.contains("authorization") && !lowered.contains("x-amz-"),
                    "{}: another origin received the signature: {raw}",
                    case.name
                );
            }
        }
    }
}

/// The client itself, with a SigV4 `Authorization`: the redirect that would
/// carry it to another method, path or query comes back as the answer, and
/// a chain that returns to the exact URL it was signed for is followed with
/// it and with every header the signature covers.
#[tokio::test]
async fn a_sigv4_signature_is_sent_only_to_the_url_it_was_computed_for() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let client = ovstorage_plugin_opendal::__test_only_http_client(None).expect("client builds");
    // The signature and the headers its `SignedHeaders` lists beside `host`.
    let signed = [
        ("authorization", SIGV4),
        (
            "x-amz-content-sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        ("x-amz-date", "20260101T000000Z"),
    ];

    // The same origin, another path: not followed.
    for location in ["/bkt/moved.txt", "/bkt/obj.txt?versionId=2"] {
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("302 Found", "").with_header("Location", location)),
            Some(CannedHttpResponse::new("200 OK", "never fetched")),
        ]);
        let response = client
            .fetch(get(&format!("{}/bkt/obj.txt", origin.endpoint()), &signed))
            .await
            .expect("the redirect is the answer");
        assert_eq!(response.status(), 302, "{location}");
        assert_eq!(
            origin.hits(),
            1,
            "{location}: the stale signature is never sent"
        );
    }

    // The same URL, another method: a `303`, or a `301` or `302` answered
    // to a `POST`, would send a `GET` under a signature computed for the
    // `POST`. Not followed.
    for status in ["303 See Other", "301 Moved Permanently", "302 Found"] {
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new(status, "").with_header("Location", "/bkt/obj.txt")),
            Some(CannedHttpResponse::new("200 OK", "never fetched")),
        ]);
        let mut request = get(&format!("{}/bkt/obj.txt", origin.endpoint()), &signed);
        *request.method_mut() = http::Method::POST;
        let response = client
            .fetch(request)
            .await
            .expect("the redirect is the answer");
        assert_eq!(response.status().as_str(), &status[..3]);
        assert_eq!(
            origin.hits(),
            1,
            "{status}: a signature for POST is never sent on a GET"
        );
    }

    // Away and back to the exact URL: followed, unsigned while away.
    let away_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let away_endpoint = format!("http://{}", away_listener.local_addr().expect("addr"));
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{away_endpoint}/bounce")),
        ),
        Some(CannedHttpResponse::new("200 OK", "served")),
    ]);
    let back = format!("{}/bkt/obj.txt", origin.endpoint());
    let away = ScriptedAway::spawn(away_listener, back.clone());
    let response = client
        .fetch(get(&back, &signed))
        .await
        .expect("the chain is followed");
    assert_eq!(response.status(), 200);
    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    for raw in &requests {
        assert_eq!(request_target(raw), Some("/bkt/obj.txt"));
        // The signature verifies only beside the headers it was computed
        // over, so the return hop needs each of them back, unchanged.
        for (name, value) in signed {
            assert!(
                request_has_header(raw, name, value),
                "`{name}` is on every request to the signed URL: {raw}"
            );
        }
    }
    let bounced = away.request();
    let lowered = bounced.to_ascii_lowercase();
    assert!(
        !lowered.contains("authorization") && !lowered.contains("x-amz-"),
        "{bounced}"
    );

    // Away and back to a different path: the return is not followed.
    let away_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let away_endpoint = format!("http://{}", away_listener.local_addr().expect("addr"));
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{away_endpoint}/bounce")),
        ),
        Some(CannedHttpResponse::new("200 OK", "never fetched")),
    ]);
    let away = ScriptedAway::spawn(
        away_listener,
        format!("{}/bkt/another.txt", origin.endpoint()),
    );
    let response = client
        .fetch(get(&format!("{}/bkt/obj.txt", origin.endpoint()), &signed))
        .await
        .expect("the redirect is the answer");
    assert_eq!(response.status(), 302);
    assert_eq!(origin.hits(), 1, "the stale signature is never sent back");
    assert!(!away.request().is_empty());
}

/// A request body is the caller's data and is sent once. A redirect that
/// would have it sent again comes back as the answer, whether it points at
/// another origin or at the same one, and nothing reaches the target.
#[tokio::test]
async fn a_request_body_is_never_sent_again_on_a_redirect() {
    let _lock = SSL_ENV_LOCK.lock().await;
    let client = ovstorage_plugin_opendal::__test_only_http_client(None).expect("client builds");

    for (status, method) in [
        ("307 Temporary Redirect", "PUT"),
        ("308 Permanent Redirect", "PUT"),
        ("302 Found", "PUT"),
        ("307 Temporary Redirect", "POST"),
    ] {
        let elsewhere = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "stored"));
        for same_origin in [false, true] {
            let location = if same_origin {
                "/dav/moved.bin".to_string()
            } else {
                format!("{}/upload", elsewhere.endpoint())
            };
            let origin = ScriptedHttpServer::spawn_sequence(vec![
                Some(CannedHttpResponse::new(status, "").with_header("Location", &location)),
                Some(CannedHttpResponse::new("201 Created", "")),
            ]);
            let request = http::Request::builder()
                .method(method)
                .uri(format!("{}/dav/object.bin", origin.endpoint()))
                .header("authorization", "Basic ZGF2LXVzZXI6aHVudGVyMg==")
                .body(Buffer::from(b"the caller's bytes".to_vec()))
                .expect("request builds");
            let response = client
                .fetch(request)
                .await
                .expect("the redirect is the answer");
            assert_eq!(
                response.status().as_u16().to_string(),
                status[..3],
                "{method} {status} -> {location}"
            );
            assert_eq!(
                origin.hits(),
                1,
                "{method} {status} -> {location}: the body is sent once"
            );
        }
        assert_eq!(
            elsewhere.hits(),
            0,
            "{method} {status}: the other origin is never contacted"
        );
    }

    // A status that drops the body has nothing to send again and is
    // followed, without the credential once it leaves the origin.
    let elsewhere = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "done"));
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("303 See Other", "")
            .with_header("Location", format!("{}/done", elsewhere.endpoint())),
    );
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("{}/dav/object.bin", origin.endpoint()))
        .header("authorization", "Basic ZGF2LXVzZXI6aHVudGVyMg==")
        .body(Buffer::from(b"the caller's bytes".to_vec()))
        .expect("request builds");
    let response = client.fetch(request).await.expect("the 303 is followed");
    assert_eq!(response.status(), 200);
    let followed = elsewhere.requests();
    assert_eq!(followed.len(), 1);
    assert!(followed[0].starts_with("GET /done "), "{}", followed[0]);
    assert!(
        !followed[0].contains("the caller's bytes")
            && !followed[0].to_ascii_lowercase().contains("authorization"),
        "{}",
        followed[0]
    );
}

/// Another origin that answers its one request with a redirect to `back`.
struct ScriptedAway {
    request: std::sync::Arc<std::sync::Mutex<String>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl ScriptedAway {
    fn spawn(listener: std::net::TcpListener, back: String) -> Self {
        let request = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen = request.clone();
        let worker = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut stream, _)) = listener.accept() else {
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
            *seen.lock().expect("poisoned") = String::from_utf8_lossy(&raw).into_owned();
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: {back}\r\ncontent-length: 0\r\n\
                 connection: close\r\n\r\n"
            );
            let _ = stream.write_all(reply.as_bytes());
        });
        Self {
            request,
            worker: Some(worker),
        }
    }

    /// The request the origin received, once it has answered it.
    fn request(mut self) -> String {
        if let Some(worker) = self.worker.take() {
            worker.join().expect("the other origin answered");
        }
        self.request.lock().expect("poisoned").clone()
    }
}
