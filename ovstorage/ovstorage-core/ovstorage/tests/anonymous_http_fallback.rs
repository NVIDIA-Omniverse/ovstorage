// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The anonymous `http`/`https` fallback through a direct library host's
//! graph: a `router` over an `http` child, granted by the layer key in the
//! host's own `StackConfig`, as an embedding application composes it.
//!
//! The http plugin's own tests drive the layer alone; this pins that the
//! marked placeholder root survives aggregation by the host `Router`, whose
//! shared route table gives it the second tier, so an unrouted URL reaches the
//! layer from the top of the Stack while a configured prefix keeps the first.

mod plugin_locator;

use std::sync::Arc;

use ovstorage::ext::LayerExt;
use ovstorage::{
    ErrorCode, Extensions, LoadedLayerFactory, ReadOptions, Stack, StackConfig, StatOptions,
};
use ovstorage_plugin::address;
use ovstorage_plugin_test::{
    CannedHttpResponse, Responder, Route, ScriptedHttpServer, ScriptedResponse,
};
use ovstorage_test_log::ProcessLogs;

fn factories() -> Vec<LoadedLayerFactory> {
    vec![
        LoadedLayerFactory::Router(Arc::new(ovstorage_plugin_core::RouterFactoryImpl)),
        LoadedLayerFactory::Backend(Arc::new(
            ovstorage_plugin_http::HttpBackendLayerFactory::default(),
        )),
    ]
}

/// A router over `file` and `http`, the `http` layer carrying `grant`, and
/// one declared connection serving `configured_root`.
fn library_graph(grant: &str, configured_root: &str) -> StackConfig {
    StackConfig::from_toml_str(&format!(
        r#"
[ovstorage]
root = "router"

[ovstorage.layers.router]
kind = "router"
children = ["file", "http"]

[ovstorage.layers.file]
kind = "file"

[ovstorage.layers.http]
kind = "http"
{grant}

[[ovstorage.connections]]
backend_kind = "http"

[ovstorage.connections.config]
root_url = "{configured_root}"
default_headers = "X-Configured=yes"
"#
    ))
    .expect("the library graph parses")
}

fn origin() -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "payload").with_header("ETag", "\"e\""),
    )
}

#[tokio::test]
async fn a_granted_library_host_reads_an_unrouted_url_through_its_router() {
    let _ = ovstorage::init_auth_substrate(None);
    let configured = origin();
    let public = origin();
    let stack = ovstorage::host::build_stack(
        &library_graph(
            r#"anonymous_fallback = ["http", "https"]"#,
            &format!("{}/assets/", configured.endpoint()),
        ),
        factories(),
    )
    .await
    .expect("the granted graph builds");

    // An origin nothing configures is read anonymously from the top of the
    // Stack.
    let unrouted = address::parse(&format!("{}/scenes/a.usd", public.endpoint())).unwrap();
    let (bytes, _) = stack
        .read_bytes(unrouted.clone(), ReadOptions::default(), None)
        .await
        .expect("the fallback serves the unrouted URL");
    assert_eq!(bytes, b"payload");
    stack
        .stat(unrouted.clone(), StatOptions::default(), None)
        .await
        .expect("stat takes the same route");
    for raw in public.requests() {
        let lowered = raw.to_ascii_lowercase();
        assert!(!lowered.contains("\nauthorization:"), "{raw}");
        assert!(!lowered.contains("x-configured"), "{raw}");
    }

    // The configured prefix keeps the first tier.
    let routed = address::parse(&format!("{}/assets/a.usd", configured.endpoint())).unwrap();
    stack
        .read_bytes(routed, ReadOptions::default(), None)
        .await
        .unwrap();
    assert!(
        configured.requests()[0]
            .to_ascii_lowercase()
            .contains("x-configured: yes")
    );

    // The router answers the placeholder root for the unrouted URL, hidden
    // and with no connection.
    let root = ovstorage::Layer::root_info_for(stack.as_ref(), &unrouted, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(root.root.as_str(), "http://anonymous-fallback.invalid/");
    assert!(root.connection_id.is_none() && !root.visible);

    // Instance-metadata origins are refused from the top as well.
    let metadata = address::parse("http://169.254.169.254/latest/meta-data/").unwrap();
    let error = stack
        .read_bytes(metadata, ReadOptions::default(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
}

/// The request line each captured request opened with.
fn request_lines(server: &ScriptedHttpServer) -> Vec<String> {
    server
        .requests()
        .iter()
        .map(|raw| raw.lines().next().unwrap_or_default().to_string())
        .collect()
}

/// A reserved escape in the path reaches the origin as written. Kit's
/// extension registry sits behind CloudFront, which serves
/// `…physx-110.1.13%2Blx64.zip` and redirects the `+` spelling to another
/// distribution, so a decoded `%2B` fails every extension precache.
#[tokio::test]
async fn a_reserved_path_escape_reaches_the_origin_as_written() {
    let _ = ovstorage::init_auth_substrate(None);
    let configured = origin();
    let public = origin();
    let stack = ovstorage::host::build_stack(
        &library_graph(
            r#"anonymous_fallback = ["http", "https"]"#,
            &format!("{}/assets/", configured.endpoint()),
        ),
        factories(),
    )
    .await
    .expect("the granted graph builds");

    let file = "omni.usd.schema.physx-110.1.13%2Blx64.r.cp311.zip";
    for (server, prefix) in [(&public, "/pkg"), (&configured, "/assets")] {
        // Lowercase hex, through the Stack's own entry canonicalization and
        // through `address::parse`: both arrive as uppercase `%2B`.
        let lower = url::Url::parse(&format!(
            "{}{prefix}/{}",
            server.endpoint(),
            file.replace("%2B", "%2b")
        ))
        .unwrap();
        let parsed = address::parse(&format!("{}{prefix}/{file}", server.endpoint())).unwrap();
        assert_eq!(parsed.path(), format!("{prefix}/{file}"));
        for address in [lower, parsed] {
            stack
                .read_bytes(address.clone(), ReadOptions::default(), None)
                .await
                .expect("the escaped path is read");
            stack
                .stat(address, StatOptions::default(), None)
                .await
                .expect("and stat'ed");
        }
        let lines = request_lines(server);
        assert!(!lines.is_empty());
        for line in &lines {
            assert!(
                line.contains(&format!(" {prefix}/{file} ")),
                "the origin must receive the escape as written: {line}"
            );
        }
    }
}

/// An origin that serves different objects at `a%2Bb` and `a+b`, as S3 behind
/// CloudFront does, and records each request line. With `redirect`, the `+`
/// spelling answers a 302 there instead.
fn spelling_origin(
    redirect: Option<String>,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = lines.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = [0u8; 4096];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
            let line = request.lines().next().unwrap_or_default().to_string();
            seen.lock().unwrap().push(line.clone());
            let head = line.starts_with("HEAD ");
            let response = if line.contains(" /pkg/a%2Bb ") {
                let body = "escaped-object";
                format!(
                    "HTTP/1.1 200 OK\r\nETag: \"escaped\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    if head { "" } else { body }
                )
            } else if let Some(location) = &redirect {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                let body = "literal-object";
                format!(
                    "HTTP/1.1 200 OK\r\nETag: \"literal\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    if head { "" } else { body }
                )
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (endpoint, lines)
}

/// The two spellings are two objects at an origin that tells them apart, and
/// a read of the escaped one returns that object's bytes and validator; with
/// the `+` spelling redirecting elsewhere, the other host is never contacted.
#[tokio::test]
async fn an_escaped_read_returns_the_escaped_object_and_follows_no_other_spelling() {
    let _ = ovstorage::init_auth_substrate(None);
    let elsewhere = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "wrong-object"));
    for redirect in [None, Some(format!("{}/elsewhere", elsewhere.endpoint()))] {
        let (origin, lines) = spelling_origin(redirect.clone());
        let configured = self::origin();
        let stack = ovstorage::host::build_stack(
            &library_graph(
                r#"anonymous_fallback = ["http", "https"]"#,
                &format!("{}/assets/", configured.endpoint()),
            ),
            factories(),
        )
        .await
        .expect("the granted graph builds");
        let escaped = url::Url::parse(&format!("{origin}/pkg/a%2bb")).unwrap();
        let (bytes, _) = stack
            .read_bytes(escaped.clone(), ReadOptions::default(), None)
            .await
            .expect("the escaped object reads");
        assert_eq!(bytes, b"escaped-object", "redirect={redirect:?}");
        let info = stack
            .stat(escaped, StatOptions::default(), None)
            .await
            .expect("and stats");
        assert_eq!(
            info.etag.as_deref(),
            Some("escaped"),
            "redirect={redirect:?}"
        );
        assert!(
            lines
                .lock()
                .unwrap()
                .iter()
                .all(|line| line.contains(" /pkg/a%2Bb ")),
            "only the escaped spelling is requested: {:?}",
            lines.lock().unwrap()
        );
    }
    assert!(
        elsewhere.requests().is_empty(),
        "the redirect target is never reached"
    );
}

#[tokio::test]
async fn an_ungranted_library_host_still_answers_no_route() {
    let _ = ovstorage::init_auth_substrate(None);
    let configured = origin();
    let public = origin();
    let stack = ovstorage::host::build_stack(
        &library_graph("", &format!("{}/assets/", configured.endpoint())),
        factories(),
    )
    .await
    .expect("the ungranted graph builds");
    let unrouted = address::parse(&format!("{}/scenes/a.usd", public.endpoint())).unwrap();
    let error = stack
        .read_bytes(unrouted, ReadOptions::default(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(public.hits(), 0);
}

const S3_TARGET_PREFIX: &str = concat!(
    "/scenes/a.usd?X-Amz-Algorithm=AWS4-HMAC-SHA256",
    "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261201%2Fus-west-2%2Fs3%2Faws4_request",
    "&X-Amz-Date=20261201T120000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=",
);
const GCS_TARGET_PREFIX: &str = concat!(
    "/bucket/scenes/a.usd?X-Goog-Algorithm=GOOG4-HMAC-SHA256",
    "&X-Goog-Credential=GOOG1EXAMPLE%2F20261201%2Fauto%2Fstorage%2Fgoog4_request",
    "&X-Goog-Date=20261201T120000Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-Signature=",
);
const SAS_TARGET_PREFIX: &str =
    "/container/scenes/a.usd?sv=2023-11-03&sr=b&sp=r&se=2026-12-01T12%3A15%3A00Z&sig=";
const S3_SIGNATURE: &str = "7dc94c868c75b3139bfeb7055a651948230d00a03a4d3581c450ce75bf2654b4";
const GCS_SIGNATURE: &str = "4366398a435f1b43167d782acc769b44848aa3bc55991968da44ebdcbf21158a";
const SAS_SIGNATURE: &str = "ELV4CrrgNKHX1NrBhE8RT%2BJYqV1x1S%2F0FTW5a0JxBaI%3D";
const SIGNED_BODY: &[u8] = b"signed object bytes";

fn signed_origin(targets: &[&str], refuses_head: bool) -> Responder {
    let etag = ("etag".into(), "\"scene-v1\"".into());
    let mut routes = Vec::new();
    for target in targets {
        let range = ScriptedResponse {
            status: 206,
            headers: vec![
                etag.clone(),
                (
                    "content-range".into(),
                    format!("bytes 0-0/{}", SIGNED_BODY.len()),
                ),
            ],
            body: SIGNED_BODY[..1].to_vec(),
        };
        routes.push(Route::new("GET", target, range).requiring_header("range", "bytes=0-0"));
        let mut full = ScriptedResponse::ok(SIGNED_BODY);
        full.headers.push(etag.clone());
        routes.push(Route::new("GET", target, full));
        if !refuses_head {
            routes.push(Route::new(
                "HEAD",
                target,
                ScriptedResponse {
                    status: 200,
                    headers: vec![
                        etag.clone(),
                        ("content-length".into(), SIGNED_BODY.len().to_string()),
                    ],
                    body: vec![],
                },
            ));
        }
    }
    if refuses_head {
        routes.push(Route::new(
            "HEAD",
            "/",
            ScriptedResponse {
                status: 403,
                headers: vec![],
                body: vec![],
            },
        ));
    }
    Responder::start(routes).unwrap()
}

fn assert_no_logged_signatures(logs: &ProcessLogs, responder: &Responder, signatures: &[&str]) {
    let origin = format!("http://{}", responder.addr());
    let events = logs.events();
    assert!(
        events
            .iter()
            .any(|event| event.target() == "ovstorage.fallback"
                && event.field_text("root") == Some(origin.as_str())),
        "expected to capture fallback activity for {origin}"
    );
    for signature in signatures {
        // The prefix before a SAS escape identifies both the wire and decoded signature.
        let marker = signature.split('%').next().unwrap();
        for event in &events {
            assert!(
                !event.rendered().contains(marker),
                "signature in log: {event}"
            );
        }
    }
}

#[tokio::test]
async fn signed_urls_stat_and_read_through_the_library_graph() {
    let _ = ovstorage::init_auth_substrate(None);
    let logs = ProcessLogs::start();
    let configured = origin();
    let config = library_graph(
        r#"anonymous_fallback = ["http", "https"]"#,
        &format!("{}/assets/", configured.endpoint()),
    );
    let stack = ovstorage::host::build_stack(&config, factories())
        .await
        .unwrap();
    assert_signed_urls_stat_and_read(&stack, &logs).await;
}

async fn assert_signed_urls_stat_and_read(stack: &Stack, logs: &ProcessLogs) {
    for (prefix, signature, refuses_head) in [
        (S3_TARGET_PREFIX, S3_SIGNATURE, true),
        (GCS_TARGET_PREFIX, GCS_SIGNATURE, true),
        (SAS_TARGET_PREFIX, SAS_SIGNATURE, false),
    ] {
        let target = format!("{prefix}{signature}");
        let responder = signed_origin(&[&target], refuses_head);
        let address = address::parse(&format!("http://{}{target}", responder.addr())).unwrap();
        let info = stack
            .stat(address.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(info.size, Some(SIGNED_BODY.len() as u64));
        assert_eq!(info.etag.as_deref(), Some("scene-v1"));
        let (bytes, _) = stack
            .read_bytes(address, ReadOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(bytes, SIGNED_BODY);

        let captures = responder.captures();
        for request in &captures {
            assert_eq!(request.path, target);
        }
        let methods: Vec<_> = captures
            .iter()
            .map(|request| (request.method.as_str(), request.header("range")))
            .collect();
        if refuses_head {
            assert_eq!(
                methods,
                [("HEAD", None), ("GET", Some("bytes=0-0")), ("GET", None)]
            );
        } else {
            assert_eq!(methods, [("HEAD", None), ("GET", None)]);
        }
        assert_no_logged_signatures(logs, &responder, &[signature]);
    }
}

#[tokio::test]
async fn a_byte_cache_keys_a_signed_url_on_its_full_url() {
    let _ = ovstorage::init_auth_substrate(None);
    let logs = ProcessLogs::start();
    let configured = origin();
    let mut config = library_graph(
        r#"anonymous_fallback = ["http", "https"]"#,
        &format!("{}/assets/", configured.endpoint()),
    );
    let cache_root = tempfile::tempdir().unwrap();
    let mut cache = ovstorage::host::wrapper_layer("byte_cache", "router");
    cache.config.insert(
        "cache_root".into(),
        cache_root.path().to_str().unwrap().into(),
    );
    config.layers.insert("byte_cache".into(), cache);
    config.root = Some("byte_cache".into());
    let mut factories = factories();
    factories.push(LoadedLayerFactory::Wrapper(Arc::new(
        ovstorage_plugin_cache::ByteCacheWrapperFactory::default(),
    )));
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .unwrap();
    assert_signed_cache_keys(&stack, &logs, false).await;
}

async fn assert_signed_cache_keys(stack: &Stack, logs: &ProcessLogs, metadata_cached: bool) {
    let renewed_signature = "rdUoI1GXSL2Pav4g51jC%2BIW3fB%2F9l0v72ZTmOF2L6HE%3D";
    let a = format!("{SAS_TARGET_PREFIX}{SAS_SIGNATURE}");
    let b = format!("{SAS_TARGET_PREFIX}{renewed_signature}");
    let responder = signed_origin(&[&a, &b], false);
    for (target, expected_full_gets) in [(&a, 1), (&a, 0), (&b, 1)] {
        let before = responder.captures().len();
        let address = address::parse(&format!("http://{}{target}", responder.addr())).unwrap();
        let info = stack
            .stat(address.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(info.etag.as_deref(), Some("scene-v1"));
        assert_eq!(info.size, Some(SIGNED_BODY.len() as u64));
        let stats = responder.captures();
        let expected_heads = usize::from(!metadata_cached || expected_full_gets != 0);
        assert_eq!(stats.len() - before, expected_heads);
        for request in &stats[before..] {
            assert_eq!(request.method, "HEAD");
            assert_eq!(&request.path, target);
        }
        let (bytes, _) = stack
            .read_bytes(address, ReadOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(bytes, SIGNED_BODY);

        let captures = responder.captures();
        let requests = &captures[stats.len()..];
        for request in requests {
            assert_eq!(&request.path, target);
            assert_eq!(request.header("range"), None);
        }
        let full_gets = requests
            .iter()
            .filter(|request| request.method == "GET")
            .count();
        assert_eq!(full_gets, expected_full_gets);
        if metadata_cached {
            assert_eq!(requests.len(), expected_full_gets);
        } else if expected_full_gets == 0 {
            assert!(!requests.is_empty(), "a byte cache hit still validates");
            assert!(requests.iter().all(|request| request.method == "HEAD"));
        }
    }
    assert_no_logged_signatures(logs, &responder, &[SAS_SIGNATURE, renewed_signature]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_urls_stat_and_read_through_kits_default_stack() {
    ovstorage::init_auth_substrate(None).unwrap();
    let mut factories = factories();
    factories.extend([
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_core::AliasWrapperFactory::default(),
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_http::RedirectFollowerWrapperFactory,
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_cache::ByteCacheWrapperFactory::default(),
        )),
        LoadedLayerFactory::Wrapper(Arc::new(
            ovstorage_plugin_cache::MetadataCacheWrapperFactory::default(),
        )),
    ]);
    for stem in [
        "ovstorage_plugin_s3",
        "ovstorage_plugin_services_client",
        "ovstorage_plugin_nucleus",
    ] {
        let Some(path) = plugin_locator::plugin_so(stem) else {
            eprintln!("skipping Kit default stack: {stem} is not staged");
            return;
        };
        // SAFETY: the locator returns a workspace-built first-party plugin.
        factories.extend(unsafe { ovstorage::load_layer_plugin(path, false) }.unwrap());
    }

    let cache_root = tempfile::tempdir().unwrap();
    let mut config =
        StackConfig::from_toml_str(include_str!("support/kit-default-stack.toml")).unwrap();
    config.layers.get_mut("cache").unwrap().config.insert(
        "cache_root".into(),
        cache_root.path().to_str().unwrap().into(),
    );
    let logs = ProcessLogs::start();
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .unwrap();
    assert_signed_urls_stat_and_read(&stack, &logs).await;
    assert_signed_cache_keys(&stack, &logs, true).await;
}

#[tokio::test]
async fn lengthless_head_does_not_match_cached_empty_object_after_same_second_growth() {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_server = Arc::clone(&seen);
    std::thread::spawn(move || {
        // Sequence:
        // 0: HEAD /obj -> Content-Length: 0, Last-Modified T
        // 1: GET  /obj -> Content-Length: 0, Last-Modified T, body ""
        // 2: HEAD /obj -> Content-Length: 0, Last-Modified T (cache hit on empty)
        // 3: HEAD /obj -> NO Content-Length, Last-Modified T (object grew in same second)
        // 4: GET  /obj -> Content-Length: 5, Last-Modified T, body "grown"
        let mtime = "Wed, 21 Oct 2015 07:28:00 GMT";
        for (idx, stream) in listener.incoming().take(5).enumerate() {
            let mut stream = stream.unwrap();
            let mut buffer = [0u8; 4096];
            let n = stream.read(&mut buffer).unwrap_or(0);
            let line = String::from_utf8_lossy(&buffer[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            seen_server.lock().unwrap().push(line);
            let reply = match idx {
                0..=2 => format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nLast-Modified: {mtime}\r\nConnection: close\r\n\r\n"
                ),
                3 => format!(
                    "HTTP/1.1 200 OK\r\nLast-Modified: {mtime}\r\nConnection: close\r\n\r\n"
                ),
                4 => format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nLast-Modified: {mtime}\r\nConnection: close\r\n\r\ngrown"
                ),
                _ => unreachable!(),
            };
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    let cache_root = tempfile::tempdir().unwrap();
    let config = StackConfig::from_toml_str(&format!(
        r#"
[ovstorage]
root = "byte_cache"

[ovstorage.layers.byte_cache]
kind = "byte_cache"
inner = "http"
cache_root = "{}"

[ovstorage.layers.http]
kind = "http"

[[ovstorage.connections]]
backend_kind = "http"

[ovstorage.connections.config]
root_url = "{endpoint}/"
"#,
        cache_root.path().to_str().unwrap().escape_default()
    ))
    .unwrap();
    let mut factories = factories();
    factories.push(LoadedLayerFactory::Wrapper(Arc::new(
        ovstorage_plugin_cache::ByteCacheWrapperFactory::default(),
    )));
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .unwrap();
    let address = address::parse(&format!("{endpoint}/obj")).unwrap();

    let (first, _) = stack
        .read_bytes(address.clone(), ReadOptions::default(), None)
        .await
        .unwrap();
    assert!(first.is_empty());

    let (cached_empty, _) = stack
        .read_bytes(address.clone(), ReadOptions::default(), None)
        .await
        .unwrap();
    assert!(cached_empty.is_empty());
    assert_eq!(
        seen.lock().unwrap().len(),
        3,
        "explicit Content-Length: 0 hits the cached empty object without a second GET"
    );

    let (grown, info) = stack
        .read_bytes(address, ReadOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(grown.as_slice(), b"grown");
    assert_eq!(info.size, Some(5));
    assert_eq!(
        seen.lock().unwrap().len(),
        5,
        "lengthless HEAD must not fabricate size 0 or hit the cached empty object"
    );
}
