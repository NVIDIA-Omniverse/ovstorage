// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage_plugin::content_cache::reqwest::parallel::{MAX_IN_FLIGHT_KEY, PART_BYTES_KEY};
use ovstorage_plugin::{
    BackendFactory, BackendId, CancellationToken, ConfigValue, ConnectionRequest, ErrorCode,
    LayerConfig, LayerConnectionRequest, ReadOptions, ReadResult, ReadStream, Request,
    ResolvedTarget, SecretBundle, SecretBytes, SecretValue, address,
};
use ovstorage_plugin_gcs::{
    __test_only_backend, __test_only_parse_config, GcsBackend, GcsLayerFactory,
};
use ovstorage_plugin_test::{
    CannedHttpResponse, GcsMedia, HANG_GUARD, RangeFault, RangeOrigin, RangeOriginConfig,
    Responder, ResponseGate, Route, ScriptedForwardProxy, ScriptedHttpServer, ScriptedResponse,
    request_has_header, request_target,
};
use tokio::time::{sleep, timeout};

const OBJECT: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PART: usize = 8;
const LIMIT: usize = 2;

fn metadata(size: usize) -> String {
    serde_json::json!({"size": size.to_string(), "etag": "metadata-etag", "generation": "42"})
        .to_string()
}

fn origin_config(object: &[u8]) -> RangeOriginConfig {
    RangeOriginConfig {
        object: Arc::new(object.to_vec()),
        etag: Some("media-etag".into()),
        metadata_route: Some(("alt=media".into(), metadata(object.len()))),
        ..Default::default()
    }
}

fn connection(bucket: &str, endpoint: &str, limit: usize) -> ConnectionRequest {
    let token = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"{"access_token":"test-token","token_type":"Bearer","expires_in":3600}"#,
    ));
    connection_with_issuer(bucket, endpoint, limit, token.endpoint())
}

fn connection_with_issuer(
    bucket: &str,
    endpoint: &str,
    limit: usize,
    issuer: &str,
) -> ConnectionRequest {
    let credentials = serde_json::json!({
        "type": "authorized_user",
        "client_id": "test-client",
        "client_secret": "test-secret",
        "refresh_token": "test-refresh",
        "token_uri": format!("{}/token", issuer.trim_end_matches('/')),
    });
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "service_account_key".into(),
        SecretValue::Bytes(SecretBytes(credentials.to_string().into_bytes())),
    );
    ConnectionRequest {
        backend_kind: "gcs".into(),
        config: HashMap::from([
            ("bucket".into(), ConfigValue::String(bucket.into())),
            ("endpoint".into(), ConfigValue::String(endpoint.into())),
            (PART_BYTES_KEY.into(), ConfigValue::Int(PART as i64)),
            (MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(limit as i64)),
        ]),
        credentials: bundle,
        persist: false,
        display_name: None,
    }
}

fn backend(endpoint: &str, limit: usize) -> ovstorage_plugin::Result<GcsBackend> {
    let request = connection("assets", endpoint, limit);
    __test_only_backend(
        __test_only_parse_config(&request.config)?,
        request.credentials,
    )
}

async fn open(
    backend: &GcsBackend,
    cancel: Option<CancellationToken>,
) -> ovstorage_plugin::Result<ReadStream> {
    open_object(backend, "model.usd", cancel).await
}

async fn open_object(
    backend: &GcsBackend,
    object: &str,
    cancel: Option<CancellationToken>,
) -> ovstorage_plugin::Result<ReadStream> {
    let target = ResolvedTarget {
        backend_id: BackendId("gcs:gs://assets/".into()),
        resolved_address: address::parse(&format!("gs://assets/{object}"))?,
    };
    let options = ReadOptions {
        if_match: Some("42".into()),
        ..Default::default()
    };
    let ReadResult::Stream { stream, .. } = backend.read(target, options, cancel).await? else {
        panic!("expected a streaming bearer download");
    };
    Ok(stream)
}

async fn collect(mut stream: ReadStream) -> ovstorage_plugin::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
    }
    Ok(body)
}

async fn read(endpoint: &str, limit: usize) -> ovstorage_plugin::Result<Vec<u8>> {
    let backend = backend(endpoint, limit)?;
    collect(open(&backend, None).await?).await
}

#[test]
fn descriptor_declares_parallel_read_settings() {
    let fields = GcsLayerFactory::default().descriptor().config_schema;
    for key in [PART_BYTES_KEY, MAX_IN_FLIGHT_KEY] {
        assert!(fields.iter().any(|field| field.key == key), "missing {key}");
    }
}

#[tokio::test]
async fn bearer_parts_overlap_within_the_limit_and_preserve_both_preconditions() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    assert_eq!(read(origin.endpoint(), LIMIT).await.unwrap(), OBJECT);
    let peak = origin.max_in_flight_ranged();
    assert!((2..=LIMIT).contains(&peak), "peak ranged requests: {peak}");

    let requests = origin.requests();
    assert!(requests[0].target.contains("fields="));
    assert_eq!(requests[1].range, None);
    let mut ranges = Vec::new();
    for request in &requests[1..] {
        let url = reqwest::Url::parse(origin.endpoint())
            .unwrap()
            .join(&request.target)
            .unwrap();
        assert_eq!(url.path(), "/storage/v1/b/assets/o/model.usd");
        let query: HashMap<_, _> = url.query_pairs().collect();
        for (key, expected) in [
            ("alt", "media"),
            ("generation", "42"),
            ("ifGenerationMatch", "42"),
        ] {
            assert_eq!(query[key], expected);
        }
        assert_eq!(request.header("authorization"), Some("Bearer test-token"));
        // The generation selector names immutable bytes. The media ETag is
        // repeated by each part but never sent as If-Match.
        assert_eq!(request.header("if-match"), None);
        if let Some(range) = request.range {
            ranges.push(range);
        }
    }
    ranges.sort_unstable();
    assert_eq!(
        ranges,
        [
            (8, Some(15)),
            (16, Some(23)),
            (24, Some(31)),
            (32, Some(35))
        ]
    );
}

#[tokio::test]
async fn generation_pinned_media_parts_send_no_if_match_with_or_without_a_cache() {
    const MEDIA_ETAG: &str = "CK3w6N+tpuACEAE=";
    let object = "abcdefghijklmnopqrstuvwx";
    let cache = ScriptedForwardProxy::spawn_refusing();
    for cache_url in [None, Some(cache.endpoint())] {
        let part = |body, range| {
            CannedHttpResponse::new("206 Partial Content", body)
                .with_header("ETag", MEDIA_ETAG)
                .with_header("Content-Range", range)
        };
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::json("200 OK", r#"{"items":[]}"#)),
            Some(CannedHttpResponse::json("200 OK", metadata(object.len()))),
            Some(
                CannedHttpResponse::new("200 OK", object)
                    .with_header("ETag", MEDIA_ETAG)
                    .truncate_body_after(PART),
            ),
            Some(part("ijklmnop", "bytes 8-15/24")),
            Some(part("qrstuvwx", "bytes 16-23/24")),
        ]);
        let layer = GcsLayerFactory::default()
            .create_backend("gcs", &LayerConfig::new(), None)
            .await
            .unwrap();
        let mut connection = connection("assets", origin.endpoint(), 1);
        if let Some(url) = cache_url {
            connection.config.insert(
                ovstorage_plugin::content_cache::URL_KEY.into(),
                ConfigValue::String(url.into()),
            );
        }
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "gcs".into(),
                    connection,
                }),
                None,
            )
            .await
            .unwrap();
        let address = address::parse("gs://assets/model.usd").unwrap();
        let (bytes, _) = layer
            .read_bytes(address, ReadOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(bytes, object.as_bytes());
        let requests = origin.requests();
        assert_eq!(requests.len(), 5);
        for (request, range) in requests[3..].iter().zip(["bytes=8-15", "bytes=16-23"]) {
            assert_eq!(
                request_target(request),
                Some("/storage/v1/b/assets/o/model.usd?alt=media&generation=42")
            );
            assert!(request_has_header(request, "Range", range));
            assert!(
                !request.to_ascii_lowercase().contains("if-match"),
                "{request}"
            );
        }
    }
}

/// A GCS media endpoint that compares `If-Match` with its bare ETag verbatim,
/// as the live JSON API does, serving generation 42 of `OBJECT`.
///
/// Its full-object body stops after the first part, so only parts can finish
/// a read. Otherwise a probe slower than its head start, as on a loaded host,
/// lets the original finish the read on one stream.
async fn gcs_media_origin(faults: Vec<RangeFault>) -> RangeOrigin {
    RangeOrigin::spawn(RangeOriginConfig {
        etag: None,
        gcs_media: Some(GcsMedia { generation: 42 }),
        stall_full_body_after: Some(PART),
        faults,
        ..origin_config(OBJECT)
    })
    .await
}

/// Read without a caller precondition, as the live read-back of a fresh write does.
async fn read_unpinned(endpoint: &str) -> ovstorage_plugin::Result<Vec<u8>> {
    let backend = backend(endpoint, LIMIT)?;
    let target = ResolvedTarget {
        backend_id: BackendId("gcs:gs://assets/".into()),
        resolved_address: address::parse("gs://assets/model.usd")?,
    };
    let ReadResult::Stream { stream, .. } =
        backend.read(target, ReadOptions::default(), None).await?
    else {
        panic!("expected a streaming bearer download");
    };
    collect(stream).await
}

// The cloud-live `write_stream` read-back failed with `ObjectModified` (HTTP
// 412) here: each part sent the bare JSON API ETag quoted as `If-Match`.
#[tokio::test]
async fn a_fresh_unpinned_read_back_splits_under_gcs_media_preconditions() {
    let origin = gcs_media_origin(vec![]).await;
    assert_eq!(read_unpinned(origin.endpoint()).await.unwrap(), OBJECT);
    assert_eq!(origin.ranged_request_count(), 4);
    let requests = origin.requests();
    for request in requests.iter().filter(|request| request.range.is_some()) {
        assert!(request.target.contains("generation=42"), "{request:?}");
        assert_eq!(request.header("if-match"), None);
    }
}

#[tokio::test]
async fn a_metadata_update_during_a_split_read_keeps_the_read() {
    // The ETag changes with the metageneration. The generation, and the bytes
    // it names, do not.
    for fault in [
        RangeFault::UpdateMetadataOnPart(1),
        RangeFault::UpdateMetadataOnPart(3),
    ] {
        let origin = gcs_media_origin(vec![fault]).await;
        assert_eq!(read_unpinned(origin.endpoint()).await.unwrap(), OBJECT);
        assert_eq!(origin.ranged_request_count(), 4, "{fault:?}");
    }
}

#[tokio::test]
async fn a_replaced_generation_during_a_split_read_is_object_modified() {
    for fault in [
        RangeFault::ReplaceObjectOnPart(1),
        RangeFault::ReplaceObjectOnPart(3),
    ] {
        let origin = gcs_media_origin(vec![fault]).await;
        let error = read_unpinned(origin.endpoint()).await.unwrap_err();
        assert_eq!(
            error.code(),
            ErrorCode::ObjectModified,
            "{fault:?}: {error}"
        );
    }
    // With the caller's own generation precondition as well.
    let origin = gcs_media_origin(vec![RangeFault::ReplaceObjectOnPart(2)]).await;
    let error = read(origin.endpoint(), LIMIT).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::ObjectModified, "{error}");
}

#[tokio::test]
async fn bearer_reads_keep_the_original_media_response_when_part_headers_select_the_bytes() {
    for vary in ["Range", "If-Unmodified-Since"] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            etag: None,
            last_modified: Some((
                "Sun, 06 Nov 1994 08:47:00 GMT".into(),
                "Sun, 06 Nov 1994 08:49:00 GMT".into(),
            )),
            extra_headers: vec![("Vary".into(), vary.into())],
            faults: vec![RangeFault::CorruptPart(1)],
            ..origin_config(OBJECT)
        })
        .await;
        assert_eq!(read(origin.endpoint(), LIMIT).await.unwrap(), OBJECT);
        assert_eq!(origin.ranged_request_count(), 0, "Vary: {vary}");
        assert_eq!(origin.requests().len(), 2);
    }
}

#[tokio::test]
async fn a_part_that_detours_back_to_the_media_url_carries_the_bearer_again() {
    let object = &OBJECT[..3 * PART];
    let bearer = Some("Bearer test-token");
    // Whether each media GET goes straight to `/media` or through another
    // origin first. The hop to the other origin carries no bearer, and the
    // hop back to the origin the chain started on carries it again, so every
    // route reaches `/media` with the bearer the first response was read
    // with, and every part can serve the read.
    for detours in [[true, false, false], [false, true, true]] {
        let endpoint = Responder::start(vec![]).unwrap();
        let redirect = |location| ScriptedResponse {
            status: 307,
            headers: vec![("Location".into(), location)],
            body: Vec::new(),
        };
        let direct = redirect(format!("{}media", endpoint.base_url()));
        let bounce = Responder::start(vec![Route::new("GET", "/", direct.clone())]).unwrap();
        let detour = redirect(bounce.base_url());
        let mut targets = vec![ScriptedResponse::ok(metadata(object.len()).as_bytes())];
        targets.extend(detours.iter().map(|&detours| {
            if detours {
                detour.clone()
            } else {
                direct.clone()
            }
        }));
        let etag = ("ETag".into(), "\"media-etag\"".into());
        let part = |start: usize| ScriptedResponse {
            status: 206,
            headers: vec![
                etag.clone(),
                (
                    "Content-Range".into(),
                    format!("bytes {start}-{}/{}", start + PART - 1, object.len()),
                ),
            ],
            body: object[start..start + PART].to_vec(),
        };
        // Only the parts can supply the rest of the object.
        let media = vec![
            ScriptedResponse {
                headers: vec![
                    etag.clone(),
                    ("Content-Length".into(), object.len().to_string()),
                ],
                ..ScriptedResponse::ok(&object[..PART])
            },
            part(PART),
            part(2 * PART),
        ];
        endpoint.set_routes(vec![
            Route::sequence("GET", "/storage/v1/b/assets/o/model.usd", targets),
            Route::sequence("GET", "/media", media),
        ]);

        let backend = backend(&endpoint.base_url(), 1).unwrap();
        assert_eq!(
            collect(open(&backend, None).await.unwrap()).await.unwrap(),
            object,
            "{detours:?}"
        );
        let captures = endpoint.captures();
        let actual: Vec<_> = captures
            .iter()
            .filter(|request| request.path == "/media")
            .map(|request| request.header("authorization"))
            .collect();
        assert_eq!(actual, [bearer; 3], "{detours:?}");
        let bounced: Vec<_> = bounce
            .captures()
            .iter()
            .map(|request| request.header("authorization").map(str::to_owned))
            .collect();
        assert_eq!(
            bounced,
            vec![None; detours.iter().filter(|&&detours| detours).count()],
            "{detours:?}"
        );
    }
}

// The initial GET supplies only the prefix. Both views have the same date
// validator and length, so a successful read must get the suffix from parts.
fn dated_media(object: &[u8], start: usize) -> ScriptedResponse {
    let mut headers = vec![
        (
            "Last-Modified".into(),
            "Sun, 06 Nov 1994 08:47:00 GMT".into(),
        ),
        ("Date".into(), "Sun, 06 Nov 1994 08:49:00 GMT".into()),
    ];
    let end = start + PART;
    let status = if start == 0 {
        headers.push(("Content-Length".into(), object.len().to_string()));
        200
    } else {
        headers.push((
            "Content-Range".into(),
            format!("bytes {start}-{}/{}", end - 1, object.len()),
        ));
        206
    };
    ScriptedResponse {
        status,
        headers,
        body: object[start..end].to_vec(),
    }
}

#[tokio::test]
async fn a_same_authority_hop_never_restores_a_stripped_media_bearer() {
    let public = &OBJECT[..3 * PART];
    let private = [b'!'; 3 * PART];
    let destination = Responder::start(vec![
        Route::new(
            "GET",
            "/relay",
            ScriptedResponse {
                status: 307,
                headers: vec![("Location".into(), "/media".into())],
                body: Vec::new(),
            },
        ),
        Route::new("GET", "/media", dated_media(&private, 0))
            .requiring_header("Authorization", "Bearer test-token"),
        Route::new("GET", "/media", dated_media(public, PART))
            .requiring_header("Range", "bytes=8-15"),
        Route::new("GET", "/media", dated_media(public, 2 * PART))
            .requiring_header("Range", "bytes=16-23"),
        Route::new("GET", "/media", dated_media(public, 0)),
    ])
    .unwrap();
    let endpoint = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", metadata(public.len()))),
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", format!("{}relay", destination.base_url())),
        ),
    ]);
    assert_eq!(read(endpoint.endpoint(), 1).await.unwrap(), public);
    assert!(endpoint.requests().iter().all(|r| request_has_header(
        r,
        "Authorization",
        "Bearer test-token"
    )));
    let captured = destination.captures();
    for path in ["/relay", "/media"] {
        let requests: Vec<_> = captured.iter().filter(|r| r.path == path).collect();
        assert_eq!(
            requests
                .iter()
                .map(|r| r.header("range"))
                .collect::<Vec<_>>(),
            [None, Some("bytes=8-15"), Some("bytes=16-23")]
        );
        assert!(requests.iter().all(|r| r.header("authorization").is_none()));
    }
}

#[tokio::test]
async fn a_refreshed_bearer_cannot_supply_another_principals_committed_part() {
    const MEDIA: &str = "/storage/v1/b/assets/o/model.usd?alt=media";
    let first = &OBJECT[..3 * PART];
    let second = [b'!'; 3 * PART];
    let token_route = |token: &str| {
        let body =
            serde_json::json!({"access_token": token, "token_type": "Bearer", "expires_in": 1});
        Route::new(
            "POST",
            "/token",
            ScriptedResponse::ok(body.to_string().as_bytes()),
        )
    };
    for (managed, pinned, tagged) in [
        (false, true, false),
        (false, true, true),
        (true, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let media = |body: &[u8], start| {
            let mut response = dated_media(body, start);
            if tagged {
                response.headers.push(("ETag".into(), "media-etag".into()));
                response
                    .headers
                    .push(("x-goog-generation".into(), "42".into()));
            }
            response
        };
        let metadata = if pinned {
            metadata(first.len())
        } else {
            serde_json::json!({"size": first.len().to_string()}).to_string()
        };
        let allow_refresh = managed && pinned && tagged;
        let issuer = Responder::start(vec![token_route("first")]).unwrap();
        let endpoint = Responder::start(vec![
            Route::new(
                "GET",
                MEDIA,
                media(if allow_refresh { first } else { &second }, 2 * PART),
            )
            .requiring_header("Authorization", "Bearer second"),
            Route::sequence("GET", MEDIA, vec![media(first, 0), media(first, PART)])
                .requiring_header("Authorization", "Bearer first"),
            Route::new(
                "GET",
                "/storage/v1/b/assets/o/model.usd",
                ScriptedResponse::ok(metadata.as_bytes()),
            ),
        ])
        .unwrap();
        let host = "storage.googleapis.com";
        let url = if managed {
            format!("https://{host}")
        } else {
            endpoint.base_url()
        };
        let request = connection_with_issuer("assets", &url, 1, &issuer.base_url());
        let mut backend = __test_only_backend(
            __test_only_parse_config(&request.config).unwrap(),
            request.credentials,
        )
        .unwrap();
        let _tls = managed.then(|| {
            use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};

            let local_addr = |url: &str| {
                reqwest::Url::parse(url)
                    .unwrap()
                    .socket_addrs(|| None)
                    .unwrap()[0]
            };
            let tls = TlsTestServer::relay_to(local_addr(&endpoint.base_url()));
            let certificate = std::fs::read(certificate_pem_file().path()).unwrap();
            let client = reqwest::Client::builder()
                .no_proxy()
                .http1_only()
                .redirect(reqwest::redirect::Policy::none())
                .resolve(host, local_addr(tls.endpoint()))
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_pem(&certificate).unwrap())
                .danger_accept_invalid_hostnames(true)
                .build()
                .unwrap();
            ovstorage_plugin_gcs::__test_only_set_storage_client(&mut backend, client);
            tls
        });
        let mut stream = open(&backend, None).await.unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap().as_ref(),
            &first[..PART]
        );
        // The one-slot window can finish its probe while the consumer is parked.
        timeout(HANG_GUARD, async {
            while !endpoint
                .captures()
                .iter()
                .any(|r| r.header("range") == Some("bytes=8-15"))
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        issuer.set_routes(vec![token_route("second")]);
        // The token cache gives a short-lived grant one second before refresh.
        sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            stream.next().await.unwrap().unwrap().as_ref(),
            &first[PART..2 * PART]
        );
        if allow_refresh {
            assert_eq!(
                stream.next().await.unwrap().unwrap().as_ref(),
                &first[2 * PART..]
            );
        } else {
            // A refreshed token says nothing about the object, so the read
            // fails as retryable: a retry starts under the new token.
            assert_eq!(
                stream.next().await.unwrap().unwrap_err().code(),
                ErrorCode::Transient
            );
        }
        assert!(stream.next().await.is_none());
        let captured = endpoint.captures();
        let media: Vec<_> = captured
            .iter()
            .filter(|r| r.path.starts_with(MEDIA))
            .collect();
        assert_eq!(
            media
                .iter()
                .map(|r| r.header("authorization"))
                .collect::<Vec<_>>(),
            [
                Some("Bearer first"),
                Some("Bearer first"),
                Some("Bearer second")
            ]
        );
        assert_eq!(media[2].header("range"), Some("bytes=16-23"));
        for request in &media[1..] {
            // Only an unpinned read has the ETag as its sole guard.
            assert_eq!(
                request.header("if-match"),
                (tagged && !pinned).then_some("media-etag")
            );
            assert_eq!(request.path.contains("&generation=42"), pinned);
        }
    }
}

#[tokio::test]
async fn redirected_media_parts_send_no_referer() {
    // The chains differ in the hop before `/media`. No hop carries a Referer,
    // so a part that reaches the same media URL another way sends the same
    // request.
    for change_relay in [false, true] {
        let endpoint = Responder::start(vec![]).unwrap();
        let object = &OBJECT[..3 * PART];
        let redirect = |location: &str| ScriptedResponse {
            status: 307,
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
        };
        let date_headers = vec![
            (
                "Last-Modified".into(),
                "Sun, 06 Nov 1994 08:47:00 GMT".into(),
            ),
            ("Date".into(), "Sun, 06 Nov 1994 08:49:00 GMT".into()),
        ];
        let part = |start: usize, bytes: &[u8]| {
            let mut headers = date_headers.clone();
            headers.push((
                "Content-Range".into(),
                format!("bytes {start}-{}/{}", start + PART - 1, object.len()),
            ));
            ScriptedResponse {
                status: 206,
                headers,
                body: bytes.to_vec(),
            }
        };
        let mut initial = ScriptedResponse::ok(&object[..PART]);
        initial.headers.extend_from_slice(&date_headers);
        initial
            .headers
            .push(("Content-Length".into(), object.len().to_string()));
        let relay = redirect("/relay?view=first#fragment");
        let last = if change_relay {
            redirect("/relay?view=second")
        } else {
            relay.clone()
        };
        endpoint.set_routes(vec![
            Route::sequence(
                "GET",
                "/storage/v1/b/assets/o/model.usd",
                vec![
                    ScriptedResponse::ok(metadata(object.len()).as_bytes()),
                    relay.clone(),
                    relay,
                    last,
                ],
            ),
            Route::new("GET", "/relay", redirect("/media")),
            Route::sequence(
                "GET",
                "/media",
                vec![
                    initial,
                    part(PART, &object[PART..2 * PART]),
                    part(2 * PART, &object[2 * PART..]),
                ],
            ),
        ]);
        let stream = open(&backend(&endpoint.base_url(), 1).unwrap(), None)
            .await
            .unwrap();
        assert_eq!(collect(stream).await.unwrap(), object);
        let captures = endpoint.captures();
        assert!(
            captures
                .iter()
                .all(|request| request.header("referer").is_none()),
            "no hop carries a Referer"
        );
        let media: Vec<_> = captures.iter().filter(|r| r.path == "/media").collect();
        assert_eq!(media.len(), 3);
        assert_eq!(media[1].header("range"), Some("bytes=8-15"));
        assert_eq!(media[2].header("range"), Some("bytes=16-23"));
    }
}

#[tokio::test]
async fn unsplit_media_get_across_https_origins_sends_no_referer() {
    use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};

    let media = Responder::start(vec![Route::new(
        "GET",
        "/bytes",
        ScriptedResponse::ok(OBJECT),
    )])
    .unwrap();
    let media_tls = TlsTestServer::relay_to(media.addr());
    let path = "/storage/v1/b/assets/o/model.usd";
    let source = Responder::start(vec![Route::sequence(
        "GET",
        path,
        vec![
            ScriptedResponse::ok(metadata(OBJECT.len()).as_bytes()),
            ScriptedResponse {
                status: 307,
                headers: vec![("Location".into(), format!("{}/bytes", media_tls.endpoint()))],
                body: vec![],
            },
        ],
    )])
    .unwrap();
    let source_tls = TlsTestServer::relay_to(source.addr());
    let certificate = std::fs::read(certificate_pem_file().path()).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(&certificate).unwrap())
        .build()
        .unwrap();
    let mut backend = backend(source_tls.endpoint(), 0).unwrap();
    ovstorage_plugin_gcs::__test_only_set_storage_client(&mut backend, client);

    assert_eq!(
        collect(open(&backend, None).await.unwrap()).await.unwrap(),
        OBJECT
    );
    let requests = media.captures();
    assert_eq!(requests.len(), 1);
    // Another origin never learns where the request came from.
    assert_eq!(requests[0].header("referer"), None);
    assert_eq!(requests[0].header("authorization"), None);
    assert_eq!(requests[0].header("range"), None);
}

#[tokio::test]
async fn range_only_cross_origin_redirect_omits_the_referring_query() {
    let object = &OBJECT[..3 * PART];
    let part = Responder::start(vec![Route::new(
        "GET",
        "/bytes",
        dated_media(object, 2 * PART),
    )])
    .unwrap();
    let redirect = |location: String| ScriptedResponse {
        status: 307,
        headers: vec![("Location".into(), location)],
        body: Vec::new(),
    };
    let source = Responder::start(vec![
        Route::sequence(
            "GET",
            "/storage/v1/b/assets/o/model.usd",
            vec![
                ScriptedResponse::ok(metadata(object.len()).as_bytes()),
                dated_media(object, 0),
                dated_media(object, PART),
                redirect("/grant?ticket=private".into()),
            ],
        ),
        Route::new(
            "GET",
            "/grant?ticket=private",
            redirect(format!("{}bytes", part.base_url())),
        )
        .requiring_header("Range", "bytes=16-23"),
    ])
    .unwrap();
    // The part reaches a different media URL after the probe committed.
    assert_eq!(
        read(&source.base_url(), 1).await.unwrap_err().code(),
        ErrorCode::Transient
    );
    let requests = part.captures();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/bytes");
    assert_eq!(requests[0].header("range"), Some("bytes=16-23"));
    assert_eq!(requests[0].header("referer"), None);
}

#[tokio::test]
async fn redirected_media_varying_on_referer_uses_the_original_response() {
    let endpoint = Responder::start(vec![]).unwrap();
    let path = "/storage/v1/b/assets/o/model.usd";
    let referer = format!(
        "{}{path}?alt=media&generation=42&ifGenerationMatch=42",
        endpoint.base_url().trim_end_matches('/')
    );
    let media = RangeOrigin::spawn(RangeOriginConfig {
        object: Arc::new(OBJECT.to_vec()),
        varied_object: Some((
            "Referer".into(),
            referer,
            Arc::new(vec![b'!'; OBJECT.len()]),
        )),
        last_modified: Some((
            "Sun, 06 Nov 1994 08:47:00 GMT".into(),
            "Sun, 06 Nov 1994 08:49:00 GMT".into(),
        )),
        ..Default::default()
    })
    .await;
    endpoint.set_routes(vec![Route::sequence(
        "GET",
        path,
        vec![
            ScriptedResponse::ok(metadata(OBJECT.len()).as_bytes()),
            ScriptedResponse {
                status: 307,
                headers: vec![("Location".into(), media.url("object"))],
                body: vec![],
            },
        ],
    )]);
    let bytes = read(&endpoint.base_url(), LIMIT).await.unwrap();
    let requests = media.requests();
    assert_eq!(requests[0].header("referer"), None);
    assert_eq!(bytes, OBJECT);
    assert_eq!(requests.len(), 1);
    assert!(requests[0].range.is_none());
}

#[tokio::test]
async fn split_bearer_reads_verify_the_initial_whole_object_digest_at_eof() {
    let object = "abcdefghijklmnopqrstuvwx";
    let part = |body, range| {
        CannedHttpResponse::new("206 Partial Content", body)
            .with_header("ETag", "\"media-etag\"")
            .with_header("Content-Range", range)
    };
    let crc32c = "crc32c=l3QiGg==";
    let md5 = "md5=DA6Ezwu3qGiOUjjbvBw5Uw==";
    let content_md5 = "DA6Ezwu3qGiOUjjbvBw5Uw==";
    let wrong_md5 = "AAAAAAAAAAAAAAAAAAAAAA==";
    for (hashes, content_md5) in [
        (&[crc32c][..], None),
        (&[md5][..], Some(wrong_md5)),
        // CRC32C takes priority when both digests are present, even across headers.
        (&["md5=AAAAAAAAAAAAAAAAAAAAAA==", crc32c], None),
        (&["crc32c=AQ==, md5=DA6Ezwu3qGiOUjjbvBw5Uw=="], None),
        (&["crc32c=AQ==", crc32c], Some(wrong_md5)),
        (
            &["md5=malformed, md5=DA6Ezwu3qGiOUjjbvBw5Uw=="],
            Some(wrong_md5),
        ),
        (&[], Some(content_md5)),
        (&["crc32c=AQ==, md5=malformed"], Some(content_md5)),
    ] {
        for tail in ["qrstuvwx", "!rstuvwx"] {
            let mut initial = CannedHttpResponse::new("200 OK", object)
                .with_header("ETag", "\"media-etag\"")
                .truncate_body_after(PART);
            for hash in hashes {
                initial = initial.with_header("x-goog-hash", *hash);
            }
            if let Some(digest) = content_md5 {
                initial = initial.with_header("Content-MD5", digest);
            }
            let origin = ScriptedHttpServer::spawn_sequence(vec![
                Some(CannedHttpResponse::json("200 OK", metadata(object.len()))),
                Some(initial),
                Some(part("ijklmnop", "bytes 8-15/24")),
                Some(part(tail, "bytes 16-23/24")),
            ]);
            let backend = backend(origin.endpoint(), 1).unwrap();
            let mut stream = open(&backend, None).await.unwrap();
            let mut emitted = Vec::new();
            while emitted.len() < object.len() {
                emitted.extend_from_slice(&stream.next().await.unwrap().unwrap());
            }
            assert_eq!(&emitted[..2 * PART], &object.as_bytes()[..2 * PART]);
            assert_eq!(&emitted[2 * PART..], tail.as_bytes());
            if emitted != object.as_bytes() {
                assert_eq!(
                    stream.next().await.unwrap().unwrap_err().code(),
                    ErrorCode::ContentChecksumMismatch
                );
            }
            assert!(stream.next().await.is_none());
            assert_eq!(origin.hits(), 4);
        }
    }
}

#[tokio::test]
async fn changed_part_etag_fails_the_stream() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::ChangeEtagOnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    let err = read(origin.endpoint(), LIMIT).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::ObjectModified);
}

#[tokio::test]
async fn concurrent_bearer_downloads_share_the_origin_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    let backend = backend(origin.endpoint(), LIMIT).unwrap();
    let first = open(&backend, None).await.unwrap();
    let second = open(&backend, None).await.unwrap();
    let (a, b) = tokio::try_join!(collect(first), collect(second)).unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert_eq!(origin.max_in_flight_ranged(), LIMIT);
}

#[tokio::test]
async fn media_parts_share_the_endpoint_slot_before_following_distinct_origins() {
    let other_object = [b'!'; OBJECT.len()];
    // Each original stops after the first part, so each read must split
    // however slowly its probe is answered.
    let first = RangeOrigin::spawn(RangeOriginConfig {
        stall_full_body_after: Some(PART),
        ..origin_config(OBJECT)
    })
    .await;
    let second = RangeOrigin::spawn(RangeOriginConfig {
        stall_full_body_after: Some(PART),
        ..origin_config(&other_object)
    })
    .await;
    let redirect = |origin: &RangeOrigin| ScriptedResponse {
        status: 307,
        headers: vec![("Location".into(), origin.url("object?alt=media"))],
        body: Vec::new(),
    };
    let a_path = "/storage/v1/b/assets/o/a";
    let b_path = "/storage/v1/b/assets/o/b";
    let metadata = ScriptedResponse::ok(metadata(OBJECT.len()).as_bytes());
    let endpoint = Responder::start(vec![
        Route::sequence("GET", a_path, vec![metadata.clone(), redirect(&first)]),
        Route::sequence("GET", b_path, vec![metadata, redirect(&second)]),
    ])
    .unwrap();
    let backend = backend(&endpoint.base_url(), 1).unwrap();
    let a = open_object(&backend, "a", None).await.unwrap();
    let mut b = open_object(&backend, "b", None).await.unwrap();

    let gate = ResponseGate::new();
    endpoint.set_routes(vec![
        Route::held("GET", a_path, redirect(&first), &gate),
        Route::new("GET", b_path, redirect(&second)),
    ]);
    let a = tokio::spawn(collect(a));
    let arrival = gate.clone();
    tokio::task::spawn_blocking(move || arrival.wait_requested())
        .await
        .unwrap();
    // Start the second probe and park its consumer after the prefix. The
    // endpoint slot, not the original response, holds back the ranged request.
    let mut prefix = Vec::new();
    while prefix.len() < PART {
        let frame = timeout(HANG_GUARD, b.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        prefix.extend_from_slice(&frame);
    }
    assert_eq!(prefix, &other_object[..PART]);
    assert!(futures::poll!(b.next()).is_pending());
    sleep(Duration::from_millis(100)).await;
    let captures = endpoint.captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert!(captures[0].path.starts_with(a_path));
    assert_eq!(captures[0].header("range"), Some("bytes=8-15"));
    gate.release();

    assert_eq!(a.await.unwrap().unwrap(), OBJECT);
    timeout(HANG_GUARD, async {
        while second.ranged_request_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the second probe reaches its media origin after the endpoint slot is released");
    assert_eq!(collect(b).await.unwrap(), other_object[PART..]);
    assert!(
        endpoint
            .captures()
            .iter()
            .all(|request| request.header("authorization") == Some("Bearer test-token"))
    );
    for origin in [first, second] {
        assert_eq!(
            origin.ranged_request_count(),
            OBJECT.len().div_ceil(PART) - 1
        );
        assert!(
            origin
                .requests()
                .iter()
                .all(|request| request.header("authorization").is_none())
        );
    }
}

#[tokio::test]
async fn bucket_connections_on_one_layer_share_the_origin_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    let layer = GcsLayerFactory::default()
        .create_backend("gcs", &LayerConfig::new(), None)
        .await
        .unwrap();
    for bucket in ["assets", "models"] {
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "gcs".into(),
                    connection: connection(bucket, origin.endpoint(), LIMIT),
                }),
                None,
            )
            .await
            .unwrap();
    }
    let read = |bucket: &str| {
        let url = address::parse(&format!("gs://{bucket}/model.usd")).unwrap();
        layer.read_bytes(url, ReadOptions::default(), None)
    };
    let ((a, _), (b, _)) = tokio::try_join!(read("assets"), read("models")).unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert_eq!(
        origin.ranged_request_count(),
        2 * (OBJECT.len().div_ceil(PART) - 1)
    );
    assert_eq!(origin.max_in_flight_ranged(), LIMIT);
}

#[tokio::test]
async fn cancelling_a_pending_bearer_read_closes_its_stalled_part() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        ..origin_config(OBJECT)
    })
    .await;
    let backend = backend(origin.endpoint(), 1).unwrap();
    let cancel = CancellationToken::new();
    let mut stream = open(&backend, Some(cancel.clone())).await.unwrap();
    let mut prefix = Vec::new();
    while prefix.len() < PART {
        prefix.extend_from_slice(&stream.next().await.unwrap().unwrap());
    }
    assert_eq!(prefix, &OBJECT[..PART]);
    let cancel_when_stalled = async {
        while origin.in_flight_ranged() == 0 {
            sleep(Duration::from_millis(1)).await;
        }
        cancel.cancel();
    };
    let (next, ()) = timeout(HANG_GUARD, async {
        tokio::join!(biased; stream.next(), cancel_when_stalled)
    })
    .await
    .expect("cancellation wakes the pending read");
    assert_eq!(next.unwrap().unwrap_err().code(), ErrorCode::Cancelled);
    timeout(HANG_GUARD, async {
        while origin.in_flight_ranged() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the stalled part disconnects while the caller still holds the stream");
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn cancelling_a_parked_bearer_read_releases_the_only_slot() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        ..origin_config(OBJECT)
    })
    .await;
    let backend = backend(origin.endpoint(), 1).unwrap();
    let cancel = CancellationToken::new();
    let mut stream = open(&backend, Some(cancel.clone())).await.unwrap();
    assert!(!stream.next().await.unwrap().unwrap().is_empty());
    origin.wait_for_in_flight_ranged(1).await;
    cancel.cancel();
    timeout(Duration::from_secs(5), origin.wait_for_in_flight_ranged(0))
        .await
        .expect("cancellation closes the parked request before its network timeout");
    assert_eq!(origin.ranged_request_count(), 1);
    let second = timeout(HANG_GUARD, async {
        collect(open(&backend, None).await?).await
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(second, OBJECT);
    assert!(origin.ranged_request_count() > 1);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        ErrorCode::Cancelled
    );
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn failed_media_part_retries_its_range_after_a_503() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::Unavailable503OnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    assert_eq!(read(origin.endpoint(), 1).await.unwrap(), OBJECT);
    let mut ranges = origin
        .requests()
        .into_iter()
        .filter_map(|request| request.range);
    assert_eq!(ranges.next(), Some((8, Some(15))));
    assert_eq!(ranges.next(), Some((16, Some(23))));
    assert_eq!(ranges.next(), Some((16, Some(23))));
    assert_eq!(origin.ranged_request_count(), 5);
}

#[tokio::test]
async fn failed_part_precondition_is_object_modified() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", metadata(OBJECT.len()))),
        Some(
            CannedHttpResponse::new("200 OK", std::str::from_utf8(OBJECT).unwrap())
                .with_header("ETag", "\"media-etag\""),
        ),
        Some(CannedHttpResponse::new("412 Precondition Failed", "")),
    ]);
    let err = read(origin.endpoint(), LIMIT).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::ObjectModified);
}

#[tokio::test]
async fn oversized_committed_part_diagnostic_is_capped_and_keeps_the_status_error() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        stall_full_body_after: Some(PART),
        faults: vec![RangeFault::Stall403BodyOnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    // The origin withholds the byte after the range-sized prefix. Finish before
    // the transport's 30-second timeout can end a read past the cap.
    let err = timeout(Duration::from_secs(10), read(origin.endpoint(), 1))
        .await
        .expect("the capped diagnostic must finish with its response body still open")
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PermissionDenied);
    assert!(
        err.message()
            .contains(&format!("{PART} byte body suppressed"))
    );
}

#[tokio::test]
async fn one_part_or_zero_limit_sends_one_metadata_and_one_media_request() {
    for (object, limit) in [(&OBJECT[..PART], LIMIT), (OBJECT, 0)] {
        let origin = RangeOrigin::spawn(origin_config(object)).await;
        assert_eq!(read(origin.endpoint(), limit).await.unwrap(), object);
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].target.contains("fields="));
        assert!(requests[1].target.contains("alt=media"));
        assert_eq!(requests[1].header("if-match"), None);
        assert_eq!(origin.ranged_request_count(), 0);
    }
}

#[tokio::test]
async fn declined_probe_keeps_streaming_the_initial_media_response() {
    for fault in [
        RangeFault::ServeFullBodyOnPart(1),
        RangeFault::ChangeTotalOnPart(1),
        RangeFault::ShiftRangeOnPart(1),
        RangeFault::Reject416OnPart(1),
        RangeFault::Reject400OnPart(1),
        RangeFault::Forbid403OnPart(1),
    ] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![fault],
            ..origin_config(OBJECT)
        })
        .await;
        assert_eq!(read(origin.endpoint(), LIMIT).await.unwrap(), OBJECT);
        let requests = origin.requests();
        assert_eq!(requests.len(), 3);
        assert!(requests[0].target.contains("fields="));
        assert_eq!(requests[0].range, None);
        assert!(requests[1].target.contains("alt=media"));
        assert_eq!(requests[1].range, None);
        assert_eq!(requests[2].target, requests[1].target);
        assert_eq!(requests[2].range, Some((8, Some(15))));
    }
}

#[tokio::test]
async fn committed_bearer_parts_require_the_exact_query_at_a_custom_media_origin() {
    let origin = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let redirect = |date, signature, principal, generation| {
        let target = format!(
            "object?alt=media&generation={generation}&X-Goog-Algorithm=GOOG4-RSA-SHA256\
             &X-Goog-Credential={principal}%2F{date}%2Fauto%2Fstorage%2Fgoog4_request\
             &X-Goog-Date={date}T000000Z&X-Goog-Expires=300&X-Goog-SignedHeaders=host\
             &X-Goog-Signature={signature}"
        );
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", origin.url(&target)),
        )
    };
    for (date, signature, principal, generation, same_resource) in [
        ("20260101", "old", "reader", "42", true),
        ("20260102", "new", "reader", "42", false),
        ("20260102", "new", "other", "42", false),
        ("20260102", "new", "reader", "43", false),
    ] {
        let original = redirect("20260101", "old", "reader", "42");
        let alias = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::json("200 OK", metadata(OBJECT.len()))),
            original.clone(),
            original,
            redirect(date, signature, principal, generation),
        ]);
        let result = read(alias.endpoint(), 1).await;
        if same_resource {
            assert_eq!(result.unwrap(), OBJECT);
            assert_eq!(alias.hits(), 1 + OBJECT.len().div_ceil(PART));
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
            assert_eq!(alias.hits(), 4);
        }
        let requests = alias.requests();
        assert!(
            requests[2]
                .to_ascii_lowercase()
                .contains("range: bytes=8-15")
        );
        assert!(
            requests[3]
                .to_ascii_lowercase()
                .contains("range: bytes=16-23")
        );
    }
}

#[tokio::test]
async fn redirected_parts_must_land_on_the_resource_that_served_the_prefix() {
    let original = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let changed = RangeOrigin::spawn(origin_config(&[b'!'; OBJECT.len()])).await;
    let redirect = |origin: &RangeOrigin| {
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", origin.url("object?alt=media")),
        )
    };
    for change_at_probe in [true, false] {
        let mut replies = vec![
            Some(CannedHttpResponse::json("200 OK", metadata(OBJECT.len()))),
            redirect(&original),
        ];
        if !change_at_probe {
            replies.push(redirect(&original));
        }
        replies.push(redirect(&changed));
        let alias = ScriptedHttpServer::spawn_sequence(replies);
        let result = read(alias.endpoint(), 1).await;
        if change_at_probe {
            assert_eq!(result.unwrap(), OBJECT);
            assert_eq!(alias.hits(), 3);
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
            assert_eq!(alias.hits(), 4);
        }
    }
    let ranges: Vec<_> = changed.requests().iter().map(|r| r.range).collect();
    assert_eq!(ranges, [Some((8, Some(15))), Some((16, Some(23)))]);
}
