// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use ovstorage_plugin::content_cache::URL_KEY;
use ovstorage_plugin::content_cache::reqwest::parallel::{MAX_IN_FLIGHT_KEY, PART_BYTES_KEY};
use ovstorage_plugin::{
    BackendFactory, ByteRange, CancellationToken, ConfigValue, ConnectionRequest, ErrorCode, Layer,
    LayerConfig, LayerConnectionRequest, LayerHandle, ReadOptions, ReadRequest, ReadResult,
    ReadStream, Request, SecretBundle, SecretBytes, SecretValue, address,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, GcsMedia, HANG_GUARD, ProxyMode, RangeFault, RangeOrigin,
    RangeOriginConfig, Responder, ResponseGate, Route, ScriptedForwardProxy, ScriptedHttpServer,
    ScriptedResponse, request_has_header,
};

const OBJECT: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PART: usize = 8;
const LIMIT: usize = 3;

fn origin_config() -> RangeOriginConfig {
    RangeOriginConfig {
        object: Arc::new(OBJECT.to_vec()),
        etag: Some("v1".into()),
        ..Default::default()
    }
}

fn config(root: &str) -> LayerConfig {
    LayerConfig::from([
        ("root_url".into(), ConfigValue::String(root.into())),
        (PART_BYTES_KEY.into(), ConfigValue::Int(PART as i64)),
        (MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(LIMIT as i64)),
    ])
}

fn alias_config(endpoint: &str) -> LayerConfig {
    let mut config = config(endpoint);
    config.insert(
        "redirect_policy".into(),
        ConfigValue::String("allow_list".into()),
    );
    config.insert(
        "redirect_allow_hosts".into(),
        ConfigValue::String("127.0.0.1".into()),
    );
    config
}

fn redirect_to(url: String) -> Option<CannedHttpResponse> {
    Some(CannedHttpResponse::new("307 Temporary Redirect", "").with_header("Location", url))
}

async fn connect(config: LayerConfig, credentials: SecretBundle) -> LayerHandle {
    let layer = HttpBackendLayerFactory::default()
        .create_backend("http", &LayerConfig::new(), None)
        .await
        .unwrap();
    add_connection(layer.as_ref(), config, credentials).await;
    layer
}

async fn add_connection(layer: &dyn Layer, config: LayerConfig, credentials: SecretBundle) {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();
}

async fn open(
    layer: &dyn Layer,
    url: &str,
    range: Option<ByteRange>,
    cancel: Option<CancellationToken>,
) -> ovstorage_plugin::Result<ReadStream> {
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(url)?,
                options: ReadOptions {
                    range,
                    ..Default::default()
                },
            }),
            cancel,
        )
        .await?;
    let ReadResult::Stream { stream, .. } = result else {
        panic!("expected a streaming HTTP read");
    };
    Ok(stream)
}

async fn collect(mut stream: ReadStream) -> ovstorage_plugin::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk?);
    }
    Ok(bytes)
}

async fn read(
    layer: &dyn Layer,
    url: &str,
    range: Option<ByteRange>,
) -> ovstorage_plugin::Result<Vec<u8>> {
    collect(open(layer, url, range, None).await?).await
}

async fn read_origin(origin: &RangeOrigin) -> ovstorage_plugin::Result<Vec<u8>> {
    let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
    read(layer.as_ref(), &origin.url("object"), None).await
}

/// The GCS JSON API's media endpoint sends a bare `ETag` and compares
/// `If-Match` with it verbatim, so a quoted copy is answered with 412. A
/// generic HTTP connection to it must not condition parts on that tag. With
/// a strong `Last-Modified` the parts are conditioned on that, and without
/// one the read stays on one stream. Either way the read returns the object.
#[tokio::test]
async fn a_bare_etag_is_never_sent_as_a_part_if_match() {
    const MODIFIED: &str = "Sun, 06 Nov 1994 08:47:00 GMT";
    for dated in [false, true] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: Arc::new(OBJECT.to_vec()),
            gcs_media: Some(GcsMedia { generation: 42 }),
            last_modified: dated.then(|| (MODIFIED.into(), "Sun, 06 Nov 1994 08:49:00 GMT".into())),
            ..Default::default()
        })
        .await;
        assert_eq!(
            read_origin(&origin).await.unwrap(),
            OBJECT,
            "dated: {dated}"
        );
        let parts: Vec<_> = origin
            .requests()
            .into_iter()
            .filter(|request| request.range.is_some())
            .collect();
        if dated {
            assert_eq!(parts.len(), OBJECT.len().div_ceil(PART) - 1);
            for part in &parts {
                assert_eq!(part.header("if-match"), None);
                assert_eq!(part.header("if-unmodified-since"), Some(MODIFIED));
            }
        } else {
            assert!(parts.is_empty(), "{parts:?}");
        }
    }
}

#[test]
fn descriptor_declares_both_parallel_settings() {
    let fields = HttpBackendLayerFactory::default()
        .descriptor()
        .config_schema;
    for key in [PART_BYTES_KEY, MAX_IN_FLIGHT_KEY] {
        assert!(fields.iter().any(|field| field.key == key), "missing {key}");
    }
}

#[tokio::test]
async fn cancelling_a_parked_http_read_releases_the_only_slot() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        ..origin_config()
    })
    .await;
    let mut config = config(origin.endpoint());
    config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
    let layer = connect(config, SecretBundle::default()).await;
    let url = origin.url("object");
    let cancel = CancellationToken::new();
    let mut stream = open(layer.as_ref(), &url, None, Some(cancel.clone()))
        .await
        .unwrap();
    assert!(!stream.next().await.unwrap().unwrap().is_empty());
    origin.wait_for_in_flight_ranged(1).await;
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), origin.wait_for_in_flight_ranged(0))
        .await
        .expect("cancellation closes the parked request before its network timeout");
    assert_eq!(origin.ranged_request_count(), 1);
    let second = tokio::time::timeout(HANG_GUARD, read(layer.as_ref(), &url, None))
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
async fn long_read_fetches_disjoint_guarded_parts_with_bounded_overlap() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(5),
        ..origin_config()
    })
    .await;
    assert_eq!(read_origin(&origin).await.unwrap(), OBJECT);
    let peak = origin.max_in_flight_ranged();
    assert!((2..=LIMIT).contains(&peak), "peak ranged requests: {peak}");
    let requests = origin.requests();
    assert_eq!(requests[0].range, None);
    let mut ranges = Vec::new();
    for request in &requests[1..] {
        assert_eq!(request.header("if-match"), Some("\"v1\""));
        ranges.push(request.range.unwrap());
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
async fn split_reads_verify_the_initial_content_md5_over_the_ordered_whole_object() {
    let last = OBJECT.len() as u64 - 1;
    for range in [
        None,
        Some(ByteRange {
            start: 0,
            end_inclusive: Some(last),
        }),
    ] {
        for corrupt in [false, true] {
            // A requested full-span 206 counts as the first ranged request.
            let fault = RangeFault::CorruptPart(2 + usize::from(range.is_some()));
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                extra_headers: vec![("Content-MD5".into(), "bSKGMBJlUS8Bl4HMDOejnw==".into())],
                faults: if corrupt { vec![fault] } else { vec![] },
                ..origin_config()
            })
            .await;
            let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
            let result = read(layer.as_ref(), &origin.url("object"), range.clone()).await;
            if corrupt {
                assert_eq!(
                    result.unwrap_err().code(),
                    ErrorCode::ContentChecksumMismatch
                );
            } else {
                assert_eq!(result.unwrap(), OBJECT);
            }
            assert_eq!(origin.requests().len(), OBJECT.len().div_ceil(PART));
        }
    }
}

#[tokio::test]
async fn partial_split_reads_do_not_compare_the_slice_to_the_object_digest() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        extra_headers: vec![("Content-MD5".into(), "bSKGMBJlUS8Bl4HMDOejnw==".into())],
        ..origin_config()
    })
    .await;
    let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
    let range = ByteRange {
        start: 1,
        end_inclusive: Some(18),
    };
    let result = read(layer.as_ref(), &origin.url("object"), Some(range))
        .await
        .unwrap();
    assert_eq!(result, OBJECT[1..=18]);
    assert_eq!(origin.requests().len(), 3);
}

#[tokio::test]
async fn non_ascii_etag_guards_parallel_parts() {
    for faults in [vec![], vec![RangeFault::ChangeEtagOnPart(1)]] {
        let changed = !faults.is_empty();
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some("café".into()),
            faults,
            ..origin_config()
        })
        .await;
        let result = read_origin(&origin).await;
        if changed {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
        } else {
            assert_eq!(result.unwrap(), OBJECT);
        }
        let requests = origin.requests();
        assert!(requests.len() > 1);
        for request in &requests[1..] {
            assert!(request.range.is_some());
            assert_eq!(request.header("if-match"), Some("\"café\""));
        }
    }
}

#[tokio::test]
async fn partial_reads_plan_from_the_requested_offset() {
    for end in [Some(23), None] {
        let origin = RangeOrigin::spawn(origin_config()).await;
        let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
        let range = ByteRange {
            start: 5,
            end_inclusive: end,
        };
        let last = end.unwrap_or(OBJECT.len() as u64 - 1);
        assert_eq!(
            read(layer.as_ref(), &origin.url("object"), Some(range))
                .await
                .unwrap(),
            &OBJECT[5..=last as usize]
        );
        let requests = origin.requests();
        assert_eq!(requests[0].range, Some((5, end)));
        let mut ranges: Vec<_> = requests[1..].iter().map(|r| r.range.unwrap()).collect();
        ranges.sort_unstable();
        let expected: Vec<_> = (13..=last)
            .step_by(PART)
            .map(|start| (start, Some((start + 7).min(last))))
            .collect();
        assert_eq!(ranges, expected);
    }
}

#[tokio::test]
async fn concurrent_reads_share_the_connection_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(5),
        ..origin_config()
    })
    .await;
    let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
    let url = origin.url("object");
    let (a, b) = tokio::try_join!(
        read(layer.as_ref(), &url, None),
        read(layer.as_ref(), &url, None),
    )
    .unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert!((2..=LIMIT).contains(&origin.max_in_flight_ranged()));
}

#[tokio::test]
async fn connections_with_different_roots_share_the_layer_origin_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(5),
        ..origin_config()
    })
    .await;
    let root_config = |root: &str| {
        let mut cfg = config(&origin.url(root));
        cfg.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(2));
        cfg
    };
    let layer = connect(root_config("first/"), SecretBundle::default()).await;
    add_connection(
        layer.as_ref(),
        root_config("second/"),
        SecretBundle::default(),
    )
    .await;
    let first = origin.url("first/object");
    let second = origin.url("second/object");
    let (a, b) = tokio::try_join!(
        read(layer.as_ref(), &first, None),
        read(layer.as_ref(), &second, None),
    )
    .unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert_eq!(origin.max_in_flight_ranged(), 2);
    let requests = origin.requests();
    for path in ["/first/object", "/second/object"] {
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.target == path && r.range.is_some())
                .count(),
            OBJECT.len().div_ceil(PART) - 1
        );
    }
}

#[tokio::test]
async fn a_transient_part_refusal_retries_only_that_range() {
    for fault in [
        RangeFault::Unavailable503OnPart(1),
        RangeFault::Throttle429OnPart(1),
    ] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![fault],
            stall_full_body_after: Some(PART),
            ..origin_config()
        })
        .await;
        let started = tokio::time::Instant::now();
        let bytes = tokio::time::timeout(HANG_GUARD, read_origin(&origin))
            .await
            .expect("the retried range supplies the unread suffix")
            .unwrap();
        assert_eq!(bytes, OBJECT);
        if fault == RangeFault::Throttle429OnPart(1) {
            assert!(started.elapsed() >= Duration::from_secs(1));
        }
        let requests = origin.requests();
        assert_eq!(requests.len(), OBJECT.len().div_ceil(PART) + 1);
        assert_eq!(requests[1].range, Some((8, Some(15))));
        assert_eq!(requests[2].range, requests[1].range);
    }
}

#[tokio::test]
async fn one_part_or_unusable_validator_uses_only_the_initial_request() {
    for config in [
        RangeOriginConfig {
            object: Arc::new(OBJECT[..PART].to_vec()),
            ..origin_config()
        },
        RangeOriginConfig {
            etag: None,
            ..origin_config()
        },
        RangeOriginConfig {
            etag: Some("W/\"v1\"".into()),
            ..origin_config()
        },
    ] {
        let expected = config.object.clone();
        let origin = RangeOrigin::spawn(config).await;
        assert_eq!(read_origin(&origin).await.unwrap(), expected.as_slice());
        assert_eq!(origin.requests().len(), 1);
        assert_eq!(origin.ranged_request_count(), 0);
    }
}

#[tokio::test]
async fn vary_range_keeps_the_representation_from_the_initial_get() {
    const MODIFIED: &str = "Sun, 06 Nov 1994 08:47:00 GMT";
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("200 OK", "12345678original")
                .with_header("Vary", "Range")
                .with_header("Date", "Sun, 06 Nov 1994 08:49:00 GMT")
                .with_header("Last-Modified", MODIFIED),
        ),
        Some(
            CannedHttpResponse::new("206 Partial Content", "modified")
                .with_header("Vary", "Range")
                .with_header("Content-Range", "bytes 8-15/16")
                .with_header("Last-Modified", MODIFIED),
        ),
    ]);
    let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
    let url = format!("{}/object", origin.endpoint());
    assert_eq!(
        read(layer.as_ref(), &url, None).await.unwrap(),
        b"12345678original"
    );
    assert_eq!(origin.hits(), 1);
}

#[tokio::test]
async fn last_modified_part_guard_replaces_the_connection_precondition() {
    let modified = "Sun, 06 Nov 1994 08:47:00 GMT";
    let connection_date = "Sun, 06 Nov 1994 08:49:00 GMT";
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        etag: None,
        last_modified: Some((modified.into(), connection_date.into())),
        ..origin_config()
    })
    .await;
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "secret_headers".into(),
        SecretValue::Bytes(SecretBytes(
            format!("If-Unmodified-Since: {connection_date}").into_bytes(),
        )),
    );
    let layer = connect(config(origin.endpoint()), credentials).await;
    assert_eq!(
        read(layer.as_ref(), &origin.url("object"), None)
            .await
            .unwrap(),
        OBJECT
    );
    let requests: Vec<_> = origin
        .requests()
        .into_iter()
        .filter(|request| request.target == "/object")
        .collect();
    assert_eq!(requests.len(), OBJECT.len().div_ceil(PART));
    for request in requests {
        let expected = if request.range.is_some() {
            modified
        } else {
            connection_date
        };
        let values: Vec<_> = request
            .headers
            .iter()
            .filter(|(name, _)| name == "if-unmodified-since")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(values, [expected]);
    }
}

#[tokio::test]
async fn declined_probe_delivers_the_original_body_once() {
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
            ..origin_config()
        })
        .await;
        assert_eq!(read_origin(&origin).await.unwrap(), OBJECT);
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].range, None);
        assert_eq!(requests[1].range, Some((8, Some(15))));
    }
}

#[tokio::test]
async fn a_serial_origin_can_finish_a_body_larger_than_its_socket_buffer() {
    const PART_LEN: usize = 1024 * 1024;
    let object = "0123456789abcdef".repeat(2 * PART_LEN);
    // The server finishes writing each response before accepting its next request.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", object.clone()).with_header("ETag", "\"v1\"")),
        Some(CannedHttpResponse::new("416 Range Not Satisfiable", "")),
    ]);
    let mut cfg = config(origin.endpoint());
    cfg.insert(PART_BYTES_KEY.into(), ConfigValue::Int(PART_LEN as i64));
    let layer = connect(cfg, SecretBundle::default()).await;
    let url = format!("{}/object", origin.endpoint());
    let received = tokio::time::timeout(Duration::from_secs(10), read(layer.as_ref(), &url, None))
        .await
        .expect("a probe queued behind the original GET must yield to its body")
        .unwrap();
    assert_eq!(received.len(), object.len());
    assert!(received == object.as_bytes());
    // The queued probe can reach the serial accept loop just after the client reads EOF.
    tokio::time::timeout(HANG_GUARD, async {
        while origin.requests().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    assert!(request_has_header(
        &requests[1],
        "Range",
        "bytes=1048576-2097151"
    ));
}

#[tokio::test]
async fn two_reads_share_one_range_slot_at_a_serial_origin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    const SMALL: &[u8] = b"abcdefghABCDEFGH01234567";
    async fn accept(listener: &TcpListener, path: &str, range: Option<&str>) -> TcpStream {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        let request = std::str::from_utf8(&request).unwrap();
        assert_eq!(ovstorage_plugin_test::request_target(request), Some(path));
        if let Some(range) = range {
            assert!(request_has_header(request, "Range", range), "{request}");
        }
        socket
    }

    async fn write_part(mut socket: TcpStream, start: usize) {
        let end = start + PART;
        let headers = format!(
            "HTTP/1.1 206 Partial Content\r\nETag: \"v1\"\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {PART}\r\nConnection: close\r\n\r\n",
            end - 1,
            SMALL.len()
        );
        socket.write_all(headers.as_bytes()).await.unwrap();
        socket.write_all(&SMALL[start..end]).await.unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let large = "0123456789abcdef".repeat(2 * 1024 * 1024);
    let (committed, committed_at_origin) = oneshot::channel();
    let (prefix_seen, continue_writing) = oneshot::channel();
    let (done, mut finished) = oneshot::channel();
    let server = async {
        let mut first = accept(&listener, "/a", None).await;
        first.write_all(b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 24\r\nConnection: close\r\n\r\n").await.unwrap();
        first.write_all(SMALL).await.unwrap();
        drop(first);
        write_part(accept(&listener, "/a", Some("bytes=8-15")).await, 8).await;

        let mut original = accept(&listener, "/b", None).await;
        let headers = format!(
            "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large.len()
        );
        original.write_all(headers.as_bytes()).await.unwrap();
        original.write_all(&large.as_bytes()[..1]).await.unwrap();
        // A owns the slot. Its committed request cannot be served until the
        // origin finishes writing B, whose response exceeds the socket buffers.
        let queued = accept(&listener, "/a", Some("bytes=16-23")).await;
        committed.send(()).unwrap();
        continue_writing.await.unwrap();
        original.write_all(&large.as_bytes()[1..]).await.unwrap();
        drop(original);
        write_part(queued, 16).await;
        // B may still have bytes buffered in the socket when its slot opens.
        tokio::select! {
            _ = &mut finished => {}
            mut probe = accept(&listener, "/b", None) => {
                probe.write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        }
    };
    let client = async {
        let mut cfg = config(&endpoint);
        cfg.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
        let layer = connect(cfg, SecretBundle::default()).await;
        let mut a = open(layer.as_ref(), &format!("{endpoint}/a"), None, None)
            .await
            .unwrap();
        let mut received = Vec::new();
        while received.len() < PART {
            received.extend_from_slice(&a.next().await.unwrap().unwrap());
        }
        let mut b = open(layer.as_ref(), &format!("{endpoint}/b"), None, None)
            .await
            .unwrap();
        received.extend_from_slice(&a.next().await.unwrap().unwrap());
        committed_at_origin.await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(1), b.next())
            .await
            .expect("B's first byte is ready before its probe can acquire the slot")
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), &large.as_bytes()[..1]);
        prefix_seen.send(()).unwrap();
        let (rest_a, rest_b) = tokio::try_join!(collect(a), collect(b)).unwrap();
        received.extend(rest_a);
        assert_eq!(received, SMALL);
        assert!(rest_b == large.as_bytes()[1..]);
        let _ = done.send(());
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client)
    })
    .await
    .expect("B must drain while A holds the origin slot");
}

#[tokio::test]
async fn rejected_range_after_probe_fails_the_read() {
    for (refusal, code) in [
        (RangeFault::Reject416OnPart(2), ErrorCode::Transient),
        (RangeFault::Reject400OnPart(2), ErrorCode::Unsupported),
    ] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![refusal],
            ..origin_config()
        })
        .await;
        assert_eq!(read_origin(&origin).await.unwrap_err().code(), code);
        assert_eq!(
            origin
                .requests()
                .iter()
                .filter(|r| r.range.is_none())
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn changed_part_validator_fails_the_stream() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::ChangeEtagOnPart(2)],
        ..origin_config()
    })
    .await;
    assert_eq!(
        read_origin(&origin).await.unwrap_err().code(),
        ErrorCode::ObjectModified
    );
}

#[tokio::test]
async fn failed_part_precondition_is_object_modified() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "0123456789").with_header("ETag", "\"v1\"")),
        Some(CannedHttpResponse::new("412 Precondition Failed", "")),
    ]);
    let layer = connect(config(origin.endpoint()), SecretBundle::default()).await;
    let url = format!("{}/object", origin.endpoint());
    assert_eq!(
        read(layer.as_ref(), &url, None).await.unwrap_err().code(),
        ErrorCode::ObjectModified
    );
    assert_eq!(origin.hits(), 2);
}

#[tokio::test]
async fn cached_read_uses_one_request() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    });
    let url = origin.url("object").replacen("http://", "https://", 1);
    let mut config = config(&url);
    config.insert(URL_KEY.into(), ConfigValue::String(proxy.endpoint().into()));
    let layer = connect(config, SecretBundle::default()).await;
    assert_eq!(read(layer.as_ref(), &url, None).await.unwrap(), OBJECT);
    assert_eq!(proxy.hits(), 1);
    assert_eq!(origin.requests().len(), 1);
    assert_eq!(origin.ranged_request_count(), 0);
}

#[tokio::test]
async fn every_part_replays_the_redirect_with_the_bearer_kept_on_its_origin() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    let redirect = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("307 Temporary Redirect", "")
            .with_header("Location", origin.url("object")),
    );
    let mut config = config(redirect.endpoint());
    config.insert(
        "redirect_policy".into(),
        ConfigValue::String("allow_list".into()),
    );
    config.insert(
        "redirect_allow_hosts".into(),
        ConfigValue::String("127.0.0.1".into()),
    );
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "bearer_token".into(),
        SecretValue::Bytes(SecretBytes(b"test-token".to_vec())),
    );
    let layer = connect(config, credentials).await;
    assert_eq!(
        read(
            layer.as_ref(),
            &format!("{}/entry", redirect.endpoint()),
            None
        )
        .await
        .unwrap(),
        OBJECT
    );
    let requests = origin.requests();
    assert_eq!(requests.len(), OBJECT.len().div_ceil(PART));
    // The origin the redirect names is another origin (another port), so no
    // request to it carries the connection's bearer.
    for request in &requests {
        assert_eq!(request.header("authorization"), None);
    }
    let hops: Vec<_> = redirect
        .requests()
        .into_iter()
        .filter(|r| r.starts_with("GET /entry "))
        .collect();
    assert_eq!(hops.len(), requests.len());
    for hop in &hops {
        assert!(request_has_header(
            hop,
            "Authorization",
            "Bearer test-token"
        ));
    }
    for request in &requests[1..] {
        let range = request.header("range").unwrap();
        assert_eq!(request.header("if-match"), Some("\"v1\""));
        assert!(
            hops.iter()
                .any(|hop| request_has_header(hop, "Range", range)
                    && request_has_header(hop, "If-Match", "\"v1\""))
        );
    }
}

#[tokio::test]
async fn two_destinations_share_one_range_slot_at_their_alias() {
    let first = RangeOrigin::spawn(origin_config()).await;
    let second = RangeOrigin::spawn(origin_config()).await;
    let redirect = |origin: &RangeOrigin| ScriptedResponse {
        status: 307,
        headers: vec![("Location".into(), origin.url("object"))],
        body: vec![],
    };
    let alias = Responder::start(vec![
        Route::new("GET", "/a", redirect(&first)),
        Route::new("GET", "/b", redirect(&second)),
    ])
    .unwrap();
    let mut config = alias_config(&alias.base_url());
    config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
    let layer = connect(config, SecretBundle::default()).await;
    let a = open(
        layer.as_ref(),
        &format!("{}a", alias.base_url()),
        None,
        None,
    )
    .await
    .unwrap();
    let mut b = open(
        layer.as_ref(),
        &format!("{}b", alias.base_url()),
        None,
        None,
    )
    .await
    .unwrap();

    // Both original GETs have landed. Hold the first probe at the shared alias.
    let gate = ResponseGate::new();
    alias.set_routes(vec![
        Route::held("GET", "/a", redirect(&first), &gate),
        Route::new("GET", "/b", redirect(&second)),
    ]);
    let a = tokio::spawn(collect(a));
    let arrival = gate.clone();
    tokio::task::spawn_blocking(move || arrival.wait_requested())
        .await
        .unwrap();
    // Start B's probe, then park its consumer so the wire requests show
    // whether A still holds the shared alias slot.
    assert!(futures::poll!(b.next()).is_pending());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let requests = alias.captures();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].path, "/a");
    assert_eq!(requests[0].header("range"), Some("bytes=8-15"));

    gate.release();
    assert_eq!(a.await.unwrap().unwrap(), OBJECT);
    tokio::time::timeout(HANG_GUARD, async {
        while second.ranged_request_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("B's probe reaches its destination after A releases the alias slot");
    assert_eq!(collect(b).await.unwrap(), OBJECT);
    assert_eq!(
        first.ranged_request_count(),
        OBJECT.len().div_ceil(PART) - 1
    );
    assert_eq!(
        second.ranged_request_count(),
        OBJECT.len().div_ceil(PART) - 1
    );
}

#[tokio::test]
async fn generic_alias_parts_require_the_exact_query_for_signed_looking_urls() {
    for original in [
        "versionId=7&X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Security-Token=old-session&X-Amz-Credential=old-key%2F20260101%2Fus-east-1%2Fs3%2Faws4_request\
         &X-Amz-SignedHeaders=host&X-Amz-Date=20260101T235950Z&X-Amz-Expires=60&X-Amz-Signature=old",
        "generation=7&X-Goog-Algorithm=GOOG4-RSA-SHA256\
         &X-Goog-Credential=user%40example.test%2F20260101%2Fauto%2Fstorage%2Fgoog4_request\
         &X-Goog-SignedHeaders=host&X-Goog-Date=20260101T235950Z&X-Goog-Expires=60&X-Goog-Signature=old",
        "versionid=7&sv=2023-11-03&sr=b&sp=r&se=2026-01-01T23%3A59Z&sig=old",
    ] {
        let renewed = original
            .replace("20260101", "20260102")
            .replace("2026-01-01", "2026-01-02")
            .replace("=old", "=new");
        for (replay, same_resource) in [
            (original.to_owned(), true),
            (renewed.clone(), false),
            (renewed.replace("=7&", "=8&"), false),
        ] {
            let origin = RangeOrigin::spawn(origin_config()).await;
            let target = |query: &str| redirect_to(origin.url(&format!("object?{query}")));
            let alias = ScriptedHttpServer::spawn_sequence(vec![
                target(original),
                target(original),
                target(&replay),
            ]);
            let mut config = alias_config(alias.endpoint());
            config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
            let layer = connect(config, SecretBundle::default()).await;
            let result = read(layer.as_ref(), &format!("{}/alias", alias.endpoint()), None).await;
            if same_resource {
                assert_eq!(result.unwrap(), OBJECT);
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
            }
            let requests = origin.requests();
            assert_eq!(requests[2].range, Some((16, Some(23))));
            assert_eq!(requests[2].header("if-match"), Some("\"v1\""));
            assert!(requests[2].target.ends_with(&replay));
        }
    }
}

#[tokio::test]
async fn a_redirect_to_a_different_resource_cannot_mix_parts_with_the_same_etag() {
    let first = RangeOrigin::spawn(origin_config()).await;
    let second = RangeOrigin::spawn(RangeOriginConfig {
        object: Arc::new(vec![b'x'; OBJECT.len()]),
        ..origin_config()
    })
    .await;
    for change_on_probe in [true, false] {
        let mut hops = vec![redirect_to(first.url("object"))];
        if !change_on_probe {
            hops.push(redirect_to(first.url("object")));
        }
        hops.push(redirect_to(second.url("object")));
        let alias = ScriptedHttpServer::spawn_sequence(hops);
        let layer = connect(alias_config(alias.endpoint()), SecretBundle::default()).await;
        let result = read(layer.as_ref(), &format!("{}/alias", alias.endpoint()), None).await;
        if change_on_probe {
            assert_eq!(result.unwrap(), OBJECT);
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
        }
    }
}

#[tokio::test]
async fn committed_part_classifies_an_error_at_the_alias_before_checking_its_target() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    for status in ["503 Service Unavailable", "412 Precondition Failed"] {
        let alias = ScriptedHttpServer::spawn_sequence(vec![
            redirect_to(origin.url("object")),
            redirect_to(origin.url("object")),
            Some(CannedHttpResponse::new(status, "")),
            redirect_to(origin.url("object")),
        ]);
        let mut config = alias_config(alias.endpoint());
        config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
        let layer = connect(config, SecretBundle::default()).await;
        let result = read(layer.as_ref(), &format!("{}/alias", alias.endpoint()), None).await;
        let requests = alias.requests();
        assert!(request_has_header(&requests[2], "Range", "bytes=16-23"));
        if status.starts_with("503") {
            assert_eq!(result.unwrap(), OBJECT);
            assert!(request_has_header(&requests[3], "Range", "bytes=16-23"));
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
            assert_eq!(requests.len(), 3);
        }
    }
}

#[tokio::test]
async fn a_part_redirected_from_http_to_the_cached_https_resource_skips_the_proxy() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    let cached = RangeOrigin::spawn(RangeOriginConfig {
        object: Arc::new(vec![b'x'; OBJECT.len()]),
        ..origin_config()
    })
    .await;
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: cached.endpoint().into(),
    });
    let direct = origin.url("object");
    let https = direct.replacen("http://", "https://", 1);
    for change_on_probe in [true, false] {
        let mut hops = vec![redirect_to(direct.clone())];
        if !change_on_probe {
            hops.push(redirect_to(direct.clone()));
        }
        hops.push(redirect_to(https.clone()));
        let alias = ScriptedHttpServer::spawn_sequence(hops);
        let mut config = alias_config(alias.endpoint());
        config.insert(URL_KEY.into(), ConfigValue::String(proxy.endpoint().into()));
        let layer = connect(config, SecretBundle::default()).await;
        let result = read(layer.as_ref(), &format!("{}/alias", alias.endpoint()), None).await;
        if change_on_probe {
            assert_eq!(result.unwrap(), OBJECT);
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
        }
        assert_eq!(proxy.hits(), 0);
        assert!(cached.requests().is_empty());
    }
}
