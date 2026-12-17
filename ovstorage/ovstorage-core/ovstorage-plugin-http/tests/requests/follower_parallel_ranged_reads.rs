// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage_plugin::content_cache::reqwest::parallel::{
    MAX_IN_FLIGHT_KEY, PART_BYTES_KEY, PART_HEADER_TIMEOUT, PART_IDLE_TIMEOUT,
};
use ovstorage_plugin::{
    BackendFactory, CancellationToken, ConfigValue, ConnectionRequest, ErrorCode, LayerConfig,
    LayerConnectionRequest, LayerHandle, ReadOptions, ReadRequest, ReadResult, Request,
    SecretBundle, WrapperFactory, address,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::{
    HANG_GUARD, RangeFault, RangeOrigin, RangeOriginConfig, TestLayerFactory,
};
use tokio::time::{sleep, timeout};

const ROOT: &str = "test://parallel-follower/";
const ADDRESS: &str = "test://parallel-follower/object";
const OBJECT: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PART: i64 = 4;

fn origin_config() -> RangeOriginConfig {
    RangeOriginConfig {
        object: Arc::new(OBJECT.to_vec()),
        etag: Some("v1".into()),
        bytes_per_tick: 1,
        tick: Duration::from_millis(5),
        ..Default::default()
    }
}

async fn follower(origin: &RangeOrigin, limit: i64, cap: Option<i64>) -> LayerHandle {
    let backend = TestLayerFactory::default()
        .create_backend("backend", &LayerConfig::new(), None)
        .await
        .unwrap();
    let config = LayerConfig::from([
        ("test_root".into(), ConfigValue::String(ROOT.into())),
        (
            "test_redirect_url".into(),
            ConfigValue::String(origin.endpoint().into()),
        ),
    ]);
    backend
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "backend".into(),
                connection: ConnectionRequest {
                    backend_kind: "test".into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();
    let mut config = LayerConfig::from([
        (PART_BYTES_KEY.into(), ConfigValue::Int(PART)),
        (MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(limit)),
    ]);
    if let Some(cap) = cap {
        config.insert("follow_reads_max_bytes".into(), ConfigValue::Int(cap));
    }
    RedirectFollowerWrapperFactory
        .create_wrapper("follower", &config, backend, None)
        .await
        .unwrap()
}

fn request() -> Request<ReadRequest> {
    Request::new(ReadRequest {
        address: address::parse(ADDRESS).unwrap(),
        options: ReadOptions::default(),
    })
}

#[tokio::test]
async fn read_bytes_uses_the_configured_part_size_and_limit() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    let layer = follower(&origin, 2, None).await;
    let (bytes, _) = layer
        .read_bytes(
            address::parse(ADDRESS).unwrap(),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(bytes, OBJECT);
    assert_eq!(origin.max_in_flight_ranged(), 2);
    assert_eq!(
        origin.ranged_request_count(),
        OBJECT.len().div_ceil(PART as usize) - 1
    );
}

/// A part whose body goes silent on a connection that stays open resumes
/// after the fetcher's idle budget. The follower's client has no read
/// timeout of its own, so without that budget the read would wait forever.
#[tokio::test]
async fn a_part_whose_body_stalls_resumes_after_the_idle_budget() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(2)],
        ..origin_config()
    })
    .await;
    let layer = follower(&origin, 3, None).await;
    let started = std::time::Instant::now();
    let (bytes, _) = timeout(
        HANG_GUARD,
        layer.read_bytes(
            address::parse(ADDRESS).unwrap(),
            ReadOptions::default(),
            None,
        ),
    )
    .await
    .expect("the stalled part must resume within the idle budget")
    .unwrap();
    assert_eq!(bytes, OBJECT);
    assert!(started.elapsed() >= PART_IDLE_TIMEOUT);
    assert_eq!(
        origin.ranged_request_count(),
        OBJECT.len().div_ceil(PART as usize),
        "every part once, and the stalled part again"
    );
}

/// A part that holds the only origin slot and gets no response headers
/// gives the slot back after the header budget and is retried. The
/// follower's client has no timeout of its own, so without that budget the
/// read, and every other split read of the origin, would wait forever.
#[tokio::test]
async fn a_part_without_response_headers_releases_its_slot_and_retries() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::WithholdHeadersOnPart(2)],
        ..origin_config()
    })
    .await;
    let layer = follower(&origin, 1, None).await;
    let started = std::time::Instant::now();
    let (bytes, _) = timeout(
        HANG_GUARD,
        layer.read_bytes(
            address::parse(ADDRESS).unwrap(),
            ReadOptions::default(),
            None,
        ),
    )
    .await
    .expect("the part must give its slot back within the header budget")
    .unwrap();
    assert_eq!(bytes, OBJECT);
    assert!(started.elapsed() >= PART_HEADER_TIMEOUT);
    assert_eq!(
        origin.ranged_request_count(),
        OBJECT.len().div_ceil(PART as usize),
        "every part once, and the withheld part again"
    );
}

#[tokio::test]
async fn size_gate_returns_the_redirect_before_parts_start() {
    let origin = RangeOrigin::spawn(origin_config()).await;
    let layer = follower(&origin, 2, Some(OBJECT.len() as i64 - 1)).await;
    let ReadResult::Redirect(redirect) = layer.read(request(), None).await.unwrap() else {
        panic!("oversized read should return the delegable redirect");
    };
    assert_eq!(redirect.request.url, origin.url("object"));
    let requests = origin.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].range, None);
}

#[tokio::test]
async fn cancelling_a_parked_stream_releases_the_only_origin_slot() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        ..origin_config()
    })
    .await;
    let layer = follower(&origin, 1, None).await;
    let cancel = CancellationToken::new();
    let ReadResult::Stream { mut stream, .. } =
        layer.read(request(), Some(cancel.clone())).await.unwrap()
    else {
        panic!("expected a followed stream");
    };
    let mut prefix = Vec::new();
    while prefix.len() < PART as usize {
        prefix.extend_from_slice(&stream.next().await.unwrap().unwrap());
    }
    assert_eq!(prefix, &OBJECT[..PART as usize]);
    timeout(HANG_GUARD, async {
        while origin.in_flight_ranged() == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the probe reached the origin");

    cancel.cancel();
    timeout(HANG_GUARD, async {
        while origin.in_flight_ranged() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("cancellation closes the part without polling the stream");

    let (bytes, _) = timeout(
        HANG_GUARD,
        layer.read_bytes(
            address::parse(ADDRESS).unwrap(),
            ReadOptions::default(),
            None,
        ),
    )
    .await
    .expect("another read can acquire the only origin slot")
    .unwrap();
    assert_eq!(bytes, OBJECT);
    assert!(origin.ranged_request_count() > 1);
    let error = stream.next().await.unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert!(stream.next().await.is_none());
}
