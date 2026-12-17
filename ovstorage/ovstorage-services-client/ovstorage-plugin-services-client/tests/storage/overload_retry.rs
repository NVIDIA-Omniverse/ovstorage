// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::support;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use futures::TryStreamExt;
use ovstorage_plugin::{
    AccessOps, Body, CheckAccessRequest, ConfigValue, CreateDirectoryRequest, DeleteRequest,
    ErrorCode, LayerHandle, ListRequest, ListStream, ListVersionsRequest, ReadRequest, ReadResult,
    Request, StatRequest, Url, WrapperFactory, WriteRequest,
};
use ovstorage_plugin_core::RetryWrapperFactory;
use ovstorage_plugin_services_client::overload::READ_RETRY;
use support::{
    FakeStorageObjects, ListingReply, OVERFLOW_MESSAGE, ROOT, connected_layer,
    deployment_with_objects,
};
use tonic::{Status, metadata::MetadataMap};

const PAYLOAD: &[u8] = b"read through overload";

async fn fixture() -> (FakeStorageObjects, LayerHandle) {
    let objects = FakeStorageObjects::identity_fixture(false);
    let config = deployment_with_objects(objects.clone()).await;
    let (layer, _) = connected_layer("overload", config, "fixture-token").await;
    (objects, layer)
}

async fn within_deadline(test: impl Future<Output = ()>) {
    tokio::time::timeout(support::DEADLINE * 2, test)
        .await
        .expect("overload scenario timed out");
}

fn address() -> Url {
    Url::parse(&format!("{ROOT}object")).unwrap()
}

fn read_request() -> Request<ReadRequest> {
    Request::new(ReadRequest {
        address: address(),
        options: Default::default(),
    })
}

fn write_request() -> Request<WriteRequest> {
    Request::new(WriteRequest {
        address: address(),
        body: Body::Bytes(PAYLOAD.to_vec()),
        options: Default::default(),
    })
}

fn stat_request() -> Request<StatRequest> {
    Request::new(StatRequest {
        address: address(),
        options: Default::default(),
    })
}

#[tokio::test]
async fn read_recovers_after_two_overflow_responses() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        layer.write(write_request(), None).await.unwrap();
        let before = objects.snapshot().read_from_address_calls;
        objects.shed_next(2);

        let result = layer.read(read_request(), None).await.unwrap();
        let ReadResult::Stream { mut stream, .. } = result else {
            panic!("expected inline read stream, got {result:?}");
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.try_next().await.unwrap() {
            bytes.extend_from_slice(&chunk);
        }
        assert_eq!(bytes, PAYLOAD);
        assert_eq!(objects.snapshot().read_from_address_calls - before, 3);
    })
    .await;
}

#[tokio::test]
async fn read_waits_for_retry_after_from_the_initial_headers() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        layer.write(write_request(), None).await.unwrap();
        let before = objects.snapshot().read_from_address_calls;
        for _ in 0..2 {
            let mut headers = MetadataMap::new();
            headers.insert("retry-after", 1_u64.into());
            objects.fail_next_read_stream(headers, Status::unavailable(OVERFLOW_MESSAGE));
        }

        let start = Instant::now();
        layer.read(read_request(), None).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert_eq!(objects.snapshot().read_from_address_calls - before, 3);
    })
    .await;
}

#[tokio::test]
async fn stream_status_pushback_overrides_the_initial_headers() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        layer.write(write_request(), None).await.unwrap();
        let before = objects.snapshot().read_from_address_calls;
        let mut headers = MetadataMap::new();
        headers.insert("grpc-retry-pushback-ms", (-1_i64).into());
        let mut status = Status::resource_exhausted(OVERFLOW_MESSAGE);
        status.metadata_mut().insert("retry-after", 0_u64.into());
        objects.fail_next_read_stream(headers, status);

        layer.read(read_request(), None).await.unwrap();
        assert_eq!(objects.snapshot().read_from_address_calls - before, 2);
    })
    .await;
}

#[tokio::test]
async fn exhausted_read_reports_overflow_and_total_attempts() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        let before = objects.snapshot().read_from_address_calls;
        objects.shed_next(usize::MAX);

        let err = layer.read(read_request(), None).await.unwrap_err();
        let attempts = READ_RETRY.max_attempts;
        assert_eq!(err.code(), ErrorCode::Transient);
        assert!(err.message().contains(OVERFLOW_MESSAGE), "{err}");
        assert!(
            err.message().contains(&format!("{attempts} attempts")),
            "{err}"
        );
        assert_eq!(
            objects.snapshot().read_from_address_calls - before,
            attempts as usize
        );
    })
    .await;
}

#[tokio::test]
async fn shed_write_is_not_replayed() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        objects.shed_next(usize::MAX);
        let err = layer.write(write_request(), None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert_eq!(objects.snapshot().write_calls, 1);
    })
    .await;
}

#[tokio::test]
async fn shed_delete_is_not_replayed() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        objects.shed_next(usize::MAX);
        let request = Request::new(DeleteRequest {
            address: address(),
            options: Default::default(),
        });
        let err = layer.delete(request, None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert_eq!(objects.snapshot().delete_calls, 1);
    })
    .await;
}

#[tokio::test]
async fn shed_create_directory_is_not_replayed() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        objects.shed_next(usize::MAX);
        let request = Request::new(CreateDirectoryRequest {
            address: Url::parse(&format!("{ROOT}directory/")).unwrap(),
            options: Default::default(),
        });
        let err = layer.create_directory(request, None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert_eq!(objects.snapshot().create_folder_calls, 1);
    })
    .await;
}

#[tokio::test]
async fn latest_version_recovers_after_overflow() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        objects.script_listings([ListingReply::RefuseFirstFrame, ListingReply::Entry]);
        let info = layer
            .get_latest_version(read_request(), None)
            .await
            .unwrap();
        let mut expected = address();
        expected.set_query(Some("version=1"));
        assert_eq!(info.versioned_address, Some(expected));
        assert_eq!(objects.snapshot().enumerate_versions_calls, 2);
    })
    .await;
}

#[tokio::test]
async fn stat_listing_and_access_check_retry_once_after_overflow() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        layer.write(write_request(), None).await.unwrap();
        objects.shed_next(1);
        layer.stat(stat_request(), None).await.unwrap();
        assert_eq!(objects.snapshot().stat_calls, 2);

        objects.set_listing(vec![]);
        objects.shed_next(1);
        let request = Request::new(ListRequest {
            prefix: Url::parse(ROOT).unwrap(),
            options: Default::default(),
        });
        let mut listing = layer.list_stream(request, None).await.unwrap();
        assert_eq!(objects.snapshot().list_stat_folders.len(), 2);
        assert!(listing.try_next().await.unwrap().is_none());

        let before = objects.snapshot().stat_calls;
        objects.shed_next(1);
        let request = Request::new(CheckAccessRequest {
            address: address(),
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
        });
        let decision = layer.check_access(request, None).await.unwrap();
        assert!(decision.allowed);
        assert_eq!(decision.denied_ops, AccessOps::default());
        assert_eq!(objects.snapshot().stat_calls - before, 2);
    })
    .await;
}

#[tokio::test]
async fn stat_waits_for_grpc_pushback() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        layer.write(write_request(), None).await.unwrap();
        objects.shed_next_with_pushback(1, 400);
        let start = Instant::now();
        layer.stat(stat_request(), None).await.unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400),
            "stat took {elapsed:?}"
        );
        assert_eq!(objects.snapshot().stat_calls, 2);
    })
    .await;
}

async fn open_listing(layer: &LayerHandle, versions: bool) -> ListStream {
    if versions {
        let request = Request::new(ListVersionsRequest {
            address: address(),
            options: Default::default(),
        });
        layer.list_versions(request, None).await.unwrap()
    } else {
        let request = Request::new(ListRequest {
            prefix: Url::parse(ROOT).unwrap(),
            options: Default::default(),
        });
        layer.list_stream(request, None).await.unwrap()
    }
}

fn listing_calls(objects: &FakeStorageObjects, versions: bool) -> usize {
    let state = objects.snapshot();
    if versions {
        state.enumerate_versions_calls
    } else {
        state.list_stat_folders.len()
    }
}

#[tokio::test]
async fn listings_reopen_on_a_first_frame_error_and_stop_after_delivery() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        for versions in [false, true] {
            objects.script_listings([
                ListingReply::RefuseFirstFrame,
                ListingReply::EntryThenRefusal,
            ]);
            let before = listing_calls(&objects, versions);
            let mut listing = open_listing(&layer, versions).await;
            assert_eq!(listing_calls(&objects, versions) - before, 1);

            let mut expected = address();
            if versions {
                expected.set_query(Some("version=1"));
            }
            assert_eq!(listing.try_next().await.unwrap().unwrap().address, expected);
            let err = listing.try_next().await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::Transient);
            assert!(err.message().contains(OVERFLOW_MESSAGE), "{err}");
            assert!(listing.try_next().await.unwrap().is_none());
            assert_eq!(listing_calls(&objects, versions) - before, 2);
        }
    })
    .await;
}

#[tokio::test]
async fn listing_opens_and_first_frames_share_the_five_attempt_budget() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        let attempts = READ_RETRY.max_attempts as usize;
        for versions in [false, true] {
            objects.script_listings(
                std::iter::once(ListingReply::RefuseOpen)
                    .chain(std::iter::repeat_n(
                        ListingReply::RefuseFirstFrame,
                        attempts - 1,
                    ))
                    .chain([ListingReply::EntryThenRefusal]),
            );
            let before = listing_calls(&objects, versions);
            let mut listing = open_listing(&layer, versions).await;
            let err = listing.try_next().await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::Transient);
            assert!(
                err.message().contains(&format!("{attempts} attempts")),
                "{err}"
            );
            assert_eq!(listing_calls(&objects, versions) - before, attempts);
        }
    })
    .await;
}

#[tokio::test]
async fn retry_wrapper_owns_the_read_attempt_budget() {
    within_deadline(async {
        let (objects, layer) = fixture().await;
        let config = HashMap::from([
            ("max_attempts".into(), ConfigValue::Int(3)),
            ("initial_delay_ms".into(), ConfigValue::Int(0)),
            ("max_delay_ms".into(), ConfigValue::Int(0)),
        ]);
        let wrapper = RetryWrapperFactory
            .create_wrapper("retry", &config, layer, None)
            .await
            .unwrap();
        let before = objects.snapshot().read_from_address_calls;
        objects.shed_next(usize::MAX);
        let err = wrapper.read(read_request(), None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert_eq!(objects.snapshot().read_from_address_calls - before, 3);

        for versions in [false, true] {
            objects.script_listings([ListingReply::RefuseFirstFrame; 3]);
            let before = listing_calls(&objects, versions);
            let mut listing = open_listing(&wrapper, versions).await;
            assert_eq!(
                listing.try_next().await.unwrap_err().code(),
                ErrorCode::Transient
            );
            assert_eq!(listing_calls(&objects, versions) - before, 3);
        }
    })
    .await;
}
