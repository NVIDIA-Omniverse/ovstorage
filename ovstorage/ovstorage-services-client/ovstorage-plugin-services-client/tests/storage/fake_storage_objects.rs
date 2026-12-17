// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::support;

use ovstorage_plugin::{
    ErrorCode, EtagStrength, ReadOptions, ReadRequest, ReadResult, Request, StatRequest, Url,
};
use support::{FakeStorageObjects, connected_layer, deployment_with_objects};

#[tokio::test]
async fn fake_storage_objects_answers_with_configured_identities_and_a_redirect() {
    tokio::time::timeout(support::DEADLINE, async {
        let origin_url = "http://127.0.0.1:12345/object";
        let objects = FakeStorageObjects::new("initial-stat", "initial-read", origin_url, 42);
        let config = deployment_with_objects(objects.clone()).await;
        let (layer, _) = connected_layer("storage-objects", config, "fixture-token").await;
        let address = Url::parse(&format!("{}object", support::ROOT)).unwrap();

        objects.set_stat_identity("stat-version");
        objects.set_read_identity("read-version");
        let info = layer
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.etag.as_deref(), Some("stat-version"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_eq!(info.size, Some(42));

        for pin in [None, Some("read-version")] {
            let result = layer
                .read(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: ReadOptions {
                            if_match: pin.map(String::from),
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            let ReadResult::Redirect(redirect) = result else {
                panic!("expected a redirect, got {result:?}");
            };
            assert_eq!(redirect.request.url, origin_url);
            assert_eq!(redirect.request.method, "GET");
        }

        let error = layer
            .read(
                Request::new(ReadRequest {
                    address,
                    options: ReadOptions {
                        if_match: Some("stat-version".into()),
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);

        let snapshot = objects.snapshot();
        assert_eq!(snapshot.stat_identity, "stat-version");
        assert_eq!(snapshot.read_identity, "read-version");
        assert_eq!(snapshot.stat_calls, 1);
        assert_eq!(snapshot.read_from_address_calls, 3);
        assert_eq!(snapshot.read_calls, 2);
        assert_eq!(snapshot.read_identities, ["read-version", "read-version"]);
    })
    .await
    .expect("the Storage API smoke test completes within five seconds");
}

#[tokio::test]
async fn stateful_fixture_retains_versions_after_replacement_for_both_deliveries() {
    use fo::file_object_service_server::FileObjectService;
    use ovstorage_services_protos::nvidia::omniverse::storage::fileobject::v1alpha as fo;
    for redirected in [false, true] {
        let objects = FakeStorageObjects::identity_fixture(redirected);
        let config = deployment_with_objects(objects.clone()).await;
        let (layer, _) = connected_layer("retained-versions", config, "fixture-token").await;
        let address = Url::parse(&format!("{}retained", support::ROOT)).unwrap();
        let mut versions = Vec::new();
        for bytes in [b"first", b"other"] {
            let result = layer
                .write(
                    Request::new(ovstorage_plugin::WriteRequest {
                        address: address.clone(),
                        body: ovstorage_plugin::Body::Bytes(bytes.to_vec()),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            versions.push(result.info.etag.unwrap());
        }
        assert_ne!(versions[0], versions[1]);
        assert_eq!(objects.identity_bytes(&versions[0]).unwrap(), b"first");
        assert_eq!(objects.identity_bytes(&versions[1]).unwrap(), b"other");
        for (identity, expected) in versions.iter().zip([b"first", b"other"]) {
            let response = FileObjectService::read(
                &objects,
                tonic::Request::new(fo::ReadRequest {
                    resource_identity: Some(fo::ResourceIdentity {
                        encoded_identity: identity.clone(),
                    }),
                    download_preference: None,
                }),
            )
            .await
            .unwrap();
            use futures::StreamExt as _;
            let replies: Vec<_> = response.into_inner().collect().await;
            let reply = replies[1].as_ref().unwrap().reply_type.as_ref().unwrap();
            if redirected {
                assert!(
                    matches!(reply, fo::read_response::ReplyType::Redirect(r) if r.redirect_target_url.ends_with(identity))
                );
            } else {
                assert!(
                    matches!(reply, fo::read_response::ReplyType::Chunk(c) if c.chunk.as_ref() == expected)
                );
            }
        }
        let error = layer
            .read(
                Request::new(ReadRequest {
                    address,
                    options: ReadOptions {
                        if_match: Some(versions[0].clone()),
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            error.context(),
            Some(&ovstorage_plugin::ErrorContext::Identity {
                new_etag: Some(versions[1].clone()),
            })
        );
    }
}

async fn pinned_read(
    layer: &ovstorage_plugin::LayerHandle,
    address: &Url,
    pin: &str,
) -> ovstorage_plugin::Result<ReadResult> {
    layer
        .read(
            Request::new(ReadRequest {
                address: address.clone(),
                options: ReadOptions {
                    if_match: Some(pin.into()),
                    ..Default::default()
                },
            }),
            None,
        )
        .await
}

#[tokio::test]
async fn stale_pin_is_refused_with_the_current_identity_before_a_later_frame_fails() {
    for code in [tonic::Code::Unavailable, tonic::Code::NotFound] {
        tokio::time::timeout(support::DEADLINE, async {
            let objects =
                FakeStorageObjects::new("stat", "id-B", "http://127.0.0.1:12345/object", 42);
            objects.set_read_from_address_error_after_metadata(code);
            let config = deployment_with_objects(objects.clone()).await;
            let (layer, _) =
                connected_layer("pin-then-stream-error", config, "fixture-token").await;
            let address = Url::parse(&format!("{}object", support::ROOT)).unwrap();

            // The metadata frame already names id-B, so the pin id-A is refused
            // with it; the failure of the next frame cannot hide that.
            let error = pinned_read(&layer, &address, "id-A").await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{code:?}");
            assert_eq!(
                error.context(),
                Some(&ovstorage_plugin::ErrorContext::Identity {
                    new_etag: Some("id-B".into()),
                }),
                "{code:?}",
            );

            // A pin that matches proves nothing about the stream behind it. The
            // transient failure keeps its meaning after retries. A missing object
            // under a pin keeps the precondition mapping, which names no identity.
            let error = pinned_read(&layer, &address, "id-B").await.unwrap_err();
            let expected_calls = if code == tonic::Code::Unavailable {
                assert_eq!(error.code(), ErrorCode::Transient, "{code:?}");
                1 + ovstorage_plugin_services_client::overload::READ_RETRY.max_attempts as usize
            } else {
                assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{code:?}");
                assert_eq!(
                    error.context(),
                    Some(&ovstorage_plugin::ErrorContext::Identity { new_etag: None }),
                    "{code:?}",
                );
                2
            };

            let snapshot = objects.snapshot();
            assert_eq!(snapshot.read_from_address_calls, expected_calls, "{code:?}");
            assert_eq!(snapshot.read_calls, 0, "{code:?}");
        })
        .await
        .expect("the stale-pin probe completes within five seconds");
    }
}
