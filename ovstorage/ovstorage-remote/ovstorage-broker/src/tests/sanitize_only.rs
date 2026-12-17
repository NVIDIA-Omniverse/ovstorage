// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::test_utils::{
    BrokerClientStackOptions, InboundMetadata, broker_client_stack_with,
    declining_recording_test_broker,
};
use ovstorage::{LayerHandle, Request, UpdateMetadataOptions};
use ovstorage_authz::{
    ATTRIBUTION_KEY_MODIFIED_BY, AttributionLayer, AttributionStrategy, AttributionWrapper,
};
use ovstorage_plugin::is_reserved_metadata_key;

#[tokio::test]
async fn planted_reserved_keys_never_reach_a_declining_backend() {
    for strategy in [
        AttributionStrategy::UserMetadata,
        AttributionStrategy::Passthrough,
    ] {
        let (broker, _recorder, inbound) = declining_recording_test_broker(
            HashMap::from([("test_caps".into(), ConfigValue::String("full".into()))]),
            strategy,
        )
        .await;
        let planted = format!("planted-{strategy:?}");
        let address = Url::parse(&format!("test://demo/sanitize-{strategy:?}.txt")).unwrap();
        let metadata = HashMap::from([
            (ATTRIBUTION_KEY_MODIFIED_BY.into(), planted),
            ("OVSTORAGE_OTHER".into(), "x".into()),
            ("author".into(), "alice".into()),
        ]);
        broker
            .write(
                &default_context(),
                address.clone(),
                Body::Bytes(b"payload".to_vec()),
                WriteOptions {
                    user_metadata: Some(metadata.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        {
            let log = inbound.lock().unwrap();
            let Some(InboundMetadata::Write {
                user_metadata: Some(written),
            }) = log.last()
            else {
                panic!("expected inbound write metadata for {strategy:?}: {log:?}");
            };
            assert_eq!(written.get("author").map(String::as_str), Some("alice"));
            assert!(
                !written.keys().any(|key| is_reserved_metadata_key(key)),
                "reserved keys reached the backend under {strategy:?}: {written:?}"
            );
        }

        // The broker rejects setting and removing the same key before dispatch.
        // Exercise the full planted set, then a disjoint set/removal request.
        let mut removal_metadata = metadata.clone();
        removal_metadata.remove(ATTRIBUTION_KEY_MODIFIED_BY);
        for (set, remove) in [
            (metadata, Vec::new()),
            (removal_metadata, vec![ATTRIBUTION_KEY_MODIFIED_BY.into()]),
        ] {
            broker
                .update_metadata(
                    &default_context(),
                    address.clone(),
                    UpdateMetadataOptions {
                        user_metadata_set: set,
                        user_metadata_remove: remove.clone(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let log = inbound.lock().unwrap();
            let Some(InboundMetadata::UpdateMetadata {
                set,
                remove: observed_remove,
            }) = log.last()
            else {
                panic!("expected inbound metadata update for {strategy:?}: {log:?}");
            };
            assert_eq!(set, &HashMap::from([("author".into(), "alice".into())]));
            assert_eq!(observed_remove, &remove);
        }

        let info = broker
            .stat(&default_context(), address, StatOptions::default())
            .await
            .unwrap();
        let visible = info.user_metadata.expect("ordinary metadata survives");
        assert_eq!(visible.get("author").map(String::as_str), Some("alice"));
        assert!(!visible.keys().any(|key| is_reserved_metadata_key(key)));
        assert_eq!(info.modified_by, None);

        let spec = broker.health_stack.spec();
        let attribution: Vec<_> = spec
            .layers
            .iter()
            .filter(|layer| layer.kind == "attribution" && layer.inner.as_deref() == Some("test"))
            .collect();
        assert_eq!(attribution.len(), 1);
        assert_eq!(
            attribution[0].config.get("mode"),
            Some(&ConfigValue::String("sanitize".into()))
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broker_fronting_a_declining_branch_does_not_attest_a_planted_value() {
    let (broker, _recorder, _inbound) =
        declining_recording_test_broker(HashMap::new(), AttributionStrategy::UserMetadata).await;
    let broker = Arc::new(broker);
    let server =
        spawn_broker_grpc_tcp_listener(broker.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = Url::parse("test://demo/sanitize-broker-chain.txt").unwrap();
    let planted = "planted-through-declining-branch";
    broker
        .write(
            &default_context(),
            address.clone(),
            Body::Bytes(b"payload".to_vec()),
            WriteOptions {
                user_metadata: Some(HashMap::from([
                    (ATTRIBUTION_KEY_MODIFIED_BY.into(), planted.into()),
                    ("author".into(), "alice".into()),
                ])),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let client =
        broker_client_stack_with(&server.endpoint_url(), BrokerClientStackOptions::default()).await;
    let outer = AttributionWrapper::new(
        "outer_attribution",
        client.clone() as LayerHandle,
        AttributionLayer::new(AttributionStrategy::UserMetadata).unwrap(),
    );
    let result = outer
        .stat(
            Request::new(StatRequest {
                address,
                options: Default::default(),
            }),
            None,
        )
        .await;

    // Drain before assertions so a regression still unloads the client safely.
    shutdown_test_server(server).await;
    drop(outer);
    drop(client);
    drop(broker);

    let info = result.unwrap();
    assert_ne!(info.modified_by.as_deref(), Some(planted));
    assert_eq!(
        info.user_metadata
            .expect("ordinary metadata survives the broker hop")
            .get("author")
            .map(String::as_str),
        Some("alice")
    );
}
