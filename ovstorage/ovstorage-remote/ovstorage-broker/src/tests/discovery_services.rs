// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The services in a broker's discovery document reach every root the
//! broker-client connection publishes, end to end: a daemon serving two file
//! roots and a `[[discovery.services]]` list, and a client Stack over the
//! dlopen'd broker-client plugin connected through the discovery URL.

use super::*;
use futures::StreamExt as _;
use ovstorage::{RootInfo, RootInfoChange, ServiceSource, TransportSecurity};

const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";
const AUDIT: &str = "acme.audit.v1.AuditService";

const LIVE_ENDPOINT: &str = "grpc+tls://live.example.test:443";
const MOVED_LIVE_ENDPOINT: &str = "grpc+tls://live-moved.example.test:443";

fn discovery_config(
    grpc_endpoint: &str,
    live_endpoint: &str,
) -> crate::discovery::BrokerDiscoveryConfig {
    let service = |name: &str, grpc_url: Option<&str>, grpc_services: &[&str], rest_url| {
        crate::discovery::BrokerDiscoveryService {
            name: name.into(),
            grpc_url: grpc_url.map(str::to_owned),
            grpc_services: grpc_services.iter().map(|s| (*s).to_owned()).collect(),
            rest_url,
        }
    };
    crate::discovery::BrokerDiscoveryConfig {
        services: vec![
            // The broker's own entry also serves another service.
            service(
                "broker",
                Some(grpc_endpoint),
                &[ovstorage_broker_protocol::BROKER_SERVICE_NAME, AUDIT],
                None,
            ),
            service("live", Some(live_endpoint), &[LIVE], None),
            // A second LiveService: the first entry wins.
            service(
                "live-secondary",
                Some("grpc+tls://live-2.example.test:443"),
                &[LIVE],
                None,
            ),
            service(
                "search",
                None,
                &[],
                Some("https://search.example.test/api".into()),
            ),
        ],
        ..crate::discovery::BrokerDiscoveryConfig::default()
    }
}

fn assert_discovered_services(info: &RootInfo, grpc_endpoint: &str, live_endpoint: &str) {
    let services: Vec<(&str, &str, &str, TransportSecurity)> = info
        .services
        .iter()
        .map(|entry| {
            (
                entry.transport.as_str(),
                entry.kind.as_str(),
                entry.endpoint.as_str(),
                entry.tls,
            )
        })
        .collect();
    // The test daemon listens in plaintext on loopback.
    assert!(
        grpc_endpoint.starts_with("grpc+tcp://127.0.0.1:"),
        "{grpc_endpoint}"
    );
    let broker_tls = TransportSecurity::Plaintext;
    assert_eq!(
        services,
        vec![
            ("grpc", AUDIT, grpc_endpoint, broker_tls),
            ("grpc", LIVE, live_endpoint, TransportSecurity::Required),
            (
                "http",
                "search",
                "https://search.example.test/api",
                TransportSecurity::Required
            ),
        ],
        "root {}",
        info.root
    );
    assert!(
        info.services_refreshed_at_unix_nanos > 0,
        "root {}",
        info.root
    );
    for entry in &info.services {
        assert_eq!(entry.source, ServiceSource::Discovered);
        assert!(
            entry.auth_realm.is_some() && entry.provider.is_some(),
            "the host stamps every entry: {entry:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_services_reach_every_brokered_root() {
    let first = unique_temp_dir();
    let second = unique_temp_dir();
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let first_root = address_for_path(&first);
    let second_root = address_for_path(&second);
    let broker = Arc::new(Broker::new(
        BrokerStackFixture::new()
            .file(&first)
            .file(&second)
            .build_stack()
            .await,
    ));
    let grpc = spawn_broker_grpc_tcp_listener(broker, "127.0.0.1:0".parse().unwrap()).unwrap();
    let grpc_endpoint = grpc.endpoint_url();
    let disco = ScriptedDiscovery::spawn(
        discovery_config(&grpc_endpoint, LIVE_ENDPOINT),
        // The Live Edit service moves between the channel's fetch and the
        // root watcher's.
        discovery_config(&grpc_endpoint, MOVED_LIVE_ENDPOINT),
        &grpc_endpoint,
    )
    .await;

    let client = broker_client_stack(&disco.base_url).await;

    let mut first_refreshed_at = 0;
    for root in [&first_root, &second_root] {
        let info = client
            .root_info_for(
                &address::join_relative(root, "scene.usd").unwrap(),
                &ovstorage::Extensions::new(),
                None,
            )
            .await
            .expect("root_info_for a brokered root");
        assert_discovered_services(&info, &grpc_endpoint, LIVE_ENDPOINT);
        first_refreshed_at = info.services_refreshed_at_unix_nanos;
    }

    let (snapshot, updates) = client
        .list_address_roots(&ovstorage::Extensions::new(), None)
        .await
        .expect("list_address_roots");
    for root in [&first_root, &second_root] {
        let info = snapshot
            .roots
            .iter()
            .find(|info| &info.root == root)
            .unwrap_or_else(|| panic!("{root} is published"));
        assert_discovered_services(info, &grpc_endpoint, LIVE_ENDPOINT);
    }

    // The client's root watcher fetches the document again when it opens the
    // broker's root stream, and republishes every root with its services.
    // Its fetch is held until this subscription exists.
    let mut updates = updates.expect("the client exposes a root update stream");
    disco.release();
    let republished = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match updates.next().await {
                Some(Ok(RootInfoChange::Snapshot(roots))) => break roots,
                Some(_) => continue,
                None => panic!("root update stream closed before republishing a snapshot"),
            }
        }
    })
    .await
    .expect("the client republishes the broker's roots");
    for root in [&first_root, &second_root] {
        let info = republished
            .iter()
            .find(|info| &info.root == root)
            .unwrap_or_else(|| panic!("{root} is republished"));
        assert_discovered_services(info, &grpc_endpoint, MOVED_LIVE_ENDPOINT);
        assert!(
            info.services_refreshed_at_unix_nanos > first_refreshed_at,
            "root {root}: {} is after {first_refreshed_at}",
            info.services_refreshed_at_unix_nanos
        );
    }

    drop(updates);
    drop(client);
    shutdown_test_server(grpc).await;
    drop(disco);
    remove_dir_all_retry(first).unwrap();
    remove_dir_all_retry(second).unwrap();
}

/// A connection to a direct gRPC endpoint has no discovery document, so its
/// roots publish no services.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_endpoint_publishes_no_services() {
    let root = unique_temp_dir();
    std::fs::create_dir_all(&root).unwrap();
    let prefix = address_for_path(&root);
    let broker = Arc::new(Broker::new(file_broker_stack(&root).await));
    let grpc = spawn_broker_grpc_tcp_listener(broker, "127.0.0.1:0".parse().unwrap()).unwrap();

    let client = broker_client_stack(&grpc.endpoint_url()).await;
    let info = client
        .root_info_for(
            &address::join_relative(&prefix, "scene.usd").unwrap(),
            &ovstorage::Extensions::new(),
            None,
        )
        .await
        .expect("root_info_for a brokered root");
    assert!(info.services.is_empty(), "{:?}", info.services);
    assert_eq!(info.services_refreshed_at_unix_nanos, 0);

    drop(client);
    shutdown_test_server(grpc).await;
    remove_dir_all_retry(root).unwrap();
}
