// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A root's services cross the `Stack` boundary with every provider field and
//! the refresh time, and are stamped there from the publishing connection:
//! through `root_info_for`, the `list_address_roots` snapshot, and every
//! frame of its update stream. An entry requesting another realm is dropped
//! with a WARN. Each case runs with a publishing connection that reports a
//! realm and with one that reports none.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_layer::{
    AddressVisibility, CancellationToken, Capabilities, Connection, ConnectionAuthState,
    ConnectionId, ConnectionSnapshot, ConnectionSource, ConnectionUpdateStream, Extensions, Layer,
    LayerKindDescriptor, LayerType, NO_AUTH_REALM, RangeReadStrategy, Result, RootInfo,
    RootInfoChange, RootInfoSnapshot, RootInfoUpdateStream, RouteSource, ServiceEntry,
    ServiceSource, Stack, TransportSecurity, UserMetadata,
};
use ovstorage_test_log::ThreadLogs;
use url::Url;

const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";
const THUMBS: &str = "acme.thumbs.v1.Thumbs";
const FOREIGN: &str = "acme.other.v1.Other";
/// The publishing connection's realm, in the spelling it reports.
const REPORTED_REALM: &str = "DISCOVERY:https://Storage.example";
/// The same realm normalized, as the host stamps it.
const STAMPED_REALM: &str = "discovery:https://storage.example/";

/// The realm stamped for a connection reporting `reported`.
fn stamped_realm(reported: Option<&str>) -> &'static str {
    if reported.is_some() {
        STAMPED_REALM
    } else {
        NO_AUTH_REALM
    }
}

fn entry(kind: &str, requested_realm: Option<&str>) -> ServiceEntry {
    ServiceEntry {
        kind: kind.into(),
        endpoint: "grpcs://live.example:443".into(),
        transport: "grpc".into(),
        tls: TransportSecurity::Required,
        source: ServiceSource::Declared,
        requested_realm: requested_realm.map(str::to_owned),
        // Host-owned fields a provider tries to set; stamping overwrites them.
        auth_realm: Some("forged".into()),
        auth_owning_target: Some("forged".into()),
        auth_connection_id: Some(ConnectionId("forged".into())),
        provider: Some("forged".into()),
        metadata: [("region".to_string(), "us".to_string())].into(),
    }
}

/// A root published by connection `c1`, whose `THUMBS` entry requests the
/// realm that connection's report stamps.
fn root(address: &str, reported: Option<&str>) -> RootInfo {
    RootInfo {
        root: Url::parse(address).unwrap(),
        display_name: None,
        layer_kind: "svc-kind".into(),
        connection_id: Some(ConnectionId("c1".into())),
        owning_target: Some("svc".into()),
        reads_in_place: false,
        case_insensitive: false,
        capabilities: Capabilities::empty(),
        range_read_strategy: RangeReadStrategy::default(),
        source: RouteSource::ConnectionContributed {
            connection_id: ConnectionId("c1".into()),
        },
        visible: true,
        visibility: AddressVisibility::Visible,
        alias_state: None,
        icon: None,
        user_metadata: UserMetadata::new(),
        services: vec![
            entry(LIVE, None),
            entry(FOREIGN, Some("discovery:https://elsewhere.example/")),
            entry(THUMBS, Some(stamped_realm(reported))),
        ],
        services_refreshed_at_unix_nanos: 42,
    }
}

/// Every provider field survives, the refresh time is carried, the host
/// fields are stamped from the publishing connection, and the foreign-realm
/// entry is gone. A connection reporting a realm stamps it normalized with
/// itself as the auth connection; one reporting none stamps `"none"` with no
/// auth connection.
fn assert_stamped(info: &RootInfo, reported: Option<&str>) {
    assert_eq!(info.services_refreshed_at_unix_nanos, 42);
    let kinds: Vec<&str> = info.services.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, [LIVE, THUMBS]);
    let realm = stamped_realm(reported);
    let (owner, connection) = match reported {
        Some(_) => (Some("svc".to_string()), Some(ConnectionId("c1".into()))),
        None => (None, None),
    };
    for (stamped, requested) in info.services.iter().zip([None, Some(realm)]) {
        assert_eq!(
            *stamped,
            ServiceEntry {
                auth_realm: Some(realm.into()),
                auth_owning_target: owner.clone(),
                auth_connection_id: connection.clone(),
                provider: Some("svc".into()),
                ..entry(&stamped.kind, requested)
            }
        );
    }
}

struct ServicesLayer {
    updates: Mutex<Option<RootInfoUpdateStream>>,
    /// The realm connection `c1` reports.
    reported: Option<&'static str>,
}

#[async_trait]
impl Layer for ServicesLayer {
    fn name(&self) -> &str {
        "svc"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "svc-kind".into(),
            layer_type: LayerType::Backend,
            display_name: "Services".into(),
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            supports_user_metadata: false,
        }
    }

    async fn root_info_for(
        &self,
        _url: &Url,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        Ok(root("test://svc/", self.reported))
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        Ok((
            RootInfoSnapshot {
                roots: vec![root("test://svc/", self.reported)],
                updates: true,
            },
            self.updates.lock().unwrap().take(),
        ))
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        Ok((
            ConnectionSnapshot {
                connections: vec![Connection {
                    id: ConnectionId("c1".into()),
                    backend_kind: "svc-kind".into(),
                    display_name: "svc".into(),
                    source: ConnectionSource::Runtime { persisted: false },
                    capabilities: Capabilities::empty(),
                    current_addresses: Vec::new(),
                    auth_state: ConnectionAuthState::Anonymous,
                    last_probed: None,
                    user_metadata: UserMetadata::new(),
                    owning_target: Some("svc".into()),
                    access_mode: None,
                    visible: None,
                    realm: self.reported.map(str::to_owned),
                }],
                updates: false,
            },
            None,
        ))
    }
}

/// How many WARN events `logs` holds that name the foreign-realm entry's kind.
fn realm_warnings(logs: &ThreadLogs) -> usize {
    logs.events_at(tracing::Level::WARN)
        .iter()
        .filter(|event| event.field_text("kind") == Some(FOREIGN))
        .count()
}

async fn stack(updates: Vec<RootInfoChange>, reported: Option<&'static str>) -> Stack {
    let layer = Arc::new(ServicesLayer {
        updates: Mutex::new(Some(Box::pin(futures::stream::iter(
            updates.into_iter().map(Ok),
        )))),
        reported,
    });
    Stack::builder("svc")
        .attach("svc", layer)
        .build()
        .await
        .expect("a stack over one attached layer builds")
}

#[tokio::test]
async fn root_info_for_stamps_services_from_the_publishing_connection() {
    for reported in [Some(REPORTED_REALM), None] {
        root_info_for_stamps(reported).await;
    }
}

async fn root_info_for_stamps(reported: Option<&'static str>) {
    let logs = ThreadLogs::start();
    let stack = stack(Vec::new(), reported).await;
    let info = stack
        .root_info_for(
            &Url::parse("test://svc/live.usd").unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .unwrap();
    assert_stamped(&info, reported);
    assert_eq!(realm_warnings(&logs), 1);
}

#[tokio::test]
async fn list_address_roots_stamps_the_snapshot_and_every_update_frame() {
    for reported in [Some(REPORTED_REALM), None] {
        list_address_roots_stamps(reported).await;
    }
}

async fn list_address_roots_stamps(reported: Option<&'static str>) {
    let logs = ThreadLogs::start();
    let stack = stack(
        vec![
            RootInfoChange::Added(vec![root("test://svc/a/", reported)]),
            RootInfoChange::Updated(vec![root("test://svc/b/", reported)]),
            RootInfoChange::Removed(vec![root("test://svc/c/", reported)]),
            RootInfoChange::Snapshot(vec![root("test://svc/d/", reported)]),
        ],
        reported,
    )
    .await;
    let (snapshot, updates) = stack
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(snapshot.roots.len(), 1);
    assert_stamped(&snapshot.roots[0], reported);
    assert_eq!(realm_warnings(&logs), 1);

    let frames: Vec<RootInfoChange> = updates
        .expect("the update stream passes through")
        .map(|frame| frame.unwrap())
        .collect()
        .await;
    assert_eq!(frames.len(), 4);
    for frame in &frames {
        let (RootInfoChange::Added(roots)
        | RootInfoChange::Updated(roots)
        | RootInfoChange::Removed(roots)
        | RootInfoChange::Snapshot(roots)) = frame;
        assert_eq!(roots.len(), 1);
        assert_stamped(&roots[0], reported);
    }
    assert!(matches!(frames[0], RootInfoChange::Added(_)));
    assert!(matches!(frames[1], RootInfoChange::Updated(_)));
    assert!(matches!(frames[2], RootInfoChange::Removed(_)));
    assert_eq!(realm_warnings(&logs), 5);
}
