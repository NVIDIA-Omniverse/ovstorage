// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Direct-endpoint directory watches through the real layer.
//!
//! Separate capabilities and notification servers bind real loopback ports:
//! the claim under test is that the configured notification address is dialed.
//! An injected duplex channel would bypass that address selection.

mod support;

use std::collections::HashMap;
use std::time::Duration;

use ovstorage_plugin::connection::{
    ConnectionAuthDriver, Expect, GrantPolicy, Obtained, PersistOutcome, WriteKind,
};
use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin::{
    ChangeKindSet, ConfigValue, Connection, ConnectionAuthState, ConnectionId, ConnectionKey,
    ConnectionSource, ErrorCode, Extensions, InteractiveAuthCapability, LayerHandle, Request,
    UpdateConnectionCredentialsRequest,
};
use ovstorage_plugin_services_client::auth::DiscoveryState;
use ovstorage_plugin_services_client::config;
use ovstorage_plugin_services_client::driver::OmniverseStorageDriver;
use ovstorage_plugin_services_client::transport::OmniverseStorageTransport;
use ovstorage_services_protos::nvidia::omniverse::notifications::consumer::v1beta as notif;
use support::{
    DEADLINE, FakeNotifications, RC_GREEDY_REFUSAL, ROOT, Subscription, captured_events,
    close_watch, expect_created, spawn_capabilities_server,
    spawn_greedy_rejecting_notification_server, spawn_notification_server, watch, watch_with,
};
use tokio::time::timeout;

const PREFIX_A: &str = "omni://direct/root/a/";
const PREFIX_B: &str = "omni://direct/root/b/";

/// Wait for `count` subscriptions, then settle so an extra one has time to
/// arrive before the count is checked.
async fn subscriptions(server: &FakeNotifications, count: usize) -> Vec<Subscription> {
    server
        .wait_for("subscriptions reach the notification endpoint", |seen| {
            seen.len() >= count
        })
        .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let seen = server.subscriptions();
    assert_eq!(seen.len(), count, "unexpected extra subscription");
    seen
}

async fn direct_watch_layer(
    cap_authority: &str,
    notif_authority: Option<&str>,
    token: &str,
) -> LayerHandle {
    let mut config = HashMap::from([(
        "address".into(),
        ConfigValue::String(format!("grpc://{cap_authority}")),
    )]);
    if let Some(authority) = notif_authority {
        config.insert(
            config::NOTIFICATION_ADDRESS_KEY.into(),
            ConfigValue::String(format!("grpc://{authority}")),
        );
    }
    support::connected_layer("direct-watch", config, token)
        .await
        .0
}

// The synchronous iterator is read on a blocking worker. The test runtime must
// keep driving h2 while the bridge's own runtime polls the response stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_connection_with_a_notification_address_advertises_watch() {
    captured_events();
    let (cap, capabilities) = spawn_capabilities_server().await;
    let (notif, _) = spawn_notification_server().await;
    for notification_address in [Some(notif.as_str()), None] {
        let layer = direct_watch_layer(&cap, notification_address, "first-token").await;
        let (snapshot, _updates) = layer
            .list_address_roots(&Extensions::default(), None)
            .await
            .expect("published roots");
        assert_eq!(snapshot.roots.len(), 1);
        let root = &snapshot.roots[0];
        assert_eq!(root.root.as_str(), ROOT);
        let watch_enabled = notification_address.is_some();
        assert_eq!(root.capabilities.supports_watch_directory, watch_enabled);
        assert_eq!(
            root.capabilities.watch_directory_kinds,
            ChangeKindSet {
                created: watch_enabled,
                deleted: watch_enabled,
                modified: false,
                metadata_changed: false,
            },
        );
    }
    assert!(
        capabilities
            .bearers
            .lock()
            .unwrap()
            .contains(&Some("Bearer first-token".into()))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_reaches_the_configured_endpoint_and_delivers() {
    captured_events();
    let (cap, _) = spawn_capabilities_server().await;
    let (notif, notifications) = spawn_notification_server().await;
    assert_ne!(cap, notif);
    let layer = direct_watch_layer(&cap, Some(&notif), "first-token").await;
    let stream = watch(layer.as_ref(), PREFIX_A).await;
    let seen = subscriptions(&notifications, 1).await;
    let subscription = &seen[0];
    assert_eq!(subscription.bearer.as_deref(), Some("Bearer first-token"));
    assert!(subscription.resource_ids.contains(&PREFIX_A.to_owned()));
    let address = "omni://direct/root/a/file.usd";
    notifications.publish(address);
    let stream = expect_created(stream, address).await;
    close_watch(stream, &notifications, PREFIX_A).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_subscribers_remain_independent() {
    captured_events();
    let (cap, _) = spawn_capabilities_server().await;
    let (notif, notifications) = spawn_notification_server().await;
    let layer = direct_watch_layer(&cap, Some(&notif), "first-token").await;
    let stream_a = watch(layer.as_ref(), PREFIX_A).await;
    let stream_b = watch(layer.as_ref(), PREFIX_B).await;
    let seen = subscriptions(&notifications, 2).await;
    let subscription_a = seen
        .iter()
        .find(|subscription| subscription.resource_ids.contains(&PREFIX_A.to_owned()))
        .expect("subscription for a");
    let subscription_b = seen
        .iter()
        .find(|subscription| subscription.resource_ids.contains(&PREFIX_B.to_owned()))
        .expect("subscription for b");
    assert_ne!(subscription_a.resource_ids, subscription_b.resource_ids);
    for subscription in &seen {
        assert_eq!(subscription.bearer.as_deref(), Some("Bearer first-token"));
    }

    let address_b = "omni://direct/root/b/first.usd";
    notifications.publish(address_b);
    let stream_b = expect_created(stream_b, address_b).await;
    let address_a = "omni://direct/root/a/first.usd";
    notifications.publish(address_a);
    let stream_a = expect_created(stream_a, address_a).await;

    close_watch(stream_a, &notifications, PREFIX_A).await;
    assert!(!subscription_b.is_closed());
    let address_b = "omni://direct/root/b/second.usd";
    notifications.publish(address_b);
    let stream_b = expect_created(stream_b, address_b).await;
    assert!(!subscription_b.is_closed());
    close_watch(stream_b, &notifications, PREFIX_B).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_bearer_rides_new_notification_subscriptions() {
    let events = captured_events();
    let (cap, capabilities) = spawn_capabilities_server().await;
    let (notif, notifications) = spawn_notification_server().await;
    let layer = direct_watch_layer(&cap, Some(&notif), "first-token").await;
    let stream_a = watch(layer.as_ref(), PREFIX_A).await;
    let seen = subscriptions(&notifications, 1).await;
    let subscription_a = &seen[0];
    assert_eq!(subscription_a.bearer.as_deref(), Some("Bearer first-token"));

    let (connections, _updates) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .expect("the direct connection is registered");
    assert_eq!(connections.connections.len(), 1);
    let rotated = timeout(
        DEADLINE,
        layer.update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "direct-watch".into(),
                    id: connections.connections[0].id.clone(),
                },
                credentials: oauth_bundle("second-token", None, None),
            }),
            None,
        ),
    )
    .await
    .expect("rotation completes within five seconds")
    .expect("the host can replace its access token");
    assert!(matches!(
        rotated.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(rotated.current_addresses, vec![ROOT.parse().unwrap()]);

    let stream_b = watch(layer.as_ref(), PREFIX_B).await;
    // A watch that holds no reconnect token yet stays on its stream until a
    // frame gives it one, so the new watch is the only new subscription.
    let seen = subscriptions(&notifications, 2).await;
    let subscription_b = seen.last().unwrap();
    assert_eq!(
        subscription_b.bearer.as_deref(),
        Some("Bearer second-token")
    );
    assert!(subscription_b.watches(PREFIX_B));

    let address_a = "omni://direct/root/a/after-rotation.usd";
    notifications.publish(address_a);
    let stream_a = expect_created(stream_a, address_a).await;
    // Its first frame lets the open watch move to the installed bearer.
    let moved_a = notifications
        .wait_for_subscription("second-token", Some(&subscription_a.issued_token))
        .await;
    assert!(moved_a.watches(PREFIX_A));
    subscription_a.wait_closed().await;
    assert!(subscription_a.closed_by_client());
    let address_b = "omni://direct/root/b/after-rotation.usd";
    notifications.publish(address_b);
    let stream_b = expect_created(stream_b, address_b).await;
    let address_a = "omni://direct/root/a/after-move.usd";
    notifications.publish(address_a);
    let stream_a = expect_created(stream_a, address_a).await;

    // Verification uses a candidate token; the re-list reads the live cell.
    // Seeing the successor twice proves that storage uses the installed token.
    assert!(
        capabilities
            .bearers
            .lock()
            .unwrap()
            .iter()
            .filter(|bearer| bearer.as_deref() == Some("Bearer second-token"))
            .count()
            >= 2
    );
    close_watch(stream_a, &notifications, PREFIX_A).await;
    close_watch(stream_b, &notifications, PREFIX_B).await;

    let events = events.lines();
    assert!(
        events
            .iter()
            .any(|line| line.contains(&cap) && line.contains("direct_watch=true")),
        "the transport's diagnostic must be captured before checking for secrets"
    );
    for line in events.iter() {
        assert!(!line.contains("first-token") && !line.contains("second-token"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_direct_watch_path_owns_no_oauth_and_stores_nothing() {
    let events = captured_events();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let auth_server = wiremock::MockServer::builder()
        .listener(listener)
        .start()
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&auth_server)
        .await;
    reqwest::get(format!("{}/probe", auth_server.uri()))
        .await
        .expect("the HTTP request counter is live")
        .error_for_status()
        .unwrap();
    assert_eq!(auth_server.received_requests().await.unwrap().len(), 1);

    let authority = auth_server.address().to_string();
    let location = config::service_location(&HashMap::from([
        (
            "address".into(),
            ConfigValue::String(format!("grpc://{authority}")),
        ),
        (
            config::NOTIFICATION_ADDRESS_KEY.into(),
            ConfigValue::String(format!("grpc://{authority}")),
        ),
    ]))
    .expect("both direct endpoints parse");
    assert!(location.has_notification_endpoint());
    let state = DiscoveryState::new("default");
    let transport = OmniverseStorageTransport::new(location, state.clone(), None).unwrap();
    let driver =
        OmniverseStorageDriver::new(None, state, transport, reqwest::Client::new(), "", false)
            .unwrap();
    // Supply an expiry and refresh token so stripping expiry and declining
    // persistence cannot pass merely because the input lacks those fields.
    let supplied = oauth_bundle(
        "host-watch-token",
        Some("host-watch-refresh-token"),
        Some(std::time::SystemTime::now() + Duration::from_secs(3600)),
    );
    let obtained = driver
        .obtain(&supplied, GrantPolicy::AllowConsuming, None)
        .await
        .expect("the host's access token requires no OAuth grant");
    assert!(matches!(
        obtained,
        Obtained::Bearer {
            expires_at: None,
            ..
        }
    ));
    assert_eq!(driver.stable_id(), None);
    assert!(driver.load_stored_credentials().await.unwrap().is_none());
    let persisted = driver
        .persist_stored_credentials(
            &supplied,
            Expect::Absent,
            WriteKind::SignIn,
            driver.identity_gen(),
        )
        .await
        .expect("direct credentials are not persisted");
    assert!(matches!(persisted, PersistOutcome::NotPersistable));
    assert!(driver.load_stored_credentials().await.unwrap().is_none());
    driver.delete_credentials().await.unwrap();

    let err = driver
        .refresh(&supplied, None, driver.identity_gen())
        .await
        .expect_err("the host owns refresh");
    assert_eq!(err.code(), ErrorCode::Unsupported);
    for capability in [
        InteractiveAuthCapability::None,
        InteractiveAuthCapability::Headless,
        InteractiveAuthCapability::Browser,
    ] {
        let connection = Connection {
            id: ConnectionId("direct-watch".into()),
            backend_kind: config::KIND.into(),
            display_name: "direct-watch".into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: ovstorage_plugin::Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: Default::default(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        };
        let err = driver
            .interactive(connection, capability, None)
            .await
            .err()
            .expect("direct endpoints have no interactive auth flow");
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }
    assert_eq!(
        auth_server.received_requests().await.unwrap().len(),
        1,
        "only the liveness probe may reach the HTTP server"
    );
    let events = events.lines();
    assert!(events.iter().any(|line| line.contains(&authority)));
    for line in events.iter() {
        assert!(!line.contains("host-watch-token") && !line.contains("host-watch-refresh-token"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recursive_watch_returns_unsupported_before_rpc() {
    captured_events();
    let (cap, _) = spawn_capabilities_server().await;
    let (notif, notifications) = spawn_greedy_rejecting_notification_server().await;
    let layer = direct_watch_layer(&cap, Some(&notif), "first-token").await;
    let err = match watch_with(layer.as_ref(), PREFIX_A, true).await {
        Ok(_) => panic!("a recursive watch must be refused"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::Unsupported, "{err}");
    assert!(err.message().contains("recursive"), "{err}");
    assert!(err.message().contains("non-recursively"), "{err}");
    assert_eq!(
        notifications.requests(),
        0,
        "the refusal must not reach the notification consumer"
    );

    // The zero above is read from a live fixture: a deep-prefix filter sent to
    // it directly is counted and refused the way RC refuses it.
    let mut client = notif::event_consumer_service_client::EventConsumerServiceClient::connect(
        format!("http://{notif}"),
    )
    .await
    .expect("the fixture accepts a direct client");
    let request = notif::ConsumeNonDurableEventsRequest {
        filter_groups: vec![notif::FilterGroup {
            event_type: "omni.storage.created".into(),
            filters: vec![notif::ResourceFilter {
                filter_type: notif::resource_filter::FilterType::StartsWithGreedy as i32,
                resource_id: PREFIX_A.into(),
            }],
        }],
        ..Default::default()
    };
    let status = timeout(
        DEADLINE,
        client.consume_non_durable_events(futures::stream::once(async move { request })),
    )
    .await
    .expect("the fixture answers within five seconds")
    .expect_err("the fixture refuses a greedy filter");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.message(), RC_GREEDY_REFUSAL);
    assert_eq!(notifications.requests(), 1);
    assert!(notifications.subscriptions().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_recursive_watch_unchanged_against_greedy_rejecting_consumer() {
    captured_events();
    let (cap, _) = spawn_capabilities_server().await;
    let (notif, notifications) = spawn_greedy_rejecting_notification_server().await;
    let layer = direct_watch_layer(&cap, Some(&notif), "first-token").await;
    let stream = watch_with(layer.as_ref(), PREFIX_A, false)
        .await
        .expect("a non-recursive watch opens");
    let seen = subscriptions(&notifications, 1).await;
    let subscription = &seen[0];
    assert!(subscription.resource_ids.contains(&PREFIX_A.to_owned()));
    let lazy = notif::resource_filter::FilterType::StartsWithLazy as i32;
    assert!(
        !subscription.filter_types.is_empty()
            && subscription.filter_types.iter().all(|kind| *kind == lazy),
        "every filter must be STARTS_WITH_LAZY, got {:?}",
        subscription.filter_types
    );
    let address = "omni://direct/root/a/file.usd";
    notifications.publish(address);
    let stream = expect_created(stream, address).await;
    close_watch(stream, &notifications, PREFIX_A).await;
}
