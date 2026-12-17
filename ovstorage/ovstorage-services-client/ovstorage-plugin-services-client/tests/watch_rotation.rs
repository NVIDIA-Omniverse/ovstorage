// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! An open directory watch follows the connection's bearer.
//!
//! A gRPC stream keeps the headers it was opened with, so a watch opened on a
//! bearer the service later stops accepting would end even though the host
//! installed a successor. These tests drive the real layer against the
//! loopback fakes in `support`, on a direct and a discovery connection, and
//! check that the watch moves to each installed bearer, preserving continuity
//! for same-principal refreshes and signaling `Lapsed` when the principal may
//! change or the move cannot keep continuity.

mod support;

use ovstorage_plugin::{ErrorCode, RedactedUrl, Url};
use std::time::Duration;

use support::{
    Deployment, Route, assert_no_line_contains, bearer, captured_events, client_credentials,
    close_watch, drain, expect_created, expect_lapsed, m2m_bearer, watch,
};

const PREFIX: &str = "omni://direct/root/watched/";

const BEARER_A: &str = "rotation-bearer-a";
const BEARER_B: &str = "rotation-bearer-b";
const BEARER_C: &str = "rotation-bearer-c";
/// Every bearer these tests hand the layer; none may reach a log line.
const BEARERS: &[&str] = &[BEARER_A, BEARER_B, BEARER_C];

/// Long enough for a bridge that was going to act on an install to have done so.
const SETTLE: Duration = Duration::from_millis(400);

fn file(name: &str) -> String {
    format!("{PREFIX}{name}.usd")
}

/// Open a watch on `BEARER_A` and read `e1` from it.
async fn watching_after_e1(route: Route) -> (Deployment, ovstorage_plugin::ChangeStream) {
    captured_events();
    let deployment = Deployment::start(route, BEARER_A).await;
    let stream = watch(deployment.layer.as_ref(), PREFIX).await;
    let opened = deployment
        .notifications
        .wait_for_subscription(BEARER_A, None)
        .await;
    assert!(opened.watches(PREFIX));
    deployment.notifications.publish(&file("e1"));
    let stream = expect_created(stream, &file("e1")).await;
    (deployment, stream)
}

async fn watch_survives_rotation_then_old_token_revoked(route: Route) {
    let (deployment, stream) = watching_after_e1(route).await;
    let feed = &deployment.notifications;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    let token_after_e1 = on_a.issued_token.clone();

    deployment.rotate(BEARER_B).await;
    let on_b = feed
        .wait_for_subscription(BEARER_B, Some(&token_after_e1))
        .await;
    assert!(on_b.watches(PREFIX));
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client(), "the client drops the old stream");

    feed.revoke(BEARER_A);
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    // Nothing slipped in after e2: the next item is the next event.
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;
    assert!(!on_b.is_closed());
    assert_eq!(feed.subscriptions().len(), 2, "{:?}", feed.attempts());

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_survives_rotation_then_old_token_revoked_direct() {
    watch_survives_rotation_then_old_token_revoked(Route::Direct).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_survives_same_identity_refresh_then_old_token_revoked_discovery() {
    captured_events();
    let refresh = "rotation-continuity-refresh-token";
    let fresh = m2m_bearer("svc-client");
    use ovstorage_plugin::{AuthEvent, AuthenticateRequest, InteractiveAuthCapability, Request};
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, ResponseTemplate};

    let deployment = Deployment::start(Route::Discovery, BEARER_A).await;
    let oidc = deployment.discovery.as_ref().unwrap();
    let base = oidc.uri();
    Mock::given(method("GET"))
        .and(path("/oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": base,
            "token_endpoint": format!("{base}/token"),
            "device_authorization_endpoint": format!("{base}/device"),
        })))
        .with_priority(1)
        .mount(oidc)
        .await;
    Mock::given(method("POST"))
        .and(path("/device"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "refresh-continuity-device",
            "user_code": "CODE", "verification_uri": format!("{base}/login"),
            "expires_in": 300, "interval": 1,
        })))
        .mount(oidc)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("device_code="))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": BEARER_A, "token_type": "Bearer",
            "expires_in": 3600, "refresh_token": refresh,
        })))
        .with_priority(1)
        .expect(1)
        .mount(oidc)
        .await;
    // Plugin-owned OAuth recovery comes from sign-in, not a host-owned bundle:
    // the latter deliberately ignores any incidental refresh token.
    let events = deployment
        .layer
        .authenticate_connection(
            Request::new(AuthenticateRequest {
                key: deployment.key.clone(),
                capability: InteractiveAuthCapability::Headless,
                auto_open_browser: false,
            }),
            None,
        )
        .await
        .unwrap();
    let events = tokio::task::spawn_blocking(move || events.collect::<Vec<_>>())
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Ok(AuthEvent::Succeeded { .. }))),
        "{events:?}"
    );
    let feed = &deployment.notifications;
    let stream = watch(deployment.layer.as_ref(), PREFIX).await;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    feed.publish(&file("e1"));
    let stream = expect_created(stream, &file("e1")).await;
    let token_after_e1 = on_a.issued_token.clone();

    // A refused second watch drives OAuth recovery while the original stream stays live.
    feed.reject_new_opens(BEARER_A);
    let trigger_prefix = format!("{}refresh-trigger/", support::ROOT);
    let trigger = watch(deployment.layer.as_ref(), &trigger_prefix).await;
    assert!(
        feed.attempts().iter().any(|attempt| {
            attempt.bearer == bearer(BEARER_A)
                && attempt.refused_with == Some(tonic::Code::Unauthenticated)
        }),
        "the second watch triggers a same-identity refresh: {:?}",
        feed.attempts()
    );
    let on_b = feed
        .wait_for_subscription(&fresh, Some(&token_after_e1))
        .await;
    assert!(on_b.watches(PREFIX));
    assert_eq!(on_b.issued_token, token_after_e1);
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client(), "the refresh moves the live watch");
    close_watch(trigger, feed, &trigger_prefix).await;

    feed.revoke(BEARER_A);
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;
    assert!(!on_b.is_closed());
    assert_eq!(feed.subscriptions().len(), 3, "{:?}", feed.attempts());

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_eq!(deployment.count_grant_posts("refresh_token").await, 1);
    assert_no_line_contains(&[BEARER_A, refresh, &fresh, "refresh-continuity-device"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_discovery_credentials_move_the_watch_without_the_previous_principals_token() {
    let (deployment, stream) = watching_after_e1(Route::Discovery).await;
    let feed = &deployment.notifications;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;

    deployment.rotate(BEARER_B).await;
    let stream = expect_lapsed(stream).await;
    let on_b = feed.wait_for_subscription(BEARER_B, None).await;
    assert!(on_b.watches(PREFIX));
    assert_ne!(on_b.issued_token, on_a.issued_token);
    assert!(
        feed.attempts()
            .iter()
            .filter(|attempt| attempt.bearer == bearer(BEARER_B))
            .all(|attempt| attempt.reconnect_token.is_none()),
        "an explicit update may change accounts and must not reuse its predecessor's queue"
    );
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client());
    feed.revoke(BEARER_A);
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_lapses_when_reconnect_token_refused() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    feed.refuse_reconnect_tokens();

    deployment.rotate(BEARER_B).await;
    let fresh = feed.wait_for_subscription(BEARER_B, None).await;
    assert!(fresh.watches(PREFIX));
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client(), "the client drops the old stream");
    assert!(
        feed.attempts().iter().any(|attempt| {
            attempt.bearer == bearer(BEARER_B)
                && attempt.reconnect_token.is_some()
                && attempt.refused_with == Some(tonic::Code::InvalidArgument)
        }),
        "the move offered the token first: {:?}",
        feed.attempts()
    );

    feed.revoke(BEARER_A);
    let stream = expect_lapsed(stream).await;
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_without_rotation_ends_auth_required() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;

    feed.revoke(BEARER_A);
    let items = drain(stream).await;
    assert_eq!(items.len(), 1, "{items:?}");
    match &items[0] {
        Err(error) => assert_eq!(error.code(), ErrorCode::AuthRequired, "{error:?}"),
        Ok(event) => panic!("expected AuthRequired, got {event:?}"),
    }
    assert_eq!(feed.subscriptions().len(), 1);
    assert_eq!(feed.attempts().len(), 1, "{:?}", feed.attempts());

    let redacted = RedactedUrl(&Url::parse(PREFIX).unwrap()).to_string();
    let warnings: Vec<String> = captured_events()
        .lines()
        .iter()
        .filter(|line| {
            line.starts_with("WARN ovstorage::services_client ")
                && line.contains("directory watch ended")
                && line.contains(&format!("prefix={redacted}"))
                && line.contains("code=AuthRequired")
        })
        .cloned()
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_falls_back_to_resubscribe_when_replacement_fails() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    feed.fail_next_opens(BEARER_B, 1);

    deployment.rotate(BEARER_B).await;
    feed.wait_for("the move tries bearer B", |_| {
        feed.attempts().iter().any(|attempt| {
            attempt.bearer == bearer(BEARER_B)
                && attempt.refused_with == Some(tonic::Code::Unavailable)
        })
    })
    .await;

    // The watch stays on A, which keeps delivering.
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    assert!(!on_a.is_closed());
    let token_after_e2 = on_a.issued_token.clone();

    feed.revoke(BEARER_A);
    let on_b = feed
        .wait_for_subscription(BEARER_B, Some(&token_after_e2))
        .await;
    assert!(on_b.watches(PREFIX));
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;
    feed.publish(&file("e4"));
    let stream = expect_created(stream, &file("e4")).await;
    assert!(
        on_a.is_closed() && !on_a.closed_by_client(),
        "A was revoked"
    );

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn back_to_back_rotations_end_on_the_latest_bearer() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;

    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    let held_b = feed.hold_next_open(BEARER_B);
    let held_c = feed.hold_next_open(BEARER_C);

    // C is installed while the move to B is still opening.
    deployment.rotate(BEARER_B).await;
    held_b.arrived().await;
    deployment.rotate(BEARER_C).await;
    // Each held open leaves exactly one consumer on the queue, so the event
    // published meanwhile reaches the watch through the outgoing stream.
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    held_b.release();
    let on_b = feed
        .wait_for_subscription(BEARER_B, Some(&on_a.issued_token))
        .await;
    on_a.wait_closed().await;
    held_c.arrived().await;
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;
    held_c.release();
    feed.wait_for_subscription(BEARER_C, Some(&on_a.issued_token))
        .await;
    on_b.wait_closed().await;
    assert!(on_a.closed_by_client() && on_b.closed_by_client());
    tokio::time::sleep(SETTLE).await;
    let open = feed.open_subscriptions();
    assert_eq!(open.len(), 1, "{:?}", feed.attempts());
    assert_eq!(open[0].bearer, bearer(BEARER_C));
    feed.revoke(BEARER_A);
    feed.revoke(BEARER_B);

    // The next items are the next events: nothing was delivered twice.
    feed.publish(&file("e4"));
    let stream = expect_created(stream, &file("e4")).await;
    feed.publish(&file("e5"));
    let stream = expect_created(stream, &file("e5")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_after_a_reactive_resume_keeps_continuity() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;
    let token_after_e1 = feed
        .wait_for_subscription(BEARER_A, None)
        .await
        .issued_token;
    feed.fail_next_opens(BEARER_B, 1);

    deployment.rotate(BEARER_B).await;
    feed.wait_for("the move tries bearer B", |_| {
        feed.attempts().iter().any(|attempt| {
            attempt.bearer == bearer(BEARER_B)
                && attempt.refused_with == Some(tonic::Code::Unavailable)
        })
    })
    .await;
    feed.revoke(BEARER_A);
    let on_b = feed
        .wait_for_subscription(BEARER_B, Some(&token_after_e1))
        .await;

    // No frame since the resume: the token it resumed from still names the
    // watch's place, so the next rotation moves with it.
    deployment.rotate(BEARER_C).await;
    feed.wait_for_subscription(BEARER_C, Some(&token_after_e1))
        .await;
    on_b.wait_closed().await;
    assert!(on_b.closed_by_client(), "the client drops B's stream");

    feed.revoke(BEARER_B);
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_watch_lapses_when_its_old_bearer_is_refused_first() {
    captured_events();
    let deployment = Deployment::start(Route::Direct, BEARER_A).await;
    let feed = &deployment.notifications;
    let stream = watch(deployment.layer.as_ref(), PREFIX).await;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;

    // No frame yet, so no token to resume from: the watch stays on A, and
    // nothing reaches B until A is refused.
    deployment.rotate(BEARER_B).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(feed.attempts().len(), 1, "{:?}", feed.attempts());
    feed.revoke(BEARER_A);
    let stream = expect_lapsed(stream).await;
    feed.wait_for_subscription(BEARER_B, None).await;
    assert!(on_a.is_closed());
    feed.publish(&file("e1"));
    let stream = expect_created(stream, &file("e1")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_handed_to_the_old_stream_during_the_move_is_delivered() {
    let (deployment, stream) = watching_after_e1(Route::Direct).await;
    let feed = &deployment.notifications;
    let on_a = feed.wait_for_subscription(BEARER_A, None).await;
    let held = feed.hold_next_open(BEARER_B);

    deployment.rotate(BEARER_B).await;
    held.arrived().await;
    // Only A consumes the queue while B's open is held, so e2 goes to A.
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;
    held.release();
    feed.wait_for_subscription(BEARER_B, Some(&on_a.issued_token))
        .await;
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client(), "the client drops the old stream");

    feed.publish(&file("e3"));
    let stream = expect_created(stream, &file("e3")).await;
    feed.publish(&file("e4"));
    let stream = expect_created(stream, &file("e4")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(BEARERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_client_credentials_move_the_watch_without_its_token() {
    captured_events();
    let secrets = [
        m2m_bearer("rotation-client-a"),
        m2m_bearer("rotation-client-b"),
        "rotation-client-a-secret".to_owned(),
        "rotation-client-b-secret".to_owned(),
    ];
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let deployment = Deployment::start_with(
        Route::Discovery,
        client_credentials("rotation-client-a", "rotation-client-a-secret"),
    )
    .await;
    let feed = &deployment.notifications;
    let stream = watch(deployment.layer.as_ref(), PREFIX).await;
    let on_a = feed
        .wait_for_subscription(&m2m_bearer("rotation-client-a"), None)
        .await;
    feed.publish(&file("e1"));
    let stream = expect_created(stream, &file("e1")).await;

    // Another client is another principal: its bearer must not resume A's queue.
    deployment
        .update(client_credentials(
            "rotation-client-b",
            "rotation-client-b-secret",
        ))
        .await;
    let stream = expect_lapsed(stream).await;
    let on_b = feed
        .wait_for_subscription(&m2m_bearer("rotation-client-b"), None)
        .await;
    assert!(on_b.watches(PREFIX));
    assert!(
        feed.attempts()
            .iter()
            .filter(|attempt| attempt.bearer == bearer(&m2m_bearer("rotation-client-b")))
            .all(|attempt| attempt.reconnect_token.is_none()),
        "no attempt on client B's bearer offers A's token: {:?}",
        feed.attempts()
    );
    on_a.wait_closed().await;
    assert!(on_a.closed_by_client());
    feed.publish(&file("e2"));
    let stream = expect_created(stream, &file("e2")).await;

    close_watch(stream, feed, PREFIX).await;
    assert!(feed.open_subscriptions().is_empty());
    assert_no_line_contains(&secrets);
}

/// Recovery re-drives the `client_credentials` grant and retries the open.
/// A host-supplied bearer is host-owned and is not refreshed, as covered by
/// `watch_without_rotation_ends_auth_required`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_opened_on_a_refused_bearer_is_refreshed_and_retried() {
    captured_events();
    let deployment = Deployment::start_with(
        Route::Discovery,
        client_credentials("svc-client", "svc-secret"),
    )
    .await;
    let feed = &deployment.notifications;
    let fresh = m2m_bearer("svc-client");
    feed.refuse_next_opens(&fresh, 1);
    let grants_before_open = deployment.count_grant_posts("client_credentials").await;

    let stream = watch(deployment.layer.as_ref(), PREFIX).await;
    let opened = feed.wait_for_subscription(&fresh, None).await;
    assert!(opened.watches(PREFIX));
    let attempts = feed.attempts();
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    assert_eq!(attempts[0].bearer, bearer(&fresh));
    assert_eq!(attempts[0].refused_with, Some(tonic::Code::Unauthenticated));
    assert_eq!(attempts[1].bearer, bearer(&fresh));
    assert_eq!(attempts[1].refused_with, None);
    assert_eq!(
        deployment.count_grant_posts("client_credentials").await,
        grants_before_open + 1,
        "recovering the refused open performs exactly one client-credentials grant"
    );
    feed.publish(&file("e1"));
    let stream = expect_created(stream, &file("e1")).await;

    close_watch(stream, feed, PREFIX).await;
    assert_no_line_contains(&["svc-secret", &fresh]);
}

/// Every watch of one folder shares one service subscription, through the real
/// layer, and each is a push stream, so the plugin boundary drives it as a
/// task rather than spending a thread on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watches_of_one_folder_share_one_subscription_and_are_pushed() {
    captured_events();
    let deployment = Deployment::start(Route::Direct, BEARER_A).await;
    let first = watch(deployment.layer.as_ref(), PREFIX).await;
    let second = watch(deployment.layer.as_ref(), PREFIX).await;
    assert!(first.is_push() && second.is_push());
    deployment
        .notifications
        .wait_for_subscription(BEARER_A, None)
        .await;
    tokio::time::sleep(SETTLE).await;
    let open: Vec<_> = deployment
        .notifications
        .open_subscriptions()
        .into_iter()
        .filter(|subscription| subscription.watches(PREFIX))
        .collect();
    assert_eq!(open.len(), 1, "one subscription for the folder");

    deployment.notifications.publish(&file("shared"));
    let first = expect_created(first, &file("shared")).await;
    let second = expect_created(second, &file("shared")).await;
    drop((first, second));
}
