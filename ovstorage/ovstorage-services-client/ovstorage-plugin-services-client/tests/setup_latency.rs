// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connection setup time does not grow with the number of published roots,
//! and a stalled setup call does not spend the caller's whole budget.
mod support;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ovstorage_plugin::connection::{ConnectionAuthDriver, GrantPolicy};
use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin::{
    AddressVisibility, AuthReason, BackendFactory, Capabilities, ConfigValue, ConnectionAuthState,
    ConnectionRequest, ErrorCode, Extensions, LayerConnectionRequest, LayerHandle, Request,
};
use ovstorage_plugin_services_client::auth::DiscoveryState;
use ovstorage_plugin_services_client::backend::OmniverseStorageBackend;
use ovstorage_plugin_services_client::config;
use ovstorage_plugin_services_client::driver::OmniverseStorageDriver;
use ovstorage_plugin_services_client::factory::connection_capabilities;
use ovstorage_plugin_services_client::layer::OmniverseStorageLayerFactory;
use ovstorage_plugin_services_client::setup::{ROOT_PROBE_CONCURRENCY, SETUP_CALL_DEADLINE};
use ovstorage_plugin_services_client::transport::OmniverseStorageTransport;
use ovstorage_services_protos::nvidia::omniverse::storage::filefolder::v1alpha as ff;
use support::{
    FakeCapabilities, FakeStorageObjects, Probe, ProbeAnswer, deployment_with_capabilities,
};

/// How long the scripted service takes to answer each capability probe.
const PROBE_DELAY: Duration = Duration::from_millis(250);

/// Kit's bound on one add; the test's own bound, so a regression fails with
/// a measured duration rather than a hang.
const HOST_BUDGET: Duration = Duration::from_secs(60);

/// What one add measured.
struct Added {
    layer: LayerHandle,
    elapsed: Duration,
    connection_id: String,
}

/// A layer named `name`, and the request that adds a connection to `config`
/// to it with a host-supplied bearer.
async fn layer_and_request(
    name: &str,
    config: HashMap<String, ConfigValue>,
) -> (LayerHandle, Request<LayerConnectionRequest>) {
    let layer = OmniverseStorageLayerFactory::default()
        .create_backend(name, &HashMap::new(), None)
        .await
        .expect("create layer");
    let request = Request::new(LayerConnectionRequest {
        target: name.into(),
        connection: ConnectionRequest {
            backend_kind: config::KIND.into(),
            config,
            credentials: oauth_bundle("token", None, None),
            persist: false,
            display_name: None,
        },
    });
    (layer, request)
}

/// Add one connection to `config` and time the add.
async fn timed_add(name: &str, config: HashMap<String, ConfigValue>) -> Added {
    let (layer, request) = layer_and_request(name, config).await;
    let started = Instant::now();
    let connection = tokio::time::timeout(HOST_BUDGET, layer.add_connection(request, None))
        .await
        .expect("the add finishes within the host's budget")
        .expect("add connection");
    let elapsed = started.elapsed();
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    Added {
        layer,
        elapsed,
        connection_id: connection.id.0,
    }
}

/// A deployment publishing `roots` top-level addresses named
/// `omni://direct/{prefix}-{index}/`, whose probes answer after
/// [`PROBE_DELAY`] as `script` says for the root's index.
async fn deployment(
    prefix: &'static str,
    roots: usize,
    script: impl Fn(Probe, usize) -> ProbeAnswer + Send + Sync + 'static,
) -> (HashMap<String, ConfigValue>, FakeStorageObjects) {
    let objects = FakeStorageObjects::new("identity", "identity", "https://origin.example/o", 0);
    objects.script_probes(PROBE_DELAY, move |probe, address| {
        let index = address
            .trim_end_matches('/')
            .rsplit('-')
            .next()
            .and_then(|index| index.parse().ok())
            .unwrap_or_else(|| panic!("{address} is not a scripted root"));
        script(probe, index)
    });
    let capabilities = FakeCapabilities::default();
    *capabilities.top_level_addresses.lock().unwrap() =
        Some((0..roots).map(|root| root_address(prefix, root)).collect());
    // Keep the root watcher's own snapshot from probing while the test
    // counts the add's probes and warnings. The add lists the routes once,
    // in validation; the listing phase reuses that answer.
    capabilities.stall_routes_from(2);
    let config = deployment_with_capabilities(objects.clone(), capabilities).await;
    (config, objects)
}

fn root_address(prefix: &str, index: usize) -> String {
    format!("omni://direct/{prefix}-{index}/")
}

/// The service URL a deployment's diagnostics name.
fn service_url(config: &HashMap<String, ConfigValue>) -> String {
    match config.get("address") {
        Some(ConfigValue::String(address)) => address.clone(),
        other => panic!("deployment address: {other:?}"),
    }
}

/// Each published root's capabilities, by the root's index.
async fn capabilities_by_index(
    layer: &LayerHandle,
    prefix: &str,
    roots: usize,
) -> Vec<Capabilities> {
    let snapshot = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap()
        .0;
    assert_eq!(snapshot.roots.len(), roots);
    (0..roots)
        .map(|index| {
            let address = root_address(prefix, index);
            snapshot
                .roots
                .iter()
                .find(|root| root.root.to_string() == address)
                .unwrap_or_else(|| panic!("{address} is published"))
                .capabilities
                .clone()
        })
        .collect()
}

/// The captured lines at `level` that contain every one of `parts`.
fn captured(level: &str, parts: &[&str]) -> Vec<String> {
    support::captured_events()
        .lines()
        .into_iter()
        .filter(|line| line.starts_with(level) && parts.iter().all(|part| line.contains(part)))
        .collect()
}

/// Even roots report hybrid folders and conditional writes; odd roots report
/// no empty folders and no conditional writes. Neither matches the plugin's
/// default capabilities, and neighbours differ.
fn alternating(probe: Probe, index: usize) -> ProbeAnswer {
    match (probe, index % 2) {
        (Probe::FolderMode, 0) => ProbeAnswer::FolderMode(ff::FolderMode::Hybrid),
        (Probe::FolderMode, _) => ProbeAnswer::FolderMode(ff::FolderMode::NoEmpty),
        (Probe::OptimisticLocking, parity) => ProbeAnswer::IfMatch(parity == 0),
    }
}

fn assert_alternating(capabilities: &[Capabilities]) {
    for (index, capabilities) in capabilities.iter().enumerate() {
        let even = index % 2 == 0;
        assert!(!capabilities.has_real_directories, "root {index}");
        assert_eq!(capabilities.supports_create_directory, even, "root {index}");
        assert_eq!(capabilities.supports_if_match_write, even, "root {index}");
        assert_eq!(capabilities.supports_if_match_delete, even, "root {index}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn add_latency_does_not_grow_with_the_number_of_published_roots() {
    let mut measured = Vec::new();
    for roots in [1, ROOT_PROBE_CONCURRENCY, 4 * ROOT_PROBE_CONCURRENCY] {
        let (config, objects) = deployment("latency", roots, alternating).await;
        let service = service_url(&config);
        let added = timed_add(&format!("latency-{roots}"), config).await;
        eprintln!(
            "{roots} roots: add took {} ms, {} probes, at most {} in flight",
            added.elapsed.as_millis(),
            objects.probes().calls(),
            objects.probes().peak_in_flight(),
        );

        // Every root was probed, and each root's routes carry what its own
        // probes reported before the add returned.
        assert_eq!(objects.probes().calls(), 2 * roots);
        assert_alternating(&capabilities_by_index(&added.layer, "latency", roots).await);
        // The probes ran concurrently, never more than the bound at once.
        assert!(objects.probes().peak_in_flight() <= 2 * ROOT_PROBE_CONCURRENCY);
        if roots > 1 {
            assert!(objects.probes().peak_in_flight() > 2);
        }

        // Each setup phase reported its duration. Another discovery of the
        // same deployment (a rediscovery, or the address-roots watcher's
        // snapshot) may report its phases too.
        // The add's listing phase says it reused validation's answer, so a
        // reader can tell its ~0 ms from a fast call.
        for (phase, scope, extra) in [
            ("validation", added.connection_id.as_str(), None),
            ("listing", service.as_str(), Some("reused=true")),
            ("probes", service.as_str(), None),
        ] {
            let phase_field = format!("phase=\"{phase}\"");
            let mut fields = vec![
                "setup phase finished",
                phase_field.as_str(),
                scope,
                "outcome=\"ok\"",
                "elapsed_ms=",
            ];
            fields.extend(extra);
            let lines = captured("DEBUG", &fields);
            assert!(!lines.is_empty(), "no {phase} line for {scope}");
        }
        measured.push((roots, added.elapsed));
    }

    // Sequential probing costs two probe delays per root: 16 for 8 roots.
    // Concurrent probing costs one per `ROOT_PROBE_CONCURRENCY` roots.
    let (_, one) = measured[0];
    let (_, bound) = measured[1];
    let (_, many) = measured[2];
    assert!(
        bound < one + 2 * PROBE_DELAY,
        "8 roots took {bound:?}, 1 root took {one:?}"
    );
    assert!(
        many < one + 6 * PROBE_DELAY,
        "32 roots took {many:?}, 1 root took {one:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_listing_call_is_retried_after_its_deadline() {
    let objects = FakeStorageObjects::new("identity", "identity", "https://origin.example/o", 0);
    let capabilities = FakeCapabilities::default();
    *capabilities.top_level_addresses.lock().unwrap() = Some(vec![support::ROOT.into()]);
    // Validation's ListRoutes, the first, never answers; its retry does.
    let _stalled = capabilities.hold_routes_call(1);
    let observations = capabilities.clone();
    let config = deployment_with_capabilities(objects, capabilities).await;
    let added = timed_add("stalled-listing", config).await;
    assert!(
        added.elapsed >= SETUP_CALL_DEADLINE && added.elapsed < 2 * SETUP_CALL_DEADLINE,
        "the add took {:?}",
        added.elapsed
    );
    // Validation sent both listings at once, then its ListRoutes again
    // before any other listing began.
    let calls = observations.listing_calls.lock().unwrap().clone();
    let mut first_two = calls.get(..2).unwrap_or_default().to_vec();
    first_two.sort_unstable();
    assert_eq!(
        first_two,
        ["ListRoutes", "ListTopLevelAddresses"],
        "{calls:?}"
    );
    assert_eq!(calls.get(2), Some(&"ListRoutes"), "{calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phase_the_host_cancels_still_reports_how_long_it_ran() {
    let objects = FakeStorageObjects::new("identity", "identity", "https://origin.example/o", 0);
    let capabilities = FakeCapabilities::default();
    *capabilities.top_level_addresses.lock().unwrap() = Some(vec![support::ROOT.into()]);
    // The listing phase reuses validation's answer and makes no call of its
    // own, so the call held is validation's ListRoutes.
    let held = capabilities.hold_routes_call(1);
    let config = deployment_with_capabilities(objects, capabilities).await;
    let (layer, request) = layer_and_request("cancelled-validation", config).await;
    tokio::select! {
        _ = layer.add_connection(request, None) => panic!("the add finished while its validation was held"),
        () = held.arrived() => {}
    }
    // The add future is dropped here, as a host's cancellation drops it.
    let lines = captured(
        "DEBUG",
        &[
            "setup phase finished",
            "phase=\"validation\"",
            "outcome=\"cancelled\"",
            "elapsed_ms=",
        ],
    );
    assert_eq!(lines.len(), 1, "{lines:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn roots_stalling_on_their_own_addresses_never_hide_a_later_roots_answer() {
    const PREFIX: &str = "stalled";
    let roots = 2 * ROOT_PROBE_CONCURRENCY + 1;
    // The first `ROOT_PROBE_CONCURRENCY` roots' GetFolderMode never answers,
    // so they hold every slot of that probe; every later root answers
    // `NoEmpty` at once. Optimistic locking answers non-default values.
    let (config, objects) = deployment(PREFIX, roots, |probe, index| match probe {
        Probe::FolderMode if index < ROOT_PROBE_CONCURRENCY => ProbeAnswer::Stall,
        Probe::FolderMode => ProbeAnswer::FolderMode(ff::FolderMode::NoEmpty),
        Probe::OptimisticLocking => ProbeAnswer::IfMatch(false),
    })
    .await;
    let added = timed_add("stalled-probes", config).await;
    eprintln!(
        "{roots} roots, the first {ROOT_PROBE_CONCURRENCY} stalling: add took {} ms, {} GetFolderMode calls",
        added.elapsed.as_millis(),
        objects.folder_mode_probes().calls(),
    );

    // The stalled roots cost one setup-call bound; the roots queued behind
    // them were probed once their slots freed.
    assert!(
        added.elapsed >= 2 * SETUP_CALL_DEADLINE && added.elapsed < 3 * SETUP_CALL_DEADLINE,
        "the add took {:?}",
        added.elapsed
    );
    assert_eq!(
        objects.folder_mode_probes().calls(),
        2 * ROOT_PROBE_CONCURRENCY + (roots - ROOT_PROBE_CONCURRENCY),
        "two attempts per stalled root, one per answering root"
    );
    let locking_probes = objects.probes().calls() - objects.folder_mode_probes().calls();
    assert_eq!(locking_probes, roots);

    // Only the stalled roots keep the default directory capabilities, and
    // each warns on its own; every later root carries its own answer.
    for (index, capabilities) in capabilities_by_index(&added.layer, PREFIX, roots)
        .await
        .iter()
        .enumerate()
    {
        let stalled = index < ROOT_PROBE_CONCURRENCY;
        assert_eq!(
            capabilities.supports_create_directory, stalled,
            "root {index}"
        );
        assert!(!capabilities.supports_if_match_write, "root {index}");
        let warnings = captured(
            "WARN",
            &["GetFolderMode failed", &root_address(PREFIX, index)],
        );
        assert_eq!(
            warnings.len(),
            usize::from(stalled),
            "root {index}: {warnings:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stall_on_one_root_costs_only_that_root_and_two_probe_kinds_overlap() {
    const PREFIX: &str = "lone";
    let roots = 4 * ROOT_PROBE_CONCURRENCY;
    let stalled_locking = [ROOT_PROBE_CONCURRENCY, 2 * ROOT_PROBE_CONCURRENCY + 1];
    // The first `ROOT_PROBE_CONCURRENCY` roots never answer GetFolderMode,
    // filling that probe's slots, and two later roots never answer
    // GetOptimisticLockingSupport. Every other probe answers at once. Had the
    // two probes shared slots, the locking stalls would start only once the
    // folder-mode stalls ended. Had a finished probe kept its slot until every
    // earlier root answered, the second locking stall, more than one batch
    // behind the first, would start only once the first ended.
    let (config, objects) = deployment(PREFIX, roots, move |probe, index| match probe {
        Probe::FolderMode if index < ROOT_PROBE_CONCURRENCY => ProbeAnswer::Stall,
        Probe::OptimisticLocking if stalled_locking.contains(&index) => ProbeAnswer::Stall,
        Probe::FolderMode => ProbeAnswer::FolderMode(ff::FolderMode::NoEmpty),
        Probe::OptimisticLocking => ProbeAnswer::IfMatch(false),
    })
    .await;
    let added = timed_add("lone-stall", config).await;
    eprintln!(
        "{roots} roots, {} of them stalling: add took {} ms",
        ROOT_PROBE_CONCURRENCY + stalled_locking.len(),
        added.elapsed.as_millis()
    );

    // Every stall runs side by side with the others: one setup-call bound,
    // not two.
    assert!(
        added.elapsed >= 2 * SETUP_CALL_DEADLINE && added.elapsed < 3 * SETUP_CALL_DEADLINE,
        "the add took {:?}",
        added.elapsed
    );
    // Each stalled locking probe ran both its attempts; every other root's
    // locking probe answered its first.
    let locking_probes = objects.probes().calls() - objects.folder_mode_probes().calls();
    assert_eq!(locking_probes, roots + stalled_locking.len());

    // Only the stalled probe of each stalled root kept its default; every
    // other root, and the other probe of the stalled roots, carry what the
    // service reported. Each stall warns once, for its own root.
    for (index, capabilities) in capabilities_by_index(&added.layer, PREFIX, roots)
        .await
        .iter()
        .enumerate()
    {
        let folder_mode_default = index < ROOT_PROBE_CONCURRENCY;
        let if_match_default = stalled_locking.contains(&index);
        assert_eq!(
            capabilities.supports_create_directory, folder_mode_default,
            "root {index}"
        );
        assert_eq!(
            capabilities.supports_if_match_write, if_match_default,
            "root {index}"
        );
        assert_eq!(
            capabilities.supports_if_match_delete, if_match_default,
            "root {index}"
        );
        let address = root_address(PREFIX, index);
        assert_eq!(
            captured("WARN", &["GetFolderMode failed", &address]).len(),
            usize::from(folder_mode_default),
            "root {index}"
        );
        assert_eq!(
            captured("WARN", &["GetOptimisticLockingSupport failed", &address]).len(),
            usize::from(if_match_default),
            "root {index}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_discoveries_share_the_connections_probe_limit() {
    const PREFIX: &str = "shared";
    let roots = 2 * ROOT_PROBE_CONCURRENCY;
    let (config, objects) = deployment(PREFIX, roots, alternating).await;
    let auth_state = DiscoveryState::new("default");
    auth_state.install_tokens("token".into(), None, None).await;
    let transport = OmniverseStorageTransport::new(
        config::service_location(&config).expect("loopback location"),
        auth_state,
        None,
    )
    .expect("transport");
    let backend = OmniverseStorageBackend::new(
        service_url(&config),
        connection_capabilities(false),
        transport,
    );
    let listed: Vec<_> = (0..roots)
        .map(|index| {
            (
                url::Url::parse(&root_address(PREFIX, index)).unwrap(),
                AddressVisibility::Visible,
            )
        })
        .collect();

    // Two discoveries of one connection at once, as a root watcher's
    // snapshot and a rediscovery can run.
    let (first, second) = tokio::join!(
        backend.capabilities_for_roots(&listed),
        backend.capabilities_for_roots(&listed),
    );
    assert_alternating(&first);
    assert_alternating(&second);
    assert_eq!(objects.probes().calls(), 4 * roots);
    assert!(
        objects.probes().peak_in_flight() <= 2 * ROOT_PROBE_CONCURRENCY,
        "{} probes in flight",
        objects.probes().peak_in_flight()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_tls_handshake_does_not_hold_the_add() {
    // Capture starts on first use; no deployment helper starts it here.
    support::captured_events();
    // The endpoint accepts TCP and never answers the TLS handshake.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("grpcs://{}", listener.local_addr().unwrap());
    let accepted = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            held.push(stream);
        }
    });
    let config = HashMap::from([("address".into(), ConfigValue::String(address))]);
    let (layer, request) = layer_and_request("stalled-tls", config).await;
    let started = Instant::now();
    let added = tokio::time::timeout(HOST_BUDGET, layer.add_connection(request, None))
        .await
        .expect("the add finishes within the host's budget");
    let elapsed = started.elapsed();
    eprintln!(
        "stalled TLS handshake: add took {} ms: {:?}",
        elapsed.as_millis(),
        added.as_ref().map(|connection| &connection.auth_state)
    );
    assert!(
        elapsed >= SETUP_CALL_DEADLINE && elapsed < 2 * SETUP_CALL_DEADLINE,
        "the add took {elapsed:?}"
    );
    accepted.abort();
    // The connection is parked, and the validation line says so.
    let connection = added.expect("the unreachable connection is added, parked");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ),
        "{:?}",
        connection.auth_state
    );
    let lines = captured(
        "DEBUG",
        &[
            "setup phase finished",
            "phase=\"validation\"",
            &connection.id.0,
            "outcome=\"awaiting_auth\"",
        ],
    );
    assert_eq!(lines.len(), 1, "{lines:#?}");
}

/// A discovery deployment over the loopback gRPC fakes, its wiremock server
/// running for the caller to script further, and its services document.
async fn discovery_deployment() -> (
    HashMap<String, ConfigValue>,
    wiremock::MockServer,
    serde_json::Value,
) {
    let (cap_authority, capabilities) = support::spawn_capabilities_server().await;
    *capabilities.top_level_addresses.lock().unwrap() = Some(vec![support::ROOT.into()]);
    let (notif_authority, _notifications) = support::spawn_notification_server().await;
    let server = support::spawn_discovery(&cap_authority, &notif_authority).await;
    let config = HashMap::from([("address".into(), ConfigValue::String(server.uri()))]);
    let document = support::services_document(&cap_authority, &notif_authority);
    (config, server, document)
}

#[tokio::test(flavor = "multi_thread")]
async fn each_services_document_request_has_its_own_deadline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (config, server, document) = discovery_deployment().await;
    // v2 answers 404 and v1 answers the document, each after six seconds:
    // both within one setup-call deadline, together beyond it.
    let six_seconds = Duration::from_secs(6);
    Mock::given(method("GET"))
        .and(path("/api/v2/services"))
        .respond_with(ResponseTemplate::new(404).set_delay(six_seconds))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(document)
                .set_delay(six_seconds),
        )
        .with_priority(1)
        .mount(&server)
        .await;

    let added = timed_add("slow-services", config).await;
    assert!(
        added.elapsed >= 2 * six_seconds && added.elapsed < 2 * SETUP_CALL_DEADLINE,
        "the add took {:?}",
        added.elapsed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_auth_config_request_is_retried_after_its_deadline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (config, server, _) = discovery_deployment().await;
    // The first auth-config request never answers in time; its retry does.
    Mock::given(method("GET"))
        .and(path("/api/v1/auth-config"))
        .respond_with(ResponseTemplate::new(200).set_delay(HOST_BUDGET * 2))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let added = timed_add("stalled-auth-config", config).await;
    assert!(
        added.elapsed >= SETUP_CALL_DEADLINE && added.elapsed < 2 * SETUP_CALL_DEADLINE,
        "the add took {:?}",
        added.elapsed
    );
    let auth_config_requests = server
        .received_requests()
        .await
        .expect("requests are recorded")
        .into_iter()
        .filter(|request| request.url.path() == "/api/v1/auth-config")
        .count();
    assert!(auth_config_requests >= 2, "{auth_config_requests} requests");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_token_grant_parks_the_add_after_one_attempt() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (config, server, _) = discovery_deployment().await;
    // The token endpoint accepts the grant and never answers in time.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(HOST_BUDGET * 2))
        .with_priority(1)
        .mount(&server)
        .await;
    let layer = OmniverseStorageLayerFactory::default()
        .create_backend("stalled-grant", &HashMap::new(), None)
        .await
        .expect("create layer");
    let request = Request::new(LayerConnectionRequest {
        target: "stalled-grant".into(),
        connection: ConnectionRequest {
            backend_kind: config::KIND.into(),
            config,
            credentials: support::client_credentials("svc-client", "secret"),
            persist: false,
            display_name: None,
        },
    });
    let started = Instant::now();
    let connection = tokio::time::timeout(HOST_BUDGET, layer.add_connection(request, None))
        .await
        .expect("the add finishes within the host's budget")
        .expect("the add parks the connection");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= SETUP_CALL_DEADLINE && elapsed < 2 * SETUP_CALL_DEADLINE,
        "the add took {elapsed:?}"
    );
    // The token endpoint gave no verdict on the credential, so the
    // connection waits on the service rather than asking for a sign-in.
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ),
        "{:?}",
        connection.auth_state
    );
    let grants = server
        .received_requests()
        .await
        .expect("requests are recorded")
        .into_iter()
        .filter(|request| request.method == "POST" && request.url.path() == "/token")
        .count();
    assert_eq!(grants, 1, "the grant is never repeated");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_endpoint_that_refuses_the_grant_asks_for_a_sign_in() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (config, server, _) = discovery_deployment().await;
    // The token endpoint answers, refusing the client.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "unauthorized_client" })),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    let layer = OmniverseStorageLayerFactory::default()
        .create_backend("refused-grant", &HashMap::new(), None)
        .await
        .expect("create layer");
    let request = Request::new(LayerConnectionRequest {
        target: "refused-grant".into(),
        connection: ConnectionRequest {
            backend_kind: config::KIND.into(),
            config,
            credentials: support::client_credentials("svc-client", "secret"),
            persist: false,
            display_name: None,
        },
    });
    let connection = tokio::time::timeout(HOST_BUDGET, layer.add_connection(request, None))
        .await
        .expect("the add finishes within the host's budget")
        .expect("the add parks the connection");
    // An answered refusal is a verdict on the credential, not an outage.
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                ..
            }
        ),
        "{:?}",
        connection.auth_state
    );
}

/// A driver for the deployment `server` serves, as a connection's credential
/// transitions use it. Its gRPC channel is never dialed.
fn driver_for(server: &wiremock::MockServer) -> OmniverseStorageDriver {
    let state = DiscoveryState::new("default");
    let channel = tonic::transport::Channel::balance_list(std::iter::once(
        tonic::transport::Endpoint::from_static("http://[::1]:1"),
    ));
    let transport = OmniverseStorageTransport::with_channel(channel, state.clone());
    OmniverseStorageDriver::new(
        Some(server.uri()),
        state,
        transport,
        reqwest::Client::new(),
        "",
        false,
    )
    .expect("driver")
}

/// The `/token` POSTs `server` received whose form carries `grant_type`.
async fn token_posts(server: &wiremock::MockServer, grant_type: &str) -> usize {
    let needle = format!("grant_type={grant_type}");
    server
        .received_requests()
        .await
        .expect("requests are recorded")
        .into_iter()
        .filter(|request| {
            request.method == "POST"
                && request.url.path() == "/token"
                && String::from_utf8_lossy(&request.body).contains(&needle)
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_refresh_token_grant_is_sent_once_and_reports_its_deadline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (_, server, _) = discovery_deployment().await;
    // The token endpoint accepts the grant and never answers in time.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(HOST_BUDGET * 2))
        .with_priority(1)
        .mount(&server)
        .await;
    let driver = driver_for(&server);
    // A stored bundle whose access token has expired: only a refresh-token
    // grant, which spends the refresh token, can renew it.
    let expired = std::time::SystemTime::now() - Duration::from_secs(60);
    let stored = oauth_bundle("expired-access", Some("stored-refresh"), Some(expired));
    let started = Instant::now();
    let obtained = tokio::time::timeout(
        HOST_BUDGET,
        driver.obtain(&stored, GrantPolicy::AllowConsuming, None),
    )
    .await
    .expect("the grant finishes within the host's budget");
    let elapsed = started.elapsed();
    // An error, not an auth state: the connection set parks it as
    // `BackendUnreachable`, as the client-credentials case shows.
    let error = obtained.expect_err("the grant never answers");
    assert_eq!(error.code(), ErrorCode::DeadlineExceeded, "{error:?}");
    assert!(
        elapsed >= SETUP_CALL_DEADLINE && elapsed < 2 * SETUP_CALL_DEADLINE,
        "the grant took {elapsed:?}"
    );
    assert_eq!(
        token_posts(&server, "refresh_token").await,
        1,
        "the grant is never repeated"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_reads_the_auth_config_without_the_setup_deadline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let (_, server, _) = discovery_deployment().await;
    // The auth-config answers, later than a setup call may take.
    let slow = SETUP_CALL_DEADLINE + Duration::from_secs(2);
    Mock::given(method("GET"))
        .and(path("/api/v1/auth-config"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "openid_configuration": format!("{}/oidc", server.uri()),
                    "clients": { "default": { "client_id": "svc-client", "scope": "openid" } }
                }))
                .set_delay(slow),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    // A renewal on a driver that has not read the auth documents reads them.
    let driver = driver_for(&server);
    tokio::time::timeout(
        HOST_BUDGET,
        driver.refresh(
            &support::client_credentials("svc-client", "secret"),
            None,
            0,
        ),
    )
    .await
    .expect("the renewal finishes within the test's budget")
    .expect("the renewal waits for the auth-config");
    let auth_config_requests = server
        .received_requests()
        .await
        .expect("requests are recorded")
        .into_iter()
        .filter(|request| request.url.path() == "/api/v1/auth-config")
        .count();
    assert_eq!(auth_config_requests, 1);
    assert_eq!(token_posts(&server, "client_credentials").await, 1);
}
