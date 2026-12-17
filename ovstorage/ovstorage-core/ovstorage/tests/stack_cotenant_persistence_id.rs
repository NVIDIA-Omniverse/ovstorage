// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Credential adoption by co-tenant Stacks sharing one loaded Nucleus cdylib.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ovstorage::{
    AuthReason, ConfigValue, ConnectionAuthState, ConnectionId, ConnectionRequest, Layer,
    LayerConnectionRequest, LayerSpec, LoadedLayerFactory, Request, SecretBundle, Stack,
};
use ovstorage_plugin::oauth_secret_store::{
    StoredPair, conn_id_from_request, delete_pair, replace_pair, with_store_lock,
};
use ovstorage_plugin_test::PollingListener;

fn staged_nucleus_cdylib() -> Option<PathBuf> {
    match std::env::var_os("OVSTORAGE_NUCLEUS_PLUGIN_SO_OVERRIDE") {
        Some(path) => Some(PathBuf::from(path)),
        None => {
            assert!(
                std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"),
                "OVSTORAGE_NUCLEUS_PLUGIN_SO_OVERRIDE unset but OVSTORAGE_REQUIRE_TEST_PLUGINS \
                 demands the staged nucleus cdylib"
            );
            eprintln!("skipping: OVSTORAGE_NUCLEUS_PLUGIN_SO_OVERRIDE unset");
            None
        }
    }
}

async fn build_stack(persistence_id: Option<&str>) -> Stack {
    let so = staged_nucleus_cdylib().expect("test requires the staged nucleus cdylib");
    // SAFETY: this is a first-party plugin staged by the test harness. Loading
    // the same path for both live Stacks shares one plugin image.
    let factories = unsafe { ovstorage::load_layer_plugin(&so, true) }
        .expect("load the nucleus cdylib as a v2 layer plugin");
    let mut builder = Stack::builder("nucleus").layer(LayerSpec::backend("nucleus", "nucleus"));
    for factory in factories {
        builder = match factory {
            LoadedLayerFactory::Backend(factory) => builder.backend_factory(factory),
            LoadedLayerFactory::Wrapper(factory) => builder.wrapper_factory(factory),
            LoadedLayerFactory::Router(factory) => builder.router_factory(factory),
        };
    }
    if let Some(id) = persistence_id {
        builder = builder.persistence_id(id);
    }
    builder.build().await.expect("build nucleus Stack")
}

/// Local cleartext discovery reaches this socket and fails immediately.
struct RejectingDiscovery {
    server: String,
    accepts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl RejectingDiscovery {
    fn new() -> Self {
        let listener = PollingListener::bind_loopback().expect("bind discovery listener");
        let server = listener.local_addr().expect("listener address").to_string();
        let accepts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_accepts = Arc::clone(&accepts);
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while let Some((socket, _)) = listener
                .accept_while(|| !worker_stop.load(Ordering::SeqCst))
                .expect("discovery accept")
            {
                // Count before closing: a completed failed handshake
                // must already be visible to the test's next load.
                worker_accepts.fetch_add(1, Ordering::SeqCst);
                drop(socket);
            }
        });
        Self {
            server,
            accepts,
            stop,
            worker: Some(worker),
        }
    }

    fn accept_count(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

impl Drop for RejectingDiscovery {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("discovery listener thread");
            }
        }
    }
}

/// Deletes all seeded entries, including when an assertion unwinds the test.
#[derive(Default)]
struct SeededTokens(Vec<ConnectionId>);

impl SeededTokens {
    fn seed(&mut self, request: &ConnectionRequest, persistence_id: Option<&str>) {
        let mut plugin_request = request.clone();
        if let Some(id) = persistence_id {
            plugin_request
                .config
                .insert("persistence_id".into(), ConfigValue::String(id.into()));
        }
        let key = conn_id_from_request(&plugin_request);
        // Register cleanup before the write, which can fail partway through.
        self.0.push(key.clone());
        with_store_lock("nucleus", &key, || {
            replace_pair(
                "nucleus",
                "nucleus",
                &key,
                &StoredPair {
                    refresh_token: "seeded-refresh-token".into(),
                    access_token: String::new(),
                    access_expires_at: None,
                    refresh_expires_at: None,
                    generation: 0,
                    sign_in_generation: 0,
                },
            )
        })
        .expect("seed refresh pair");
    }
}

impl Drop for SeededTokens {
    fn drop(&mut self) {
        let mut errors = Vec::new();
        for key in &self.0 {
            if let Err(error) =
                with_store_lock("nucleus", key, || delete_pair("nucleus", "nucleus", key))
            {
                errors.push(error.code());
            }
        }
        if !errors.is_empty() {
            if thread::panicking() {
                eprintln!("seeded token cleanup failed: {errors:?}");
            } else {
                panic!("seeded token cleanup failed: {errors:?}");
            }
        }
    }
}

async fn add_connection(stack: &Stack, request: &ConnectionRequest) -> ConnectionAuthState {
    tokio::time::timeout(
        Duration::from_secs(15),
        stack.add_connection(
            Request::new(LayerConnectionRequest {
                target: "nucleus".into(),
                connection: request.clone(),
            }),
            None,
        ),
    )
    .await
    .expect("local discovery attempt must finish promptly")
    .expect("a failed warm continuation parks the connection")
    .auth_state
}

fn assert_attempted_adoption(state: &ConnectionAuthState) {
    assert!(
        matches!(
            state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            } | ConnectionAuthState::AuthFailed { .. }
        ),
        "expected an attempted warm continuation, got {state:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loaded_nucleus_cotenants_adopt_shared_and_separate_persistence_keys() {
    if staged_nucleus_cdylib().is_none() {
        return;
    }
    ovstorage::init_auth_substrate(None).expect("init auth substrate");

    for ids in [
        [None, None],
        [Some("shared-component"), Some("shared-component")],
        [Some("component-a"), Some("component-b")],
        [Some("component-b"), Some("component-a")],
    ] {
        let fixture = RejectingDiscovery::new();
        let request = ConnectionRequest {
            backend_kind: "nucleus".into(),
            config: HashMap::from([("server".into(), ConfigValue::String(fixture.server.clone()))]),
            credentials: SecretBundle::default(),
            persist: true,
            display_name: Some("Storage".into()),
        };
        // Declare cleanup before the Stacks so they drop before token deletion.
        let mut seeds = SeededTokens::default();
        let stack_a = build_stack(ids[0]).await;
        let stack_b = build_stack(ids[1]).await;
        seeds.seed(&request, ids[0]);
        // Check B before A attempts discovery: only A's durable key is seeded.
        // Reusing a persistence_id shares the pair, including when both IDs are
        // omitted. Distinct IDs isolate in both directions.
        let state_b = add_connection(&stack_b, &request).await;
        if ids[0] == ids[1] {
            assert_attempted_adoption(&state_b);
            assert!(
                fixture.accept_count() >= 1,
                "Stack B must adopt the pair shared by the same persistence_id"
            );
        } else {
            assert!(
                matches!(
                    state_b,
                    ConnectionAuthState::AwaitingAuth {
                        reason: AuthReason::NeverAuthenticated,
                        ..
                    }
                ),
                "Stack B must not adopt Stack A's pair: {state_b:?}"
            );
            assert_eq!(
                fixture.accept_count(),
                0,
                "an unseeded persistence_id must not attempt a warm continuation"
            );
        }
        let before_a = fixture.accept_count();

        // The request contains only server; stack-level injection must reach
        // the plugin for A's seeded pair to be found.
        let state_a = add_connection(&stack_a, &request).await;
        assert_attempted_adoption(&state_a);
        assert!(
            fixture.accept_count() > before_a,
            "Stack A must attempt discovery with its seeded pair"
        );
    }
}
