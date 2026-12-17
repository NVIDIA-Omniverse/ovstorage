// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `token_for` and `watch_tokens` through the built-in wrappers and the
//! router: alias → hide → metadata_cache → router → two test backends, both
//! with the test layer linked into this binary and with the test plugin
//! loaded as a cdylib, so the `current_access_token` slot and the
//! `token_rotated` host callback cross the plugin ABI.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures::StreamExt as _;
use ovstorage::{
    BackendFactory, ConfigValue, ConnectionId, ConnectionKey, ConnectionRequest,
    CredentialAuthority, ErrorCode, Layer, LayerConnectionRequest, LayerSpec, LoadedLayerFactory,
    ReplaceConnectionRequest, Request, SecretBundle, SecretBytes, SecretValue, Stack,
    TokenChangeReason, TokenChangeStream, TokenChanged, TokenSelector,
    UpdateConnectionCredentialsRequest,
};
use ovstorage_plugin_cache::MetadataCacheWrapperFactory;
use ovstorage_plugin_core::{AliasWrapperFactory, HideWrapperFactory, RouterFactoryImpl};
use ovstorage_plugin_test::TestLayerFactory;

mod plugin_locator;

fn authority() -> &'static CredentialAuthority {
    static AUTHORITY: OnceLock<CredentialAuthority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        ovstorage::init_auth_substrate_with_authority(Some(dir.path()))
            .expect("create the substrate")
            .expect("this binary's first call mints the authority")
    })
}

/// The test backend factory: linked into this binary, or the cdylib export.
fn backend_factory(loaded: bool) -> Option<Arc<dyn BackendFactory>> {
    if !loaded {
        return Some(Arc::new(TestLayerFactory::default()));
    }
    let so = plugin_locator::plugin_so("ovstorage_plugin_test_abi")?;
    authority();
    let factories = unsafe { ovstorage::load_layer_plugin(&so, true) }.expect("load test plugin");
    factories.into_iter().find_map(|factory| match factory {
        LoadedLayerFactory::Backend(backend) => Some(backend),
        _ => None,
    })
}

/// The two backend names of a mode's stack. The linked layer and the loaded
/// cdylib mint connection ids from separate counters, so the stacks use
/// distinct layer names to keep their `(target, id)` keys apart in the
/// process-wide token reports.
fn targets(loaded: bool) -> (&'static str, &'static str) {
    if loaded {
        ("loaded_a", "loaded_b")
    } else {
        ("linked_a", "linked_b")
    }
}

async fn token_stack(loaded: bool) -> Option<Arc<Stack>> {
    authority();
    let backend = backend_factory(loaded)?;
    let (a, b) = targets(loaded);
    Some(Arc::new(
        Stack::builder("alias")
            .backend_factory(backend)
            .router_factory(Arc::new(RouterFactoryImpl))
            .wrapper_factory(Arc::new(AliasWrapperFactory::default()))
            .wrapper_factory(Arc::new(HideWrapperFactory))
            .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
            .layer(LayerSpec::wrapper("alias", "alias", "hide"))
            .layer(LayerSpec::wrapper("hide", "hide", "metadata_cache"))
            .layer(LayerSpec::wrapper(
                "metadata_cache",
                "metadata_cache",
                "router",
            ))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec![a.into(), b.into()],
            ))
            .layer(LayerSpec::backend(a, "test"))
            .layer(LayerSpec::backend(b, "test"))
            .build()
            .await
            .expect("build the token stack"),
    ))
}

fn oauth(token: &str) -> SecretBundle {
    SecretBundle {
        fields: [(
            "oauth".to_string(),
            SecretValue::OAuthToken {
                token: SecretBytes(token.as_bytes().to_vec()),
                refresh: None,
                expires_at: None,
            },
        )]
        .into(),
    }
}

fn request(root: &str, extra: &[(&str, &str)], credentials: SecretBundle) -> ConnectionRequest {
    let mut config = HashMap::from([("test_root".to_string(), ConfigValue::String(root.into()))]);
    for (key, value) in extra {
        config.insert((*key).to_string(), ConfigValue::String((*value).into()));
    }
    ConnectionRequest {
        backend_kind: "test".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

async fn add(stack: &Stack, target: &str, request: ConnectionRequest) -> ConnectionId {
    stack
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: target.into(),
                connection: request,
            }),
            None,
        )
        .await
        .expect("add connection")
        .id
}

fn by_key(target: &str, id: &ConnectionId) -> TokenSelector {
    TokenSelector {
        owning_target: Some(target.into()),
        connection_id: Some(id.clone()),
        realm: None,
    }
}

fn by_realm(realm: &str) -> TokenSelector {
    TokenSelector {
        realm: Some(realm.into()),
        ..TokenSelector::default()
    }
}

async fn next_event(stream: &mut TokenChangeStream) -> TokenChanged {
    tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .expect("a token change within the deadline")
        .expect("the watch stays open")
        .expect("no lag")
}

async fn token_for_through_router_and_wrappers(loaded: bool) {
    let Some(stack) = token_stack(loaded).await else {
        return;
    };
    let (target_a, target_b) = targets(loaded);
    let tag = if loaded { "loaded" } else { "linked" };
    let realm = format!("discovery:https://{tag}.token-for.example.com/");
    let a = add(
        &stack,
        target_a,
        request(
            &format!("test://{tag}-token-a/"),
            &[("test_realm", &realm)],
            oauth("token-a"),
        ),
    )
    .await;

    let token = authority()
        .token_for(&*stack, &by_key(target_a, &a), None)
        .await
        .expect("token by connection");
    assert_eq!(token.access_token.as_bytes(), b"token-a");
    assert_eq!(token.realm.as_deref(), Some(realm.as_str()));
    assert_eq!(token.owning_target, target_a);
    assert_eq!(token.generation, 1);
    assert_eq!(token.expires_at, None);
    assert!(!format!("{token:?}").contains("token-a"), "Debug redacts");

    // By realm, spelled differently but equal after normalization.
    let spelled = format!(
        "DISCOVERY:https://{}.Token-For.example.com:443",
        tag.to_uppercase()
    );
    let token = authority()
        .token_for(&*stack, &by_realm(&spelled), None)
        .await
        .expect("token by realm");
    assert_eq!(token.connection_id, a);

    // Errors.
    let missing = authority()
        .token_for(&*stack, &by_realm("nucleus:nowhere.example.com"), None)
        .await
        .unwrap_err();
    assert_eq!(missing.code(), ErrorCode::NotFound);
    let unknown = authority()
        .token_for(
            &*stack,
            &by_key(target_a, &ConnectionId("no-such-connection".into())),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), ErrorCode::NotFound);
    let static_key = add(
        &stack,
        target_b,
        request(
            &format!("test://{tag}-static/"),
            &[],
            SecretBundle::default(),
        ),
    )
    .await;
    assert_eq!(
        authority()
            .token_for(&*stack, &by_key(target_b, &static_key), None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::Unsupported
    );
    let parked = add(
        &stack,
        target_b,
        request(
            &format!("test://{tag}-parked/"),
            &[("test_token_parked", "true")],
            oauth("parked"),
        ),
    )
    .await;
    assert_eq!(
        authority()
            .token_for(&*stack, &by_key(target_b, &parked), None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::AuthRequired
    );

    // A second connection serving the same realm makes the realm ambiguous.
    add(
        &stack,
        target_b,
        request(
            &format!("test://{tag}-token-b/"),
            &[("test_realm", &realm)],
            oauth("token-b"),
        ),
    )
    .await;
    let ambiguous = authority()
        .token_for(&*stack, &by_realm(&realm), None)
        .await
        .unwrap_err();
    assert_eq!(ambiguous.code(), ErrorCode::Conflict);
    assert!(
        ambiguous.to_string().contains("AmbiguousRealm"),
        "{ambiguous}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_for_answers_through_linked_layers() {
    token_for_through_router_and_wrappers(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_for_answers_across_the_plugin_abi() {
    token_for_through_router_and_wrappers(true).await;
}

async fn watch_reports_every_change(loaded: bool) {
    let Some(stack) = token_stack(loaded).await else {
        return;
    };
    let (target_a, target_b) = targets(loaded);
    let tag = if loaded { "loaded" } else { "linked" };
    let realm = format!("oidc:https://{tag}.watch.example.com/issuer/");
    let mut watch = authority()
        .watch_tokens(stack.clone(), None)
        .await
        .expect("watch tokens");
    let a = add(
        &stack,
        target_a,
        request(
            &format!("test://{tag}-watch-a/"),
            &[("test_realm", &realm)],
            oauth("w1"),
        ),
    )
    .await;
    let event = next_event(&mut watch).await;
    assert_eq!(
        (
            event.owning_target.as_str(),
            &event.connection_id,
            event.generation,
            event.reason
        ),
        (target_a, &a, 1, TokenChangeReason::Rotated)
    );
    assert_eq!(event.realm.as_deref(), Some(realm.as_str()));

    // A credential update rotates.
    stack
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: target_a.into(),
                    id: a.clone(),
                },
                credentials: oauth("w2"),
            }),
            None,
        )
        .await
        .expect("update credentials");
    let event = next_event(&mut watch).await;
    assert_eq!(
        (event.generation, event.reason),
        (2, TokenChangeReason::Rotated)
    );

    // A replacement continues the generation on the successor and revokes
    // the incumbent.
    let successor = stack
        .replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: ConnectionKey {
                    target: target_a.into(),
                    id: a.clone(),
                },
                connection: request(
                    &format!("test://{tag}-watch-a2/"),
                    &[("test_realm", &realm)],
                    oauth("w3"),
                ),
            }),
            None,
        )
        .await
        .expect("replace")
        .id;
    let rotated = next_event(&mut watch).await;
    assert_eq!(rotated.connection_id, successor);
    assert_eq!(
        (rotated.generation, rotated.reason),
        (3, TokenChangeReason::Rotated)
    );
    let revoked = next_event(&mut watch).await;
    assert_eq!(revoked.connection_id, a);
    assert_eq!(
        (revoked.generation, revoked.reason),
        (3, TokenChangeReason::Revoked)
    );
    assert_eq!(revoked.realm.as_deref(), Some(realm.as_str()));
    let token = authority()
        .token_for(&*stack, &by_realm(&realm), None)
        .await
        .expect("the successor serves the realm");
    assert_eq!(token.connection_id, successor);
    assert_eq!(token.generation, 3);

    // Removal revokes, and a selector narrows the watch.
    let mut narrowed = authority()
        .watch_tokens(stack.clone(), Some(by_realm(&realm)))
        .await
        .expect("narrowed watch");
    add(
        &stack,
        target_b,
        request(&format!("test://{tag}-watch-other/"), &[], oauth("other")),
    )
    .await;
    stack
        .remove_connection(
            Request::new(ConnectionKey {
                target: target_a.into(),
                id: successor.clone(),
            }),
            None,
        )
        .await
        .expect("remove");
    let event = next_event(&mut narrowed).await;
    assert_eq!(event.connection_id, successor);
    assert_eq!(
        (event.generation, event.reason),
        (4, TokenChangeReason::Revoked)
    );
    assert_eq!(event.expires_at, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_tokens_reports_linked_layers() {
    watch_reports_every_change(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_tokens_reports_across_the_plugin_abi() {
    watch_reports_every_change(true).await;
}
