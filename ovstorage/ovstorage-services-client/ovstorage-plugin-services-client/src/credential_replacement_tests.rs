// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Credential replacement advances discovery's identity fence atomically.

use std::collections::BTreeSet;
use std::time::Duration;

use ovstorage_plugin::connection::ConnectionAuthDriver;
use ovstorage_plugin::connection::credential_conformance::{
    CredentialSnapshot, CredentialTransactionSubject, activation_bundle, changed_dimensions,
};
use ovstorage_plugin::{ErrorCode, SecretBundle, SecretBytes, SecretValue};

use super::tests::detached_driver;

fn expect_changed(before: &CredentialSnapshot, after: &CredentialSnapshot, dimensions: &[&str]) {
    assert_eq!(
        changed_dimensions(before, after),
        dimensions.iter().copied().collect::<BTreeSet<_>>()
    );
}

#[tokio::test]
async fn replacement_moves_every_owned_dimension_and_fences_stale_writes() {
    let driver = detached_driver();
    let seed = activation_bundle(
        "initial-access",
        Some("initial-refresh"),
        Some(Duration::from_secs(3600)),
        Some(("initial-client", "initial-secret")),
    );
    assert!(driver.activate_replacing(&seed, 0).await.unwrap());
    let before = driver.credential_snapshot().await;
    let principal = driver.state().bearer_with_principal().1;
    let replacement = activation_bundle(
        "replacement-access",
        Some("replacement-refresh"),
        Some(Duration::from_secs(7200)),
        None,
    );
    assert!(
        driver
            .activate_replacing(&replacement, before.identity_generation)
            .await
            .unwrap()
    );
    let after = driver.credential_snapshot().await;
    expect_changed(
        &before,
        &after,
        &[
            "access_token",
            "refresh_token",
            "expires_at",
            "client_credentials",
            "generation",
            "identity_generation",
            "published_credential",
        ],
    );
    assert_eq!(after.identity_generation, before.identity_generation + 1);
    assert!(after.client_credentials.is_none());
    assert_ne!(driver.state().bearer_with_principal().1, principal);
    for replacing in [false, true] {
        let committed = if replacing {
            driver
                .activate_replacing(&seed, before.identity_generation)
                .await
        } else {
            driver.activate(&seed, before.identity_generation).await
        };
        assert!(!committed.unwrap());
        assert_eq!(driver.credential_snapshot().await, after);
    }
}

#[tokio::test]
async fn replacement_caches_the_new_pair_and_access_only_replacement_clears_auxiliary_slots() {
    let driver = detached_driver();
    for client in ["first", "second"] {
        let bundle = activation_bundle(
            client,
            Some(client),
            Some(Duration::from_secs(3600)),
            Some((client, "secret")),
        );
        let before = driver.credential_snapshot().await;
        assert!(
            driver
                .activate_replacing(&bundle, before.identity_generation)
                .await
                .unwrap()
        );
        let after = driver.credential_snapshot().await;
        assert_eq!(
            after.client_credentials,
            Some((client.into(), "secret".into()))
        );
        assert_eq!(after.refresh_token.as_deref(), Some(client));
        assert_eq!(after.identity_generation, before.identity_generation + 1);
    }
    let before = driver.credential_snapshot().await;
    let bundle = activation_bundle("access-only", None, None, None);
    assert!(
        driver
            .activate_replacing(&bundle, driver.identity_gen())
            .await
            .unwrap()
    );
    let after = driver.credential_snapshot().await;
    assert!(after.refresh_token.is_none());
    assert!(after.client_credentials.is_none());
    assert!(after.published_credential.is_none());
    assert_eq!(after.identity_generation, before.identity_generation + 1);
}

#[tokio::test]
async fn routine_merge_preserves_the_identity_and_omitted_auxiliary_credentials() {
    let driver = detached_driver();
    let seed = activation_bundle(
        "initial-access",
        Some("initial-refresh"),
        Some(Duration::from_secs(3600)),
        Some(("machine", "secret")),
    );
    assert!(driver.activate_replacing(&seed, 0).await.unwrap());
    let before = driver.credential_snapshot().await;
    let principal = driver.state().bearer_with_principal().1;
    let merge = activation_bundle(
        "refreshed-access",
        None,
        Some(Duration::from_secs(7200)),
        None,
    );
    assert!(
        driver
            .activate(&merge, before.identity_generation)
            .await
            .unwrap()
    );
    let after = driver.credential_snapshot().await;
    expect_changed(
        &before,
        &after,
        &["access_token", "expires_at", "generation"],
    );
    assert_eq!(driver.state().bearer_with_principal().1, principal);
    for replacing in [false, true] {
        let empty = SecretBundle::default();
        let committed = if replacing {
            driver
                .activate_replacing(&empty, driver.identity_gen())
                .await
        } else {
            driver.activate(&empty, driver.identity_gen()).await
        };
        assert!(committed.unwrap());
        assert_eq!(driver.credential_snapshot().await, after);
    }
}

#[tokio::test]
async fn malformed_replacements_leave_every_credential_dimension_unchanged() {
    let driver = detached_driver();
    let seed = activation_bundle("initial-access", Some("initial-refresh"), None, None);
    assert!(driver.activate_replacing(&seed, 0).await.unwrap());
    let before = driver.credential_snapshot().await;
    for invalid_access in [false, true] {
        let mut bundle = activation_bundle("replacement", Some("refresh"), None, None);
        if let Some(SecretValue::OAuthToken { token, refresh, .. }) = bundle.fields.get_mut("oauth")
        {
            if invalid_access {
                *token = SecretBytes(vec![0xff]);
            } else {
                *refresh = Some(SecretBytes(vec![0xff]));
            }
        }
        let error = driver
            .activate_replacing(&bundle, driver.identity_gen())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(driver.credential_snapshot().await, before);
    }
}
