// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `ConnectionAuthDriver` for the broker **client** backend.
//!
//! The generic `ConnectionSet<BrokerDriver>` embedded on the crate's
//! `BrokerClientLayer` owns the `ConnectionAuthState` machine, single-flight
//! bring-up, cooldown, background-refresh scheduling, cross-process coalescing,
//! and the data-path recovery loop; this driver supplies only the broker's
//! **tier-1** (client → broker-listener) auth verbs — obtain / verify / activate
//! / refresh / interactive / classify — plus secret persistence, wrapping the
//! existing `auth` flows. `obtain` grants against a driver-PRIVATE staging
//! `DiscoveryState` and `verify` probes over an EPHEMERAL transport, so neither
//! ever touches the live token cell; only `activate` installs a proven bearer.
//!
//! Broker credential model (a deviation from the services-client template):
//! - **Direct-endpoint** addresses (`unix:` / `npipe:` / `grpc[+tls/+tcp]://`)
//!   have no OAuth surface — a configured `token_file` bearer, else anonymous.
//! - **Discovery** addresses (`http(s)://`) drive OIDC: a config-driven
//!   `client_secret_file` `client_credentials` grant, a supplied OAuth bundle,
//!   a supplied `(client_id, client_secret)` pair, or an interactive flow.
//!
//! Tier-3 brokered *upstream* auth is selected by the
//! `BrokerClientLayer::authenticate_connection` branch in `layer.rs` when the
//! request carries `ext::UPSTREAM_AUTH_ADDRESS`; that branch drives the broker's
//! upstream auth stream through `auth::drive_upstream_auth`.

use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ovstorage_plugin::connection::{
    AuthErrorClass, ConnectionAuthDriver, Expect, GrantPolicy, Obtained, PersistOutcome, Refreshed,
    StoredCredentials, WriteKind,
};
use ovstorage_plugin::{
    AuthEventStream, AuthReason, CancellationToken, Connection, ConnectionId, Error, ErrorCode,
    InteractiveAuthCapability, Result, SecretBundle, SecretBytes, SecretValue, oauth_secret_store,
    race_cancel,
};

use crate::auth::{
    self, DiscoveryState, drive_client_credentials_grant,
    drive_client_credentials_grant_with_secret, drive_interactive_login, drive_refresh_token_grant,
};
use crate::bring_up::{self, FailureReport, Stage};
use crate::layer::BrokerClientLayer;
use crate::{KEYRING_BACKEND_KIND, KIND, PLUGIN_NAME, read_token_file, transport_for_with_auth};

/// Per-connection broker-client auth driver. Holds the connection's broker
/// address (discovery URL or direct endpoint), the config-derived credential
/// mode, the shared [`DiscoveryState`] the transport interceptor reads, a shared
/// HTTP client for OIDC grants, and the stable keyring id.
pub struct BrokerDriver {
    discovery_url: String,
    /// Direct-endpoint scheme (`unix:` / `npipe:` / `grpc*://`) — no OAuth.
    is_direct: bool,
    /// `[connection.auth] token_file` bearer path (direct mode only).
    token_file: Option<String>,
    /// `[connection.auth] client_secret_file` M2M secret path (discovery mode).
    client_secret_file: Option<String>,
    state: DiscoveryState,
    http: reqwest::Client,
    /// Stable cross-process/cross-restart id (broker address + OIDC client
    /// identity + durable account discriminator) for the secret store + refresh lock
    /// — the host `ConnectionId` is `pid+nanos`. This stable key lets persisted
    /// refresh tokens warm-continue across upgrades.
    stable: ConnectionId,
    /// Back-reference to the owning layer so [`Self::on_authenticated`] can
    /// republish routes after a deferred sign-in. `Weak` because the layer owns
    /// (via its `ConnectionSet`) this driver — an `Arc` would leak the cycle.
    layer: Weak<BrokerClientLayer>,
    /// This connection's bring-up failures, shared with the layer's instance
    /// so its `NoRoute` can name them.
    failures: Arc<FailureReport>,
    /// Hermetic acceptance probe for integration tests. Grant parsing, token-file
    /// reads, identity replacement, and the authenticated hook still use the
    /// production paths; only the normally remote verification RPC is injected.
    #[cfg(feature = "_test_support")]
    test_verify_transport:
        Option<std::sync::Arc<dyn ovstorage_broker_protocol::BrokerClientTransport>>,
}

impl BrokerDriver {
    pub fn new(
        discovery_url: String,
        is_direct: bool,
        token_file: Option<String>,
        client_secret_file: Option<String>,
        state: DiscoveryState,
        http: reqwest::Client,
        layer: Weak<BrokerClientLayer>,
    ) -> Self {
        let stable =
            oauth_secret_store::conn_id_from_url_and_client(&discovery_url, state.client_name());
        Self {
            discovery_url,
            is_direct,
            token_file,
            client_secret_file,
            state,
            http,
            stable,
            layer,
            failures: Arc::default(),
            #[cfg(feature = "_test_support")]
            test_verify_transport: None,
        }
    }

    /// The bring-up failures this driver reports, for the layer's instance.
    pub(crate) fn failure_report(&self) -> Arc<FailureReport> {
        self.failures.clone()
    }

    #[cfg(feature = "_test_support")]
    pub(crate) fn with_test_verify_transport(
        mut self,
        transport: std::sync::Arc<dyn ovstorage_broker_protocol::BrokerClientTransport>,
    ) -> Self {
        self.test_verify_transport = Some(transport);
        self
    }

    /// Scope this connection's durable key by its account discriminator.
    ///
    /// `persistence_id` is immutable operator-chosen config: two connections to
    /// one broker address under one OIDC client, intended for different
    /// accounts, otherwise derive one key and share one refresh-token lineage.
    /// An empty value leaves the key on the client-scoped form.
    pub fn with_persistence_id(mut self, persistence_id: &str) -> Self {
        self.stable = oauth_secret_store::conn_id_from_url_and_account(
            &self.discovery_url,
            self.state.client_name(),
            persistence_id,
        );
        self
    }

    /// This connection's identity epoch, for minting a flow's lease.
    pub fn identity_epoch(&self) -> std::sync::Arc<dyn oauth_secret_store::IdentityEpoch> {
        std::sync::Arc::new(self.state.clone())
    }

    /// Persist a sign-in before forwarding success, fenced by its committed epoch.
    fn interactive_persist(&self) -> auth::PersistRefresh {
        let stable = self.stable.clone();
        let epoch = self.identity_epoch();
        let publication = self.state.clone();
        std::sync::Arc::new(
            move |access: &str, refresh: Option<String>, expires_at, generation: u64| {
                let lease = oauth_secret_store::IdentityLease::at_generation(&epoch, generation);
                // These helpers take the store lock before publication, matching
                // the set's conditional writes for this connection.
                match refresh {
                    Some(rt) if !rt.is_empty() => oauth_secret_store::replace_pair_under_lock(
                        PLUGIN_NAME,
                        KEYRING_BACKEND_KIND,
                        &stable,
                        &lease,
                        publication.publication_lock(),
                        &oauth_secret_store::StoredPair {
                            refresh_token: rt,
                            access_token: access.to_owned(),
                            access_expires_at: expires_at,
                            refresh_expires_at: None,
                            generation: 0,
                            sign_in_generation: 0,
                        },
                    ),
                    _ => oauth_secret_store::delete_pair_under_lock(
                        PLUGIN_NAME,
                        KEYRING_BACKEND_KIND,
                        &stable,
                        &lease,
                        publication.publication_lock(),
                    ),
                }
            },
        )
    }

    /// Fetch + install auth-config and OIDC discovery onto `state` if absent
    /// (idempotent). `obtain` runs discovery on PRIVATE staging, so the live
    /// cell may still lack these when a later `refresh` / `interactive` runs.
    async fn ensure_oidc_loaded(&self, state: &DiscoveryState) -> Result<()> {
        if state.oidc_config().await.is_none() {
            let auth_config =
                auth::fetch_auth_config(&self.http, &self.discovery_url, state.plaintext_policy())
                    .await?;
            state.install_auth_config(auth_config.clone()).await;
            let oidc =
                auth::fetch_oidc_config(&self.http, &auth_config, state.plaintext_policy()).await?;
            state.install_oidc_config(oidc).await;
        }
        Ok(())
    }
}

/// Whether the ONLY path from `creds` to a working bearer is a *consuming*
/// refresh-token grant — the condition a [`GrantPolicy::NonConsumingOnly`]
/// `obtain` (a probe) must refuse with [`Obtained::WouldConsume`] rather than
/// burn a one-time refresh token. A `client_credentials` pair is replayable, so
/// it never consumes; a supplied access token still valid beyond
/// [`auth::REFRESH_SKEW`] is usable as-is; only an empty / expired / near-expiry
/// access token backed by a refresh token would-consume.
fn would_consume_only(creds: &SecretBundle) -> bool {
    if creds.fields.contains_key("client_id") && creds.fields.contains_key("client_secret") {
        return false;
    }
    let Some(SecretValue::OAuthToken {
        token,
        refresh,
        expires_at,
    }) = creds.fields.get("oauth")
    else {
        return false;
    };
    let has_refresh = matches!(refresh, Some(rt) if !rt.0.is_empty());
    let access_usable = !token.0.is_empty()
        && match expires_at {
            None => true,
            Some(at) => SystemTime::now() + auth::REFRESH_SKEW < *at,
        };
    if access_usable {
        return false;
    }
    has_refresh
}

/// Read a UTF-8 string from a `SecretValue::Bytes` field. `Ok(None)` when
/// absent; `InvalidArgument` when present but the wrong variant / non-UTF-8.
fn extract_secret_string(value: Option<&SecretValue>, field: &str) -> Result<Option<String>> {
    match value {
        None => Ok(None),
        Some(SecretValue::Bytes(b)) => String::from_utf8(b.0.clone()).map(Some).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("broker: {field} must be valid UTF-8"),
            )
        }),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("broker: {field} must be a Bytes secret value"),
        )),
    }
}

impl BrokerDriver {
    /// The `obtain` outcome of a grant that failed during bring-up (a
    /// `client_credentials` grant, or the refresh of a supplied token): the
    /// connection parks awaiting sign-in, and the failure, marked with its
    /// stage, is recorded on the [`FailureReport`] so the layer's `NoRoute` can
    /// name it.
    fn grant_failed(&self, error: Error) -> Obtained {
        self.failures
            .failed(&bring_up::at_stage(error, Stage::IdentityProvider));
        Obtained::AwaitingInteractive {
            reason: AuthReason::RefreshTokenExpired,
        }
    }

    /// Build the effective `Obtained::Bearer` for an OAuth-bundle credential,
    /// honoring `policy` (a `NonConsumingOnly` probe that would need a consuming
    /// refresh grant reports `WouldConsume`). Grants run on `staging`.
    async fn obtain_from_oauth(
        &self,
        staging: &DiscoveryState,
        token: &[u8],
        refresh: Option<&[u8]>,
        expires_at: Option<SystemTime>,
        policy: GrantPolicy,
    ) -> Result<Obtained> {
        let access = String::from_utf8(token.to_vec()).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "broker: oauth access token must be valid UTF-8",
            )
        })?;
        let refresh_str = match refresh {
            Some(rt) => Some(String::from_utf8(rt.to_vec()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "broker: oauth refresh token must be valid UTF-8",
                )
            })?),
            None => None,
        };
        let expires_in =
            expires_at.map(|at| at.duration_since(SystemTime::now()).unwrap_or_default());
        staging
            .install_tokens(access, refresh_str, expires_in)
            .await;
        if staging.token_needs_refresh().await && staging.refresh_token().await.is_some() {
            if policy == GrantPolicy::NonConsumingOnly {
                return Ok(Obtained::WouldConsume);
            }
            if let Err(err) = drive_refresh_token_grant(&self.http, staging).await {
                return Ok(self.grant_failed(err));
            }
        }
        let access = staging.access_token().await.unwrap_or_default();
        let refresh = staging.refresh_token().await;
        let expires_at = staging.access_token_expires_at().await;
        Ok(Obtained::Bearer {
            credentials: oauth_secret_store::oauth_bundle(&access, refresh.as_deref(), expires_at),
            expires_at,
        })
    }

    /// Parse a PROVEN `activate` bundle into the pieces the live-cell install
    /// primitives need: `(access, refresh, expires_in, client_credentials)`.
    /// `Ok(None)` when the bundle carries no OAuth bearer (anonymous / direct —
    /// nothing to install). A non-empty `client_credentials` pair is the M2M
    /// grant's `(client_id, client_secret)` that `obtain` stamped onto the
    /// effective bundle (the grant ran on private staging).
    #[allow(clippy::type_complexity)]
    fn parse_activation_bundle(
        credentials: &SecretBundle,
    ) -> Result<
        Option<(
            String,
            Option<String>,
            Option<Duration>,
            Option<(String, String)>,
        )>,
    > {
        let Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = credentials.fields.get("oauth")
        else {
            return Ok(None);
        };
        let access = String::from_utf8(token.0.clone()).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "broker: oauth access token must be valid UTF-8",
            )
        })?;
        let refresh = match refresh {
            Some(rt) => Some(String::from_utf8(rt.0.clone()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "broker: oauth refresh token must be valid UTF-8",
                )
            })?),
            None => None,
        };
        let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
        // M2M pair, if the effective bundle carries one: `obtain` stamped it
        // because the client_credentials grant ran on private staging.
        let client_credentials = match (
            credentials.fields.get("client_id"),
            credentials.fields.get("client_secret"),
        ) {
            (Some(SecretValue::Bytes(id)), Some(SecretValue::Bytes(secret))) => {
                match (
                    String::from_utf8(id.0.clone()),
                    String::from_utf8(secret.0.clone()),
                ) {
                    (Ok(id), Ok(secret)) if !id.is_empty() && !secret.is_empty() => {
                        Some((id, secret))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        Ok(Some((access, refresh, expires_in, client_credentials)))
    }

    /// One `obtain`, its failure marked with the bring-up stage it came from.
    async fn obtain_attempt(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
    ) -> Result<Obtained> {
        if policy == GrantPolicy::NonConsumingOnly && would_consume_only(creds) {
            return Ok(Obtained::WouldConsume);
        }
        // Direct-endpoint schemes have no OAuth surface.
        if self.is_direct {
            if let Some(token_file) = &self.token_file {
                let token = read_token_file(std::path::Path::new(token_file))?;
                return Ok(Obtained::Bearer {
                    credentials: oauth_secret_store::oauth_bundle(&token, None, None),
                    expires_at: None,
                });
            }
            return Ok(Obtained::Anonymous);
        }
        race_cancel(cancel.as_ref(), async {
            // Grant against a PRIVATE staging `DiscoveryState` — never the live
            // `self.state` the interceptor reads and never the secret store (the
            // `ConnectionSet` owns keyring reload/persist under its lock).
            let staging = self.state.staging();
            // No auth-config published → broker is anonymous-friendly.
            let auth_config = match auth::fetch_auth_config(
                &self.http,
                &self.discovery_url,
                self.state.plaintext_policy(),
            )
            .await
            {
                Ok(cfg) => cfg,
                Err(err) if err.code() == ErrorCode::NotConfigured => {
                    return Ok(Obtained::Anonymous);
                }
                Err(err) => return Err(bring_up::at_stage(err, Stage::Discovery)),
            };
            staging.install_auth_config(auth_config.clone()).await;
            let oidc =
                auth::fetch_oidc_config(&self.http, &auth_config, self.state.plaintext_policy())
                    .await
                    .map_err(|err| bring_up::at_stage(err, Stage::IdentityProvider))?;
            staging.install_oidc_config(oidc).await;

            // (1) config-driven `client_secret_file` M2M grant — replayable, so
            // allowed even under `NonConsumingOnly`. `refresh` re-reads the file.
            if let Some(secret_file) = &self.client_secret_file {
                return match drive_client_credentials_grant(
                    &self.http,
                    &staging,
                    std::path::Path::new(secret_file),
                )
                .await
                {
                    Ok(_) => {
                        let access = staging.access_token().await.unwrap_or_default();
                        let expires_at = staging.access_token_expires_at().await;
                        Ok(Obtained::Bearer {
                            credentials: oauth_secret_store::oauth_bundle(
                                &access, None, expires_at,
                            ),
                            expires_at,
                        })
                    }
                    Err(err) => Ok(self.grant_failed(err)),
                };
            }

            // (2) supplied OAuth bundle.
            if let Some(SecretValue::OAuthToken {
                token,
                refresh,
                expires_at,
            }) = creds.fields.get("oauth")
            {
                return self
                    .obtain_from_oauth(
                        &staging,
                        &token.0,
                        refresh.as_ref().map(|r| r.0.as_slice()),
                        *expires_at,
                        policy,
                    )
                    .await;
            }

            // (3) supplied `(client_id, client_secret)` pair (SecretBundle M2M).
            let client_id = extract_secret_string(creds.fields.get("client_id"), "client_id")?;
            let client_secret =
                extract_secret_string(creds.fields.get("client_secret"), "client_secret")?;
            if let (Some(client_id), Some(client_secret)) = (client_id, client_secret) {
                staging
                    .set_client_credentials(client_id.clone(), client_secret.clone())
                    .await;
                return match drive_client_credentials_grant_with_secret(
                    &self.http,
                    &staging,
                    &client_id,
                    &client_secret,
                )
                .await
                {
                    Ok(_) => {
                        let access = staging.access_token().await.unwrap_or_default();
                        let refresh = staging.refresh_token().await;
                        let expires_at = staging.access_token_expires_at().await;
                        let mut effective = oauth_secret_store::oauth_bundle(
                            &access,
                            refresh.as_deref(),
                            expires_at,
                        );
                        // The pair ran on PRIVATE staging, so carry it through
                        // in the effective bundle for `activate` to cache on
                        // the live cell (a client_credentials connection has no
                        // refresh token to fall back on).
                        effective.fields.insert(
                            "client_id".into(),
                            SecretValue::Bytes(SecretBytes(client_id.into_bytes())),
                        );
                        effective.fields.insert(
                            "client_secret".into(),
                            SecretValue::Bytes(SecretBytes(client_secret.into_bytes())),
                        );
                        Ok(Obtained::Bearer {
                            credentials: effective,
                            expires_at,
                        })
                    }
                    Err(err) => Ok(self.grant_failed(err)),
                };
            }

            // (4) auth-config present but no credential — interactive required.
            Ok(Obtained::AwaitingInteractive {
                reason: AuthReason::NeverAuthenticated,
            })
        })
        .await
    }

    /// One `verify`, its failure marked with the bring-up stage it came from.
    async fn verify_attempt(
        &self,
        credentials: &SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        #[cfg(feature = "_test_support")]
        if let Some(transport) = &self.test_verify_transport {
            return race_cancel(cancel.as_ref(), async {
                transport.list_address_roots().await.map(|_| ())
            })
            .await
            .map_err(|err| bring_up::at_stage(err, Stage::BrokerEndpoint));
        }

        // Prove the backend accepts the bearer with ONE read-only RPC over an
        // EPHEMERAL transport whose interceptor reads a fresh private state
        // seeded with only `credentials`' bearer — never the live cell. An empty
        // (anonymous) bundle probes anonymously.
        let vstate = self.state.staging();
        if let Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = credentials.fields.get("oauth")
        {
            let access = String::from_utf8(token.0.clone()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "broker: oauth access token must be valid UTF-8",
                )
            })?;
            let refresh = match refresh {
                Some(rt) => Some(String::from_utf8(rt.0.clone()).map_err(|_| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "broker: oauth refresh token must be valid UTF-8",
                    )
                })?),
                None => None,
            };
            let expires_in =
                expires_at.map(|at| at.duration_since(SystemTime::now()).unwrap_or_default());
            vstate.install_tokens(access, refresh, expires_in).await;
        }
        // For a discovery address, opening the transport reads the services
        // document; the RPC reaches the broker endpoint it names.
        let transport = transport_for_with_auth(&self.discovery_url, Some(vstate))
            .await
            .map_err(|err| bring_up::at_stage(err, Stage::Discovery))?;
        race_cancel(cancel.as_ref(), async {
            transport.list_address_roots().await.map(|_| ())
        })
        .await
        .map_err(|err| bring_up::at_stage(err, Stage::BrokerEndpoint))
    }
}

#[async_trait]
impl ConnectionAuthDriver for BrokerDriver {
    fn backend_kind(&self) -> &str {
        KIND
    }

    /// A direct endpoint only forwards the token its host supplied: a static
    /// key, not a token this plugin obtains.
    fn shares_access_token(&self) -> bool {
        !self.is_direct
    }

    fn stable_id(&self) -> Option<ConnectionId> {
        Some(self.stable.clone())
    }

    async fn obtain(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
    ) -> Result<Obtained> {
        self.failures.begin();
        let obtained = self.obtain_attempt(creds, policy, cancel).await;
        match &obtained {
            Err(error) => self.failures.failed(error),
            Ok(Obtained::Anonymous) => self.failures.succeeded(),
            Ok(Obtained::AwaitingInteractive { .. } | Obtained::WouldConsume) => {
                self.failures.finished()
            }
            // `verify` decides the outcome of a bearer.
            Ok(Obtained::Bearer { .. }) => {}
        }
        obtained
    }

    async fn verify(
        &self,
        credentials: &SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let verified = self.verify_attempt(credentials, cancel).await;
        match &verified {
            Err(error) => self.failures.failed(error),
            Ok(()) => self.failures.succeeded(),
        }
        verified
    }

    async fn activate(&self, credentials: &SecretBundle, expected_gen: u64) -> Result<bool> {
        // Install a PROVEN bundle onto the LIVE cell with same-identity MERGE
        // semantics, fenced on `expected_gen`: a concurrent interactive success
        // or credential update that bumped `identity_gen` wins, and the merge is
        // skipped (not an error). A `None` refresh PRESERVES the existing slot
        // (RFC 6749 §6), and `identity_gen` is NOT bumped — this is the bring-up /
        // warm-continue path (`Lineage::Stored`). Returns whether the fenced
        // install committed (the primitive's own flag); an empty bundle installs
        // nothing and reports committed so the set-side commit proceeds.
        let Some((access, refresh, expires_in, client_credentials)) =
            Self::parse_activation_bundle(credentials)?
        else {
            return Ok(true);
        };
        let committed = match client_credentials {
            // M2M: cache the `(client_id, client_secret)` pair on the live cell
            // atomically under the same fence so `has_silent_grant` is true the
            // instant bring-up commits.
            Some((client_id, client_secret)) => {
                self.state
                    .install_tokens_and_client_credentials_if_identity_unchanged(
                        access,
                        refresh,
                        expires_in,
                        client_id,
                        client_secret,
                        expected_gen,
                    )
                    .await
            }
            None => {
                self.state
                    .install_tokens_if_identity_unchanged(access, refresh, expires_in, expected_gen)
                    .await
            }
        };
        Ok(committed)
    }

    async fn activate_replacing(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
    ) -> Result<bool> {
        // Explicit caller-supplied credential change (`Lineage::Fresh`): the
        // bundle is a NEW identity, so REPLACE the live cell — overwrite the
        // refresh slot (clearing it when the bundle carries none) and replace the
        // cached M2M pair (setting the supplied pair or clearing it) — and BUMP
        // `identity_gen`, fencing any in-flight interactive sign-in / refresh of
        // the PRIOR identity out of its own commit. Still fenced on `expected_gen`
        // like `activate`: a concurrent identity change that already won is not
        // regressed. Returns the primitive's committed-flag — the
        // `ConnectionSet` gates its set-side commit on THIS (an `identity_gen`
        // re-read cannot tell this method's own successful-commit bump from a
        // racing winner's).
        let Some((access, refresh, expires_in, client_credentials)) =
            Self::parse_activation_bundle(credentials)?
        else {
            return Ok(true);
        };
        let committed = self
            .state
            .replace_tokens_and_client_credentials_if_identity_unchanged(
                access,
                refresh,
                expires_in,
                client_credentials,
                expected_gen,
            )
            .await;
        Ok(committed)
    }

    async fn on_authenticated(
        &self,
        connection: &Connection,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // The `ConnectionSet` fires this on every authenticated transition,
        // including a DEFERRED interactive sign-in on a connection that parked
        // `AwaitingAuth` at bring-up. Such a connection advertised no address
        // roots (initial discovery is gated on an authenticated bring-up) and
        // its root watcher's stream-open failed on the empty bearer and
        // terminated, so its route table is empty — every object op returns
        // `NoRoute` until this repopulation runs. Re-list the broker's roots,
        // republish the routing view, and restart the watcher. `Weak::upgrade`
        // failing means the layer is dropping — nothing to repopulate. Errors
        // are swallowed inside `repopulate_roots` so a transient listing blip
        // never parks a freshly-authenticated connection.
        self.failures.succeeded();
        if let Some(layer) = self.layer.upgrade() {
            layer.repopulate_roots(&connection.id).await;
        }
        Ok(())
    }

    fn identity_gen(&self) -> u64 {
        self.state.identity_generation()
    }

    /// Answered from the credential the live identity published: a bundle
    /// carrying a different refresh token belongs to a flow the live cell has
    /// moved past, and committing it would regress the connection onto a token
    /// the provider's rotation has already consumed.
    fn credentials_are_current(&self, credentials: &SecretBundle) -> bool {
        oauth_secret_store::bundle_carries_published_credential(&self.state, credentials)
    }

    async fn refresh(
        &self,
        current: &SecretBundle,
        cancel: Option<CancellationToken>,
        expected_gen: u64,
    ) -> Result<Refreshed> {
        // `expected_gen` is the identity generation the `ConnectionSet` captured
        // at the START of this grant (the identity it intended to refresh) — the
        // supersession fence for the whole refresh, threaded in rather than
        // re-captured at this method's entry. Re-capturing here would miss an
        // interactive sign-in that bumped `identity_gen` in the window between the
        // set's capture and this call (widened by the set's cross-process lock +
        // keyring-head reload — milliseconds), letting the fenced commit below
        // install this OLD identity's freshly-minted token onto a live cell the
        // interactive winner already owns. Symmetric with `obtain`: the grant runs
        // on driver-PRIVATE staging and only this fenced commit ever touches the
        // live cell.
        race_cancel(cancel.as_ref(), async {
            // OIDC/auth config is identity-neutral: cache it on the live cell
            // (idempotent; also warms the interactive path), then seed a PRIVATE
            // staging cell from it so the grant never mutates the live token cell.
            self.ensure_oidc_loaded(&self.state).await?;
            let staging = self.state.staging();
            if let Some(cfg) = self.state.auth_config().await {
                staging.install_auth_config(cfg).await;
            }
            if let Some(oidc) = self.state.oidc_config().await {
                staging.install_oidc_config(oidc).await;
            }

            // The M2M `(client_id, client_secret)` pair for the grant: prefer
            // `current`, else the live cell's cached pair (stamped at `activate`).
            let m2m = match (
                current.fields.get("client_id"),
                current.fields.get("client_secret"),
            ) {
                (Some(SecretValue::Bytes(id)), Some(SecretValue::Bytes(secret))) => {
                    match (
                        String::from_utf8(id.0.clone()),
                        String::from_utf8(secret.0.clone()),
                    ) {
                        (Ok(id), Ok(secret)) if !id.is_empty() && !secret.is_empty() => {
                            Some((id, secret))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let m2m = match m2m {
                Some(pair) => Some(pair),
                None => self.state.client_credentials().await,
            };

            // Credential-lineage gate: after an interactive sign-in,
            // `replace_tokens` clears the cached M2M pair but cannot clear the
            // immutable `client_secret_file` config field — without this gate
            // the next proactive/recovery refresh would re-drive the
            // service-principal grant with a fresh post-sign-in
            // `expected_gen` and its fenced install would commit, silently
            // reverting the user's bearer (the exact revert `replace_tokens`'
            // doc rules out). While the live identity is interactive, route
            // the refresh through the refresh-token grant only; with no
            // refresh token the grant fails and the connection parks for
            // re-auth instead of reverting.
            // Null every client-credentials SOURCE once while the identity
            // is interactive — everything downstream (`is_client_credentials`,
            // the branch selection) derives from these gated credentials, so a
            // credential source added later cannot miss the gate.
            let (secret_file, m2m) = if self.state.interactive_identity() {
                (None, None)
            } else {
                (self.client_secret_file.as_ref(), m2m)
            };

            // A `client_credentials` grant (config `client_secret_file` or an M2M
            // pair) mints an access-only, re-mintable bearer with NO refresh token
            // of its own; only an OAuth refresh-token grant rotates a paired
            // refresh successor. This gates BOTH the staging seed (below) and the
            // committed/returned refresh (a `client_credentials` bearer must be
            // access-only, never carrying a foreign — possibly interactive-user —
            // refresh into a mixed-identity bundle).
            let is_client_credentials = secret_file.is_some() || m2m.is_some();

            // Priority: config `client_secret_file` (re-read for rotation) >
            // cached M2M pair > OAuth refresh-token grant. All install onto the
            // PRIVATE `staging` cell, never the live one.
            if let Some(secret_file) = secret_file {
                drive_client_credentials_grant(
                    &self.http,
                    &staging,
                    std::path::Path::new(secret_file),
                )
                .await?;
            } else if let Some((client_id, client_secret)) = &m2m {
                drive_client_credentials_grant_with_secret(
                    &self.http,
                    &staging,
                    client_id,
                    client_secret,
                )
                .await?;
            } else {
                // Seed the refresh token onto STAGING for the refresh-token grant:
                // prefer the reloaded (possibly rotated) token from `current` (the
                // sibling-persisted successor), else fall back to the live cell's
                // current refresh. Only this branch consumes a refresh token, so
                // seeding is scoped to it — a `client_credentials` grant would
                // MERGE-preserve a seeded token into a mixed-identity bundle.
                let seed_refresh = match current.fields.get("oauth") {
                    Some(SecretValue::OAuthToken {
                        refresh: Some(rt), ..
                    }) => String::from_utf8(rt.0.clone())
                        .ok()
                        .filter(|s| !s.is_empty()),
                    _ => None,
                };
                match seed_refresh {
                    Some(rt) => staging.install_refresh_token(rt).await,
                    None => {
                        if let Some(rt) = self.state.refresh_token().await {
                            staging.install_refresh_token(rt).await;
                        }
                    }
                }
                drive_refresh_token_grant(&self.http, &staging).await?;
            }

            // Commit the freshly-minted bearer to the LIVE cell with same-identity
            // MERGE semantics (a `None` refresh preserves the slot per RFC 6749
            // §6; the cached M2M pair is untouched), fenced on the set-captured
            // identity generation. If a concurrent interactive success bumped
            // `identity_gen` since that capture, the merge is SKIPPED and the live
            // cell keeps
            // the winning identity; the minted bundle is still returned so the
            // set-side `record_refreshed` applies its own cred_gen/identity_gen
            // fence.
            let access = staging.access_token().await.unwrap_or_default();
            // A `client_credentials` bearer is access-only and re-mintable — carry
            // NO refresh token onto the committed / returned bundle. Only the
            // refresh-token grant yields a legitimately paired successor.
            let refresh = if is_client_credentials {
                None
            } else {
                staging.refresh_token().await
            };
            let expires_at = staging.access_token_expires_at().await;
            let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
            let _committed = self
                .state
                .install_tokens_if_identity_unchanged(
                    access.clone(),
                    refresh.clone(),
                    expires_in,
                    expected_gen,
                )
                .await;
            let mut credentials =
                oauth_secret_store::oauth_bundle(&access, refresh.as_deref(), expires_at);
            // Stamp the supplied/cached M2M pair back onto the returned bundle
            // so `persist_stored_credentials` keeps it out of durable storage.
            // A `client_secret_file` grant is excluded by its config instead.
            if let Some((client_id, client_secret)) = &m2m {
                credentials.fields.insert(
                    "client_id".into(),
                    SecretValue::Bytes(SecretBytes(client_id.clone().into_bytes())),
                );
                credentials.fields.insert(
                    "client_secret".into(),
                    SecretValue::Bytes(SecretBytes(client_secret.clone().into_bytes())),
                );
            }
            Ok(Refreshed {
                credentials,
                expires_at,
            })
        })
        .await
    }

    async fn interactive(
        &self,
        connection: Connection,
        capability: InteractiveAuthCapability,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        // A direct endpoint — anything that is not `http(s)://`, so
        // `grpc://`, `grpc+tcp://`, `grpc+tls://`, `unix:/…` and `npipe:/…`
        // alike — has no
        // OAuth surface: its credential is whatever `obtain` resolves at
        // bring-up (a `token_file` bearer, or none). There is no flow to drive.
        //
        // Answered BEFORE the capability check: whether a backend has a flow at
        // all is a property of the backend, not of what the host could drive.
        // `Unsupported` is the code a host reads as "no flow was offered", and
        // it keeps the registration; `AuthRequired` indicates a flow exists that
        // could not be run, and is an ordinary failure.
        //
        // A terminal `Succeeded` here would indicate that a sign-in happened:
        // `ConnectionSet` promotes on it, yet nothing in this arm re-reads the
        // token file, verifies it, or installs a bearer in the live cell — so a
        // connection its broker refused would report `Authenticated` on no
        // grant and no probe, with an empty route table underneath it.
        //
        // What does recover such a connection is
        // `update_connection_credentials`: it re-reads the token file through
        // `obtain`, verifies it, installs the bearer, and only then repopulates
        // the routing view — through the `on_authenticated` hook when the
        // outcome is `Authenticated`, or through the layer's explicit call on
        // the `Anonymous` branch when the endpoint carries no `token_file`.
        if self.is_direct {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "broker: direct-endpoint connections have no interactive \
                 authentication flow; credentials are supplied at bring-up",
            ));
        }
        if matches!(capability, InteractiveAuthCapability::None) {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "broker: host declared no interactive auth capability",
            ));
        }
        let persist = self.interactive_persist();
        self.state.set_capability(capability);
        race_cancel(cancel.as_ref(), async {
            self.ensure_oidc_loaded(&self.state).await?;
            drive_interactive_login(&self.state, connection, capability, persist, cancel.clone())
                .await
        })
        .await
    }

    fn classify(&self, error: &Error) -> AuthErrorClass {
        match error.code() {
            ErrorCode::AuthExpired | ErrorCode::CredentialExpired => {
                AuthErrorClass::RecoverableCredential
            }
            // gRPC UNAUTHENTICATED maps to `AuthRequired`. If we hold a silent
            // grant (refresh token / cached M2M pair / a config secret file) the
            // access token has almost certainly just expired — route to a silent
            // refresh + retry-once rather than a dead-end prompt.
            ErrorCode::AuthRequired
                if self.state.has_silent_grant() || self.client_secret_file.is_some() =>
            {
                AuthErrorClass::RecoverableCredential
            }
            ErrorCode::AuthRequired | ErrorCode::AuthCancelled => AuthErrorClass::NeedsInteractive,
            ErrorCode::PermissionDenied => AuthErrorClass::PermissionDenied,
            _ => AuthErrorClass::NotAuth,
        }
    }

    async fn persist_stored_credentials(
        &self,
        creds: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
        expected_identity_gen: u64,
    ) -> Result<PersistOutcome> {
        if self.client_secret_file.is_some()
            || (creds.fields.contains_key("client_id")
                && creds.fields.contains_key("client_secret"))
        {
            return Ok(PersistOutcome::NotPersistable);
        }
        let Some(pair) = oauth_secret_store::StoredPair::from_bundle(creds, 0) else {
            return Ok(PersistOutcome::NotPersistable);
        };
        let _publishing = self
            .state
            .publication_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.identity_gen() != expected_identity_gen {
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "this credential was superseded by a newer sign-in for the same \
                 connection before it could be stored",
            ));
        }
        // ConnectionSet holds the cross-process refresh lock for this verb.
        let write = match kind {
            WriteKind::SignIn => oauth_secret_store::write_sign_in_if_unchanged,
            WriteKind::Rotation => oauth_secret_store::write_pair_if_unchanged,
        };
        Ok(
            match write(
                PLUGIN_NAME,
                KEYRING_BACKEND_KIND,
                &self.stable,
                &pair,
                expected,
            )? {
                oauth_secret_store::PairWrite::Written(generation) => {
                    PersistOutcome::Written { generation }
                }
                oauth_secret_store::PairWrite::Unchanged(generation) => {
                    PersistOutcome::Unchanged { generation }
                }
                oauth_secret_store::PairWrite::Conflict(stored) => PersistOutcome::Conflict {
                    stored: stored.map(|pair| StoredCredentials {
                        credentials: pair.to_bundle(),
                        generation: pair.generation,
                    }),
                },
                oauth_secret_store::PairWrite::NotPersistable => PersistOutcome::NotPersistable,
            },
        )
    }

    async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
        // A sibling's interactive pair does not replace this connection's
        // service principal. An explicit sign-in clears that M2M lineage and
        // re-enables the shared pair, including for configured secret files.
        if !self.state.interactive_identity()
            && (self.client_secret_file.is_some()
                || self.state.client_credentials().await.is_some())
        {
            return Ok(None);
        }
        Ok(
            oauth_secret_store::read_pair(PLUGIN_NAME, KEYRING_BACKEND_KIND, &self.stable)?.map(
                |pair| StoredCredentials {
                    credentials: pair.to_bundle(),
                    generation: pair.generation,
                },
            ),
        )
    }

    async fn delete_credentials(&self) -> Result<()> {
        // Delete the pair and legacy fields under the caller's store lock.
        oauth_secret_store::delete_pair(PLUGIN_NAME, KEYRING_BACKEND_KIND, &self.stable)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::connection::credential_conformance::{
        CredentialSnapshot, CredentialTransactionSubject, assert_credential_transaction_conformance,
    };
    use ovstorage_plugin::oauth_secret_store::{IdentityEpoch, LeaseVerdict};
    use ovstorage_plugin::{Capabilities, ConnectionAuthState, ConnectionSource, UserMetadata};

    /// The real driver's reading of its own credential transaction, for the
    /// shared conformance harness. The identity generation and the published
    /// credential are read inside ONE identity fence, so they are a
    /// coherent observation rather than two independent loads.
    #[async_trait]
    impl CredentialTransactionSubject for BrokerDriver {
        async fn credential_snapshot(&self) -> CredentialSnapshot {
            let mut epoch = None;
            self.state.with_identity_fence(&mut |view| {
                epoch = Some((
                    view.generation,
                    view.published_credential.map(str::to_string),
                ));
                LeaseVerdict::Current
            });
            let (identity_generation, published_credential) =
                epoch.expect("the identity-fence body always runs");
            CredentialSnapshot {
                access_token: self.state.access_token().await,
                refresh_token: self.state.refresh_token().await,
                expires_at: self.state.access_token_expires_at().await,
                client_credentials: self.state.client_credentials().await,
                interactive_lineage: self.state.interactive_identity(),
                generation: self.state.generation(),
                identity_generation,
                published_credential,
            }
        }
    }

    /// The real driver stands the shared credential-transaction expectation —
    /// the same harness `ovstorage-plugin`'s `MockDriver` stands in
    /// `mock_driver_conforms_to_the_credential_transaction`.
    ///
    /// Holding both to one description is the point: the mock is a stand-in for
    /// THIS transaction, so a dimension added here that the mock does not mirror
    /// fails on the mock's side rather than quietly making every test that uses
    /// the mock vacuous.
    #[tokio::test]
    async fn broker_driver_conforms_to_the_credential_transaction() {
        assert_credential_transaction_conformance(&detached_driver()).await;
    }

    /// Driver with no reachable network; exercises only the server-free surface
    /// (backend_kind / stable_id / classify / would_consume / interactive guard).
    fn detached_driver() -> BrokerDriver {
        BrokerDriver::new(
            "https://broker.example".into(),
            false,
            None,
            None,
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        )
    }

    fn dummy_connection() -> Connection {
        Connection {
            id: ConnectionId("c1".into()),
            backend_kind: KIND.into(),
            display_name: "broker".into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    #[tokio::test]
    async fn backend_kind_and_stable_id() {
        let driver = detached_driver();
        assert_eq!(driver.backend_kind(), KIND);
        assert!(driver.stable_id().is_some());
    }

    #[tokio::test]
    async fn classify_maps_the_auth_taxonomy() {
        let driver = detached_driver();
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "")),
            AuthErrorClass::NeedsInteractive
        );
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthExpired, "")),
            AuthErrorClass::RecoverableCredential
        );
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::PermissionDenied, "")),
            AuthErrorClass::PermissionDenied
        );
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::Transient, "")),
            AuthErrorClass::NotAuth
        );
    }

    /// A stored silent grant flips a gRPC UNAUTHENTICATED to a recoverable
    /// credential (silent refresh + retry-once) instead of a dead-end prompt.
    #[tokio::test]
    async fn classify_authrequired_with_silent_grant_is_recoverable() {
        let driver = detached_driver();
        driver.state.install_refresh_token("rt".into()).await;
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "")),
            AuthErrorClass::RecoverableCredential
        );
    }

    /// A config `client_secret_file` is a silent grant even before any token
    /// lands, so an UNAUTHENTICATED reclassifies as recoverable.
    #[tokio::test]
    async fn classify_authrequired_with_client_secret_file_is_recoverable() {
        let driver = BrokerDriver::new(
            "https://broker.example".into(),
            false,
            None,
            Some("/run/secrets/broker".into()),
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        );
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "")),
            AuthErrorClass::RecoverableCredential
        );
    }

    /// Regression: after an interactive sign-in, a background/recovery
    /// refresh on a `client_secret_file` connection must NOT re-drive the
    /// service-principal grant — `replace_tokens` clears the cached M2M pair
    /// but cannot clear the config field, and the refresh runs with a fresh
    /// post-sign-in `expected_gen`, so without the lineage gate its fenced
    /// install would commit the revert. With no interactive refresh token
    /// stored, the gated refresh fails typed (`AuthRequired`, parking the
    /// connection for re-auth) with NO token-endpoint attempt, and the live
    /// cell keeps the user's bearer.
    #[tokio::test]
    async fn refresh_after_interactive_does_not_revert_to_client_secret_file() {
        let state = DiscoveryState::new("default");
        // Pre-load config so the grant paths need no discovery fetch; the
        // secret file deliberately does not exist — the gated refresh must
        // never even try to read it.
        state
            .install_auth_config(auth::AuthConfig {
                openid_configuration: "http://127.0.0.1:1/oidc".into(),
                clients: [(
                    "default".to_string(),
                    auth::AuthClientConfig {
                        client_id: "cid".into(),
                        scope: None,
                    },
                )]
                .into_iter()
                .collect(),
            })
            .await;
        state
            .install_oidc_config(auth::OidcConfig {
                issuer: "http://127.0.0.1:1".into(),
                token_endpoint: "http://127.0.0.1:1/token".into(),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let driver = BrokerDriver::new(
            "https://broker.example".into(),
            false,
            None,
            Some("/nonexistent/broker-secret".into()),
            state.clone(),
            reqwest::Client::new(),
            Weak::new(),
        );

        // Interactive sign-in (the IdP response carried no refresh token)
        // wins the live cell.
        state.replace_tokens("user-access".into(), None, None).await;
        assert!(state.interactive_identity());
        let fence_gen = state.identity_generation();

        let err = driver
            .refresh(&SecretBundle::default(), None, fence_gen)
            .await
            .expect_err("an interactive identity with no refresh token must park, not revert");
        assert_eq!(err.code(), ErrorCode::AuthRequired, "{err}");
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("user-access"),
            "the interactive bearer survives the refresh attempt"
        );
        assert!(
            state.client_credentials().await.is_none(),
            "no service pair may be resurrected onto the live cell"
        );
    }

    /// The lineage gate is scoped to the interactive identity: a plain
    /// service connection (no interactive sign-in) still routes its refresh
    /// through the `client_secret_file` grant — proven by the grant
    /// genuinely reaching the secret-file READ (the config carries a valid
    /// client entry, so nothing fails earlier) and surfacing the read
    /// failure with the configured path named.
    #[tokio::test]
    async fn refresh_without_interactive_identity_still_reads_the_secret_file() {
        let state = DiscoveryState::new("default");
        state
            .install_auth_config(auth::AuthConfig {
                openid_configuration: "http://127.0.0.1:1/oidc".into(),
                clients: [(
                    "default".to_string(),
                    auth::AuthClientConfig {
                        client_id: "cid".into(),
                        scope: None,
                    },
                )]
                .into_iter()
                .collect(),
            })
            .await;
        state
            .install_oidc_config(auth::OidcConfig {
                issuer: "http://127.0.0.1:1".into(),
                token_endpoint: "http://127.0.0.1:1/token".into(),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let driver = BrokerDriver::new(
            "https://broker.example".into(),
            false,
            None,
            Some("/nonexistent/broker-secret".into()),
            state.clone(),
            reqwest::Client::new(),
            Weak::new(),
        );
        let err = driver
            .refresh(&SecretBundle::default(), None, state.identity_generation())
            .await
            .expect_err("the missing secret file fails the client_credentials grant");
        assert_eq!(
            err.code(),
            ErrorCode::CredentialUnavailable,
            "the failure must be the secret-file read itself: {err}"
        );
        assert!(
            err.message().contains("/nonexistent/broker-secret"),
            "the error names the configured path: {err}"
        );
    }

    #[tokio::test]
    async fn interactive_rejects_no_capability() {
        let driver = detached_driver();
        match driver
            .interactive(dummy_connection(), InteractiveAuthCapability::None, None)
            .await
        {
            Err(err) => assert_eq!(err.code(), ErrorCode::AuthRequired),
            Ok(_) => panic!("None capability must fail fast"),
        }
    }

    /// Direct-endpoint connections expose no OAuth surface, so there is no flow
    /// to open and `interactive` says so rather than emitting a `Succeeded` that
    /// would promote a connection the broker refused.
    ///
    /// Every capability, and `None` in particular: the answer must be
    /// `Unsupported` there too, because "this backend has no flow" is not a
    /// statement about what the host can drive — and a host reads `Unsupported`
    /// as "no flow was offered" while `AuthRequired` is an ordinary failure.
    #[tokio::test]
    async fn interactive_direct_endpoint_reports_no_flow() {
        let driver = BrokerDriver::new(
            "unix:/run/ovstorage/broker.sock".into(),
            true,
            None,
            None,
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        );
        for capability in [
            InteractiveAuthCapability::None,
            InteractiveAuthCapability::Headless,
            InteractiveAuthCapability::Browser,
        ] {
            let err = driver
                .interactive(dummy_connection(), capability, None)
                .await
                .err()
                .expect("a direct endpoint offers no interactive flow to open");
            assert_eq!(
                err.code(),
                ErrorCode::Unsupported,
                "capability {capability:?} must not change the answer"
            );
        }
    }

    /// A direct-endpoint connection with no token_file obtains anonymously; one
    /// with a token_file yields a bearer read from the file.
    #[tokio::test]
    async fn obtain_direct_endpoint_anonymous_and_token_file() {
        let anon = BrokerDriver::new(
            "unix:/run/ovstorage/broker.sock".into(),
            true,
            None,
            None,
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        );
        assert!(matches!(
            anon.obtain(&SecretBundle::default(), GrantPolicy::AllowConsuming, None)
                .await
                .unwrap(),
            Obtained::Anonymous
        ));

        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let token_path = std::env::temp_dir().join(format!("ovbroker-token-{nanos}"));
        std::fs::write(&token_path, "sekret-bearer\n").unwrap();
        let with_token = BrokerDriver::new(
            "unix:/run/ovstorage/broker.sock".into(),
            true,
            Some(token_path.to_string_lossy().into_owned()),
            None,
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        );
        let obtained = with_token
            .obtain(&SecretBundle::default(), GrantPolicy::AllowConsuming, None)
            .await
            .unwrap();
        let _ = std::fs::remove_file(&token_path);
        match obtained {
            Obtained::Bearer { credentials, .. } => {
                assert!(matches!(
                    credentials.fields.get("oauth"),
                    Some(SecretValue::OAuthToken { .. })
                ));
            }
            other => panic!("expected Bearer, got {other:?}"),
        }
    }

    /// An access-only EXPLICIT credential update
    /// (`update_credentials` → `activate_replacing`) is an identity change — the
    /// prior identity's refresh token must NOT survive the rotation, and
    /// `identity_gen` must bump. This pins access-only rotation clearing stale
    /// refresh state on the driver surface.
    #[tokio::test]
    async fn activate_replacing_clears_stale_refresh_on_access_only_rotation() {
        let driver = detached_driver();
        // Seed a refresh-bearing identity on the live cell.
        driver
            .state
            .install_tokens("old-access".into(), Some("old-refresh".into()), None)
            .await;
        assert_eq!(
            driver.state.refresh_token().await.as_deref(),
            Some("old-refresh")
        );
        let gen0 = driver.identity_gen();

        // Rotate to an access-only credential (no refresh) via the explicit-update
        // replacement path.
        let bundle = oauth_secret_store::oauth_bundle("new-access", None, None);
        let committed = driver
            .activate_replacing(&bundle, gen0)
            .await
            .expect("access-only explicit update activates");
        assert!(
            committed,
            "an uncontended explicit update reports committed"
        );

        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("new-access")
        );
        // The prior identity's refresh must NOT survive the rotation.
        assert_eq!(
            driver.state.refresh_token().await,
            None,
            "stale refresh from the prior identity must be cleared"
        );
        // The identity change bumps `identity_gen`.
        assert_eq!(driver.identity_gen(), gen0 + 1);
    }

    /// The `identity_gen` bump from an explicit access-only update fences out
    /// an in-flight interactive sign-in that captured the pre-update generation —
    /// its supersession guard fails, so it cannot clobber the update.
    #[tokio::test]
    async fn activate_replacing_bump_fences_stale_interactive_flow() {
        let driver = detached_driver();
        // An interactive flow starts and captures the current identity generation.
        let interactive_gen_at_start = driver.identity_gen();

        // An explicit access-only update lands first and bumps `identity_gen`.
        let update = oauth_secret_store::oauth_bundle("update-access", None, None);
        driver
            .activate_replacing(&update, interactive_gen_at_start)
            .await
            .expect("explicit update activates");
        assert_eq!(driver.identity_gen(), interactive_gen_at_start + 1);

        // The now-stale interactive flow tries to commit against its captured
        // generation — the fence rejects it, and the live cell keeps the update.
        let committed = driver
            .state
            .replace_tokens_if_identity_unchanged(
                "interactive-access".into(),
                Some("interactive-refresh".into()),
                None,
                interactive_gen_at_start,
            )
            .await;
        assert!(
            committed.is_none(),
            "a superseded interactive commit must not land"
        );
        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("update-access")
        );
        assert_eq!(driver.state.refresh_token().await, None);
    }

    /// An explicit M2M update caches the supplied `(client_id, client_secret)`
    /// pair on the live cell (so `has_silent_grant` is immediately true) while
    /// still bumping `identity_gen`.
    #[tokio::test]
    async fn activate_replacing_caches_m2m_pair_and_bumps_identity() {
        let driver = detached_driver();
        let gen0 = driver.identity_gen();
        let mut bundle = oauth_secret_store::oauth_bundle("m2m-access", None, None);
        bundle.fields.insert(
            "client_id".into(),
            SecretValue::Bytes(SecretBytes(b"svc-id".to_vec())),
        );
        bundle.fields.insert(
            "client_secret".into(),
            SecretValue::Bytes(SecretBytes(b"svc-secret".to_vec())),
        );
        driver
            .activate_replacing(&bundle, gen0)
            .await
            .expect("m2m explicit update activates");
        assert_eq!(
            driver.state.client_credentials().await,
            Some(("svc-id".into(), "svc-secret".into()))
        );
        assert!(driver.state.has_silent_grant());
        assert_eq!(driver.identity_gen(), gen0 + 1);
    }

    /// A stale-fenced `activate_replacing` (a concurrent identity change already
    /// won) must DISCARD rather than regress the live cell.
    #[tokio::test]
    async fn activate_replacing_respects_the_fence() {
        let driver = detached_driver();
        let stale_gen = driver.identity_gen();
        // A concurrent identity change lands first (bumps identity_gen).
        driver
            .state
            .replace_tokens("winner-access".into(), Some("winner-refresh".into()), None)
            .await;
        // The stale-fenced explicit update is discarded; the live cell keeps the
        // winner and does NOT bump again.
        let gen_after_winner = driver.identity_gen();
        let committed = driver
            .activate_replacing(
                &oauth_secret_store::oauth_bundle("stale-access", None, None),
                stale_gen,
            )
            .await
            .expect("stale activate_replacing is a no-op, not an error");
        assert!(
            !committed,
            "a stale-fenced explicit update reports NOT committed so the set discards it"
        );
        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("winner-access")
        );
        assert_eq!(driver.identity_gen(), gen_after_winner);
    }

    /// A `NonConsumingOnly` probe of an expired-access + refresh bundle must
    /// refuse (WouldConsume) rather than burn the one-time refresh token — and
    /// the check is pre-network (no transport needed).
    #[tokio::test]
    async fn probe_would_consume_refuses_before_network() {
        let driver = detached_driver();
        let expired = SystemTime::now() - std::time::Duration::from_secs(3600);
        let bundle =
            oauth_secret_store::oauth_bundle("stale-access", Some("refresh"), Some(expired));
        assert!(matches!(
            driver
                .obtain(&bundle, GrantPolicy::NonConsumingOnly, None)
                .await
                .unwrap(),
            Obtained::WouldConsume
        ));
    }
}

#[cfg(test)]
mod stored_pairs {
    use super::*;
    use ovstorage_broker_protocol::{BrokerClientTransport, BrokerClientWatchDirectoryStream};
    use ovstorage_plugin::connection::{ConnectionSet, ConnectionSetConfig};
    use ovstorage_plugin::ffi;
    use ovstorage_plugin::oauth_secret_store::{StoredPair, with_store_lock};
    use ovstorage_plugin::{
        AccessDecision, AccessOps, AddressRoot, Body, Capabilities, ConnectionAuthState,
        ConnectionSource, CopyOptions, CreateDirectoryOptions, DeleteDirectoryOptions,
        DeleteOptions, ListOptions, ListStream, ListVersionsOptions, ObjectInfo, ReadOptions,
        ReadResult, RedirectResultBatch, RenameOptions, StatOptions, UpdateMetadataOptions, Url,
        UserMetadata, WatchDirectoryOptions, WriteOptions, WriteRedirectBatch, WriteResult,
        WriteStep,
    };
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    type Key = (String, String, String);

    #[derive(Default)]
    struct Host {
        secrets: Mutex<HashMap<Key, SecretBytes>>,
        refresh: Mutex<()>,
        publication: Mutex<Option<DiscoveryState>>,
        lock_calls: AtomicUsize,
        fail_reads: AtomicBool,
    }

    impl Host {
        fn check_refresh_lock_order(&self) -> Result<()> {
            if let Some(state) = self.publication.lock().unwrap().as_ref()
                && state.publication_lock().try_lock().is_err()
            {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "store lock acquired while publication is held",
                ));
            }
            Ok(())
        }

        fn check_write_locks(&self) -> Result<()> {
            if self.refresh.try_lock().is_ok() {
                return Err(Error::new(ErrorCode::Internal, "store lock is not held"));
            }
            if let Some(state) = self.publication.lock().unwrap().as_ref()
                && state.publication_lock().try_lock().is_ok()
            {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "publication lock is not held",
                ));
            }
            Ok(())
        }
    }

    fn in_child(name: &str) -> bool {
        if std::env::var("OVSTORAGE_PAIR_DRIVER_CHILD").as_deref() == Ok(name) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("driver::stored_pairs::{name}"),
                "--nocapture",
            ])
            .env("OVSTORAGE_PAIR_DRIVER_CHILD", name)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        false
    }

    fn register_host() -> &'static Host {
        let host = Box::leak(Box::new(Host::default()));
        let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
            struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
            host_state: std::ptr::from_ref(host) as *mut core::ffi::c_void,
            secret_get,
            secret_put,
            secret_delete,
            auth_refresh_lock_with_refresh,
            host_kind: ffi::HostKindV1::Library as u32,
            log,
            counter: None,
            metrics: std::ptr::null(),
            tracer: std::ptr::null(),
            auth_refresh_lock_try_with_refresh: Some(auth_refresh_lock_try_with_refresh),
            token_rotated: None,
        }));
        // SAFETY: the table and state live for this isolated test process.
        unsafe { ovstorage_plugin::marshal::register_host(callbacks) };
        host
    }

    unsafe fn key_from_ffi(key: *const ffi::SecretKey) -> Key {
        unsafe {
            let key = &*key;
            let read = |value: &ffi::Str| {
                std::str::from_utf8(std::slice::from_raw_parts(value.ptr.cast(), value.len))
                    .unwrap()
                    .to_owned()
            };
            (
                read(&key.backend_kind),
                read(&key.connection_id.id),
                read(&key.field),
            )
        }
    }

    fn error_ptr(error: Error) -> *mut ffi::Error {
        ffi::abi_alloc::abi_box(ovstorage_plugin::marshal::error::to_ffi(&error))
    }

    unsafe extern "C" fn secret_get(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        out: *mut ffi::Optional<ffi::SecretBytes>,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            if host.fail_reads.load(Ordering::SeqCst) {
                return error_ptr(Error::new(
                    ErrorCode::CredentialUnavailable,
                    "store read failed",
                ));
            }
            let value = host
                .secrets
                .lock()
                .unwrap()
                .get(&key_from_ffi(key))
                .cloned();
            out.write(value.map_or_else(ffi::Optional::none, |bytes| {
                ffi::Optional::some(ovstorage_plugin::marshal::descriptor::secret_bytes_to_ffi(
                    bytes,
                ))
            }));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_put(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        value: *const ffi::SecretBytes,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            if let Err(error) = host.check_write_locks() {
                return error_ptr(error);
            }
            let bytes = std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
            host.secrets
                .lock()
                .unwrap()
                .insert(key_from_ffi(key), SecretBytes(bytes));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_delete(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            if let Err(error) = host.check_write_locks() {
                return error_ptr(error);
            }
            host.secrets.lock().unwrap().remove(&key_from_ffi(key));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn auth_refresh_lock_with_refresh(
        state: *mut core::ffi::c_void,
        _kind: *const ffi::Str,
        _connection: *const ffi::ConnectionId,
        _window: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            if let Err(error) = host.check_refresh_lock_order() {
                return error_ptr(error);
            }
            let Ok(_lock) = host.refresh.try_lock() else {
                return error_ptr(Error::new(ErrorCode::Internal, "nested store lock"));
            };
            refresh_under_lock(host, refresh_state, refresh_fn)
        }
    }

    unsafe extern "C" fn auth_refresh_lock_try_with_refresh(
        state: *mut core::ffi::c_void,
        _kind: *const ffi::Str,
        _connection: *const ffi::ConnectionId,
        _window: u64,
        lock_timeout_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
        out_acquired: *mut bool,
    ) -> *mut ffi::Error {
        unsafe {
            out_acquired.write(false);
            let host = &*state.cast::<Host>();
            if let Err(error) = host.check_refresh_lock_order() {
                return error_ptr(error);
            }
            let timeout = Duration::from_millis(lock_timeout_ms);
            let started = std::time::Instant::now();
            let _lock = loop {
                match host.refresh.try_lock() {
                    Ok(lock) => break lock,
                    Err(std::sync::TryLockError::WouldBlock) => {
                        let remaining = timeout.saturating_sub(started.elapsed());
                        if remaining.is_zero() {
                            return std::ptr::null_mut();
                        }
                        std::thread::sleep(remaining.min(Duration::from_millis(1)));
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        return error_ptr(Error::new(ErrorCode::Internal, "store lock poisoned"));
                    }
                }
            };
            out_acquired.write(true);
            refresh_under_lock(host, refresh_state, refresh_fn)
        }
    }

    unsafe fn refresh_under_lock(
        host: &Host,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        host.lock_calls.fetch_add(1, Ordering::SeqCst);
        unsafe { refresh_fn(refresh_state) }
    }

    unsafe extern "C" fn log(
        _state: *mut core::ffi::c_void,
        _level: u8,
        _target: *const ffi::Str,
        _message: *const ffi::Str,
    ) {
    }

    fn persist(
        driver: &BrokerDriver,
        bundle: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
    ) -> Result<PersistOutcome> {
        persist_at_generation(driver, bundle, expected, kind, driver.identity_gen())
    }

    fn persist_at_generation(
        driver: &BrokerDriver,
        bundle: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
        expected_identity_gen: u64,
    ) -> Result<PersistOutcome> {
        with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
            futures::executor::block_on(driver.persist_stored_credentials(
                bundle,
                expected,
                kind,
                expected_identity_gen,
            ))
        })
    }

    fn pair(bundle: &SecretBundle) -> StoredPair {
        let mut pair = StoredPair::from_bundle(bundle, 0).unwrap();
        // Credential comparisons ignore store-assigned revision metadata.
        pair.sign_in_generation = 0;
        pair
    }

    fn driver() -> BrokerDriver {
        BrokerDriver::new(
            "https://broker.example".into(),
            false,
            None,
            None,
            DiscoveryState::new("default"),
            reqwest::Client::new(),
            Weak::new(),
        )
    }

    /// The lifecycle regression uses real OAuth grants and accepts its two
    /// verification probes through the existing injected transport seam.
    struct AcceptingTransport;

    #[async_trait]
    impl BrokerClientTransport for AcceptingTransport {
        async fn list_address_roots(&self) -> Result<Vec<AddressRoot>> {
            Ok(Vec::new())
        }
        async fn stat(&self, _address: Url, _options: StatOptions) -> Result<ObjectInfo> {
            unreachable!()
        }
        async fn read(&self, _address: Url, _options: ReadOptions) -> Result<ReadResult> {
            unreachable!()
        }
        async fn write(
            &self,
            _address: Url,
            _body: Body,
            _options: WriteOptions,
        ) -> Result<WriteStep> {
            unreachable!()
        }
        async fn write_redirect(
            &self,
            _address: Url,
            _options: WriteOptions,
        ) -> Result<WriteRedirectBatch> {
            unreachable!()
        }
        async fn continue_write(
            &self,
            _address: Url,
            _redirects: WriteRedirectBatch,
            _results: RedirectResultBatch,
        ) -> Result<WriteStep> {
            unreachable!()
        }
        async fn delete(&self, _address: Url, _options: DeleteOptions) -> Result<()> {
            unreachable!()
        }
        async fn list(&self, _prefix: Url, _options: ListOptions) -> Result<ListStream> {
            unreachable!()
        }
        async fn list_versions(
            &self,
            _address: Url,
            _options: ListVersionsOptions,
        ) -> Result<ListStream> {
            unreachable!()
        }
        async fn get_latest_version(&self, _address: Url) -> Result<ObjectInfo> {
            unreachable!()
        }
        async fn watch_directory_with_cancel(
            &self,
            _prefix: Url,
            _opts: WatchDirectoryOptions,
            _cancel: Option<CancellationToken>,
        ) -> Result<BrokerClientWatchDirectoryStream> {
            unreachable!()
        }
        async fn create_directory(
            &self,
            _address: Url,
            _options: CreateDirectoryOptions,
        ) -> Result<ObjectInfo> {
            unreachable!()
        }
        async fn delete_directory(
            &self,
            _address: Url,
            _options: DeleteDirectoryOptions,
        ) -> Result<()> {
            unreachable!()
        }
        async fn copy(
            &self,
            _source: Url,
            _destination: Url,
            _options: CopyOptions,
        ) -> Result<WriteResult> {
            unreachable!()
        }
        async fn rename(
            &self,
            _source: Url,
            _destination: Url,
            _options: RenameOptions,
        ) -> Result<()> {
            unreachable!()
        }
        async fn update_metadata(
            &self,
            _address: Url,
            _options: UpdateMetadataOptions,
        ) -> Result<ObjectInfo> {
            unreachable!()
        }
        async fn check_access(
            &self,
            _address: Url,
            _operations: AccessOps,
        ) -> Result<AccessDecision> {
            unreachable!()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_stored_access_refreshes_before_bring_up_and_persists_its_expiry() {
        if !in_child("expired_stored_access_refreshes_before_bring_up_and_persists_its_expiry") {
            return;
        }
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let host = register_host();
        let oidc = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth-config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "openid_configuration": format!("{}/openid", oidc.uri()),
                "clients": {"default": {"client_id": "default"}}
            })))
            .mount(&oidc)
            .await;
        Mock::given(method("GET"))
            .and(path("/openid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "issuer": oidc.uri(),
                "token_endpoint": format!("{}/token", oidc.uri())
            })))
            .mount(&oidc)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=stored-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-access",
                "refresh_token": "fresh-refresh",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&oidc)
            .await;
        let state = DiscoveryState::new("default");
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(
            BrokerDriver::new(
                oidc.uri(),
                false,
                None,
                None,
                state.clone(),
                reqwest::Client::new(),
                Weak::new(),
            )
            .with_test_verify_transport(Arc::new(AcceptingTransport)),
        );
        let expired = oauth_secret_store::oauth_bundle(
            "expired-access",
            Some("stored-refresh"),
            Some(SystemTime::now() - Duration::from_secs(3600)),
        );
        assert!(matches!(
            persist(&driver, &expired, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig::default()));
        let id = ConnectionId("expired-stored-access".into());
        let connection = Connection {
            id: id.clone(),
            backend_kind: KIND.into(),
            display_name: id.0.clone(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        };
        let authenticated = set
            .add_connection(connection, driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        assert!(matches!(authenticated,
            ConnectionAuthState::Authenticated { expires_at: Some(expires_at), .. }
                if expires_at > SystemTime::now()));
        assert_eq!(state.access_token().await.as_deref(), Some("fresh-access"));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 2);
        let stored_pair = pair(&stored.credentials);
        assert_eq!(stored_pair.access_token, "fresh-access");
        assert_eq!(stored_pair.refresh_token, "fresh-refresh");
        assert!(
            stored_pair
                .access_expires_at
                .is_some_and(|at| at > SystemTime::now())
        );
        assert!(
            state
                .access_token_expires_at()
                .await
                .is_some_and(|at| at > SystemTime::now())
        );
        set.unregister_connection(&id).await.unwrap();
        oidc.verify().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oauth_replacement_persists_before_activation() {
        if !in_child("oauth_replacement_persists_before_activation") {
            return;
        }
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let host = register_host();
        let oidc = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth-config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "openid_configuration": format!("{}/openid", oidc.uri()),
                "clients": {"default": {"client_id": "default"}}
            })))
            .mount(&oidc)
            .await;
        Mock::given(method("GET"))
            .and(path("/openid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "issuer": oidc.uri(),
                "token_endpoint": format!("{}/token", oidc.uri())
            })))
            .mount(&oidc)
            .await;
        let state = DiscoveryState::new("default");
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(
            BrokerDriver::new(
                oidc.uri(),
                false,
                None,
                None,
                state.clone(),
                reqwest::Client::new(),
                Weak::new(),
            )
            .with_test_verify_transport(Arc::new(AcceptingTransport)),
        );
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig::default()));
        let id = ConnectionId("replace-oauth".into());
        let connection = Connection {
            id: id.clone(),
            backend_kind: KIND.into(),
            display_name: id.0.clone(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        };
        let interactive = oauth_secret_store::oauth_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        assert!(matches!(
            set.add_connection(connection, driver.clone(), interactive.clone(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(pair(&stored.credentials).access_token, "interactive-access");
        assert_eq!(
            pair(&stored.credentials).refresh_token,
            "interactive-refresh"
        );
        let old_identity = driver.identity_gen();
        let replacement = oauth_secret_store::oauth_bundle(
            "replacement-access",
            Some("replacement-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        assert!(matches!(
            set.update_credentials(&id, replacement.clone(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let replaced = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(replaced.generation, stored.generation + 1);
        let replaced_pair = pair(&replaced.credentials);
        assert_eq!(replaced_pair.access_token, "replacement-access");
        assert_eq!(replaced_pair.refresh_token, "replacement-refresh");
        // Staging represents expiry as a remaining duration before rebuilding
        // the timestamp, so nanosecond equality with the input is not required.
        assert!(
            replaced_pair
                .access_expires_at
                .is_some_and(|at| at > SystemTime::now())
        );
        assert_eq!(set.persist_debt(&id), Some(false));
        assert_eq!(
            state.refresh_token().await.as_deref(),
            Some("replacement-refresh")
        );
        assert!(driver.identity_gen() > old_identity);

        // A genuine concurrent identity replacement fences a candidate even
        // when it knows the current durable generation.
        assert_eq!(
            persist_at_generation(
                &driver,
                &interactive,
                Expect::Generation(replaced.generation),
                WriteKind::SignIn,
                old_identity
            )
            .unwrap_err()
            .code(),
            ErrorCode::AuthCancelled
        );
        assert_eq!(
            driver
                .load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .credentials,
            replaced.credentials
        );
        assert!(
            oidc.received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.url.path() != "/token")
        );
        set.unregister_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_to_m2m_replacement_keeps_background_refreshing() {
        if !in_child("interactive_to_m2m_replacement_keeps_background_refreshing") {
            return;
        }
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let host = register_host();
        let oidc = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth-config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "openid_configuration": format!("{}/openid", oidc.uri()),
                "clients": {"default": {"client_id": "default"}}
            })))
            .mount(&oidc)
            .await;
        Mock::given(method("GET"))
            .and(path("/openid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "issuer": oidc.uri(),
                "token_endpoint": format!("{}/token", oidc.uri())
            })))
            .mount(&oidc)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "machine-access",
                "token_type": "Bearer",
                "expires_in": 1
            })))
            .mount(&oidc)
            .await;
        let state = DiscoveryState::new("default");
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(
            BrokerDriver::new(
                oidc.uri(),
                false,
                None,
                None,
                state.clone(),
                reqwest::Client::new(),
                Weak::new(),
            )
            .with_test_verify_transport(Arc::new(AcceptingTransport)),
        );
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
            min_refresh_delay: Duration::from_millis(50),
            ..Default::default()
        }));
        let id = ConnectionId("switch-to-m2m".into());
        let connection = Connection {
            id: id.clone(),
            backend_kind: KIND.into(),
            display_name: id.0.clone(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        };
        let interactive = oauth_secret_store::oauth_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        assert!(matches!(
            set.add_connection(connection, driver.clone(), interactive.clone(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(pair(&stored.credentials).access_token, "interactive-access");
        assert_eq!(
            pair(&stored.credentials).refresh_token,
            "interactive-refresh"
        );
        let mut machine = SecretBundle::default();
        for (key, value) in [("client_id", "service"), ("client_secret", "secret")] {
            machine.fields.insert(
                key.into(),
                SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
            );
        }
        assert!(matches!(
            set.update_credentials(&id, machine, None).await.unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let requests = oidc.received_requests().await.unwrap();
                let grants = requests
                    .iter()
                    .filter(|request| {
                        request.url.path() == "/token"
                            && String::from_utf8_lossy(&request.body)
                                .contains("grant_type=client_credentials")
                    })
                    .count();
                if grants >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the M2M replacement must run a background client-credentials grant");
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("machine-access")
        );
        assert_eq!(
            state.client_credentials().await,
            Some(("service".into(), "secret".into()))
        );
        assert!(
            !oidc
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| {
                    request.url.path() == "/token"
                        && String::from_utf8_lossy(&request.body)
                            .contains("grant_type=refresh_token")
                })
        );
        let durable = oauth_secret_store::read_pair(
            PLUGIN_NAME,
            KEYRING_BACKEND_KIND,
            &driver.stable_id().unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(durable.generation, stored.generation);
        assert_eq!(durable.to_bundle(), stored.credentials);
    }

    #[tokio::test]
    async fn same_key_connections_adopt_a_peers_pair_and_principal() {
        if !in_child("same_key_connections_adopt_a_peers_pair_and_principal") {
            return;
        }
        let host = register_host();
        let live = driver();
        let peer = driver();
        assert_eq!(live.stable_id(), peer.stable_id());
        let alice = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlIiwic3ViIjoiYWxpY2UiLCJhenAiOiJkZWZhdWx0In0.c2ln";
        let bob = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlIiwic3ViIjoiYm9iIiwiYXpwIjoiZGVmYXVsdCJ9.c2ln";
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let first = oauth_secret_store::oauth_bundle(alice, Some("alice-refresh"), expires);
        assert!(
            live.activate_replacing(&first, live.identity_gen())
                .await
                .unwrap()
        );
        *host.publication.lock().unwrap() = Some(live.state.clone());
        assert!(matches!(
            persist(&live, &first, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        assert_eq!(
            peer.load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .generation,
            1
        );

        let second = oauth_secret_store::oauth_bundle(bob, Some("bob-refresh"), expires);
        assert!(
            peer.activate_replacing(&second, peer.identity_gen())
                .await
                .unwrap()
        );
        *host.publication.lock().unwrap() = Some(peer.state.clone());
        assert!(matches!(
            persist(&peer, &second, Expect::Generation(1), WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        let stored = live.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 2);
        assert_eq!(pair(&stored.credentials), pair(&second));
        let candidate = pair(&stored.credentials);
        let staging = DiscoveryState::new("default");
        let Obtained::Bearer { credentials, .. } = live
            .obtain_from_oauth(
                &staging,
                candidate.access_token.as_bytes(),
                Some(candidate.refresh_token.as_bytes()),
                candidate.access_expires_at,
                GrantPolicy::NonConsumingOnly,
            )
            .await
            .unwrap()
        else {
            panic!("a fresh peer credential must be usable without a grant");
        };
        assert_eq!(live.state.access_token().await.as_deref(), Some(alice));
        assert!(
            live.activate(&credentials, live.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(live.state.access_token().await.as_deref(), Some(bob));
        *host.publication.lock().unwrap() = Some(live.state.clone());
        assert!(matches!(
            persist(
                &live,
                &stored.credentials,
                Expect::Generation(2),
                WriteKind::Rotation
            )
            .unwrap(),
            PersistOutcome::Unchanged { generation: 2 }
        ));
    }

    #[tokio::test]
    async fn probes_and_discriminated_connections_leave_the_shared_pair_writable() {
        if !in_child("probes_and_discriminated_connections_leave_the_shared_pair_writable") {
            return;
        }
        register_host();
        let live = driver();
        let first = oauth_secret_store::oauth_bundle("live-access", Some("live-refresh"), None);
        assert!(matches!(
            persist(&live, &first, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        for _ in 0..2 {
            let probe = driver();
            let stored = probe.load_stored_credentials().await.unwrap().unwrap();
            assert_eq!(pair(&stored.credentials), pair(&first));
            let expired = oauth_secret_store::oauth_bundle(
                "expired-access",
                Some("live-refresh"),
                Some(SystemTime::now() - Duration::from_secs(3600)),
            );
            assert!(matches!(
                probe
                    .obtain(&expired, GrantPolicy::NonConsumingOnly, None)
                    .await
                    .unwrap(),
                Obtained::WouldConsume
            ));
        }
        let scoped = driver().with_persistence_id("separate-account");
        assert_ne!(live.stable_id(), scoped.stable_id());
        assert!(scoped.load_stored_credentials().await.unwrap().is_none());
        let separate =
            oauth_secret_store::oauth_bundle("separate-access", Some("separate-refresh"), None);
        assert!(matches!(
            persist(&scoped, &separate, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        let rotated = oauth_secret_store::oauth_bundle("next-access", Some("next-refresh"), None);
        assert!(matches!(
            persist(&live, &rotated, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        assert_eq!(
            pair(
                &live
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            pair(&rotated)
        );
        assert_eq!(
            pair(
                &scoped
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            pair(&separate)
        );
    }

    #[tokio::test]
    async fn a_rotation_after_a_sign_in_is_still_persistable() {
        if !in_child("a_rotation_after_a_sign_in_is_still_persistable") {
            return;
        }
        let host = register_host();
        let driver = driver();
        *host.publication.lock().unwrap() = Some(driver.state.clone());
        let generation = driver
            .state
            .replace_tokens_if_identity_unchanged(
                "access-0".into(),
                Some("refresh-0".into()),
                None,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let epoch = driver.identity_epoch();
        let lease = oauth_secret_store::IdentityLease::at_generation(&epoch, generation);
        driver.interactive_persist()("access-0", Some("refresh-0".into()), None, generation)
            .unwrap();
        assert!(
            driver
                .state
                .install_tokens_if_identity_unchanged(
                    "access-1".into(),
                    Some("refresh-1".into()),
                    None,
                    generation,
                )
                .await
        );
        assert!(lease.is_current());
        assert_eq!(driver.identity_gen(), generation);
        let rotated = oauth_secret_store::oauth_bundle("access-1", Some("refresh-1"), None);
        assert!(matches!(
            persist(
                &driver,
                &rotated,
                Expect::Generation(1),
                WriteKind::Rotation
            )
            .unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        let old = oauth_secret_store::oauth_bundle("access-0", Some("refresh-0"), None);
        assert!(matches!(
            persist(&driver, &old, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Conflict { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 2);
        assert_eq!(pair(&stored.credentials), pair(&rotated));
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(&stored.credentials),
            Some(1)
        );
        driver
            .state
            .set_client_credentials("service".into(), "secret".into())
            .await;
        assert!(!lease.is_current());
        assert_eq!(
            driver.interactive_persist()("access-1", Some("refresh-1".into()), None, generation)
                .unwrap_err()
                .code(),
            ErrorCode::AuthCancelled
        );
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let stored =
            oauth_secret_store::read_pair(PLUGIN_NAME, KEYRING_BACKEND_KIND, &driver.stable)
                .unwrap()
                .unwrap();
        assert_eq!(pair(&stored.to_bundle()), pair(&rotated));
    }

    #[tokio::test]
    async fn m2m_connections_ignore_an_interactive_siblings_pair() {
        if !in_child("m2m_connections_ignore_an_interactive_siblings_pair") {
            return;
        }
        let host = register_host();
        let peer = driver();
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let interactive = oauth_secret_store::oauth_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            expires,
        );
        *host.publication.lock().unwrap() = Some(peer.state.clone());
        assert!(matches!(
            persist(&peer, &interactive, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        for configured_file in [false, true] {
            let mut machine = driver();
            assert_eq!(machine.stable_id(), peer.stable_id());
            let mut credentials = oauth_secret_store::oauth_bundle("machine-access", None, expires);
            if configured_file {
                machine.client_secret_file = Some("/unused/service-secret".into());
            } else {
                for (key, value) in [("client_id", "service"), ("client_secret", "secret")] {
                    credentials.fields.insert(
                        key.into(),
                        SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
                    );
                }
            }
            assert!(
                machine
                    .activate(&credentials, machine.identity_gen())
                    .await
                    .unwrap()
            );
            let generation = machine.identity_gen();
            assert!(machine.load_stored_credentials().await.unwrap().is_none());
            assert_eq!(
                machine.state.access_token().await.as_deref(),
                Some("machine-access")
            );
            assert_eq!(machine.identity_gen(), generation);
            assert!(!machine.state.interactive_identity());
            assert_eq!(
                machine.state.client_credentials().await.is_some(),
                !configured_file
            );

            // Only an explicit identity replacement opts this connection into
            // the interactive lineage; a configured secret file stays inert.
            assert!(
                machine
                    .activate_replacing(&interactive, generation)
                    .await
                    .unwrap()
            );
            assert!(machine.state.interactive_identity());
            assert!(machine.state.client_credentials().await.is_none());
            assert_eq!(
                pair(
                    &machine
                        .load_stored_credentials()
                        .await
                        .unwrap()
                        .unwrap()
                        .credentials
                ),
                pair(&interactive)
            );
        }
        assert_eq!(
            pair(
                &peer
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            pair(&interactive)
        );
    }

    #[tokio::test]
    async fn a_conditional_credential_replacement_starts_a_new_sign_in() {
        if !in_child("a_conditional_credential_replacement_starts_a_new_sign_in") {
            return;
        }
        let host = register_host();
        let driver = driver();
        *host.publication.lock().unwrap() = Some(driver.state.clone());
        let initial = oauth_secret_store::oauth_bundle("access", Some("refresh"), None);
        persist(&driver, &initial, Expect::Absent, WriteKind::SignIn).unwrap();
        let replacement = initial;
        assert!(matches!(
            persist(
                &driver,
                &replacement,
                Expect::Generation(1),
                WriteKind::Rotation
            )
            .unwrap(),
            PersistOutcome::Unchanged { generation: 1 }
        ));
        assert!(matches!(
            persist(
                &driver,
                &replacement,
                Expect::Generation(1),
                WriteKind::SignIn
            )
            .unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        assert!(matches!(
            persist(
                &driver,
                &replacement,
                Expect::Generation(1),
                WriteKind::SignIn
            )
            .unwrap(),
            PersistOutcome::Conflict { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 2);
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(&stored.credentials),
            Some(2)
        );
        assert_eq!(pair(&stored.credentials), pair(&replacement));
        let rotated =
            oauth_secret_store::oauth_bundle("rotated-access", Some("rotated-refresh"), None);
        assert!(matches!(
            persist(
                &driver,
                &rotated,
                Expect::Generation(2),
                WriteKind::Rotation
            )
            .unwrap(),
            PersistOutcome::Written { generation: 3 }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 3);
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(&stored.credentials),
            Some(2)
        );
    }

    #[tokio::test]
    async fn pair_verbs_preserve_tokens_and_compare_generations() {
        if !in_child("pair_verbs_preserve_tokens_and_compare_generations") {
            return;
        }
        let host = register_host();
        let mut driver = driver();
        let state = driver.state.clone();
        *host.publication.lock().unwrap() = Some(state.clone());
        let stable = driver.stable_id().unwrap();
        // Legacy fields cannot seed a credential lineage.
        host.secrets.lock().unwrap().insert(
            (
                driver.backend_kind().into(),
                stable.0.clone(),
                "refresh_token".into(),
            ),
            SecretBytes(b"legacy-refresh".to_vec()),
        );
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let first = oauth_secret_store::oauth_bundle("stored-access", Some("rt-1"), expires);
        assert!(matches!(
            persist(&driver, &first, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(loaded.generation, 1);
        assert_eq!(pair(&loaded.credentials), pair(&first));
        assert!(matches!(
            persist(&driver, &first, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Unchanged { generation: 1 }
        ));

        let second = oauth_secret_store::oauth_bundle("next-access", Some("rt-2"), expires);
        for expected in [Expect::Absent, Expect::Generation(0)] {
            let PersistOutcome::Conflict {
                stored: Some(stored),
            } = persist(&driver, &second, expected, WriteKind::Rotation).unwrap()
            else {
                panic!("a mismatched expectation must conflict");
            };
            assert_eq!(stored.generation, 1);
            assert_eq!(pair(&stored.credentials), pair(&first));
        }
        assert!(matches!(
            persist(&driver, &second, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));

        for refresh in [None, Some("")] {
            let bearer = oauth_secret_store::oauth_bundle("access-only", refresh, expires);
            assert!(matches!(
                persist(&driver, &bearer, Expect::Any, WriteKind::SignIn).unwrap(),
                PersistOutcome::NotPersistable
            ));
        }
        let mut m2m = second.clone();
        for (key, value) in [("client_id", "machine"), ("client_secret", "secret")] {
            m2m.fields.insert(
                key.into(),
                SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
            );
        }
        assert!(matches!(
            persist(&driver, &m2m, Expect::Any, WriteKind::SignIn).unwrap(),
            PersistOutcome::NotPersistable
        ));
        driver.client_secret_file = Some("/unused/secret".into());
        assert!(matches!(
            persist(&driver, &second, Expect::Any, WriteKind::SignIn).unwrap(),
            PersistOutcome::NotPersistable
        ));
        driver.client_secret_file = None;
        assert_eq!(
            driver
                .load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .generation,
            2
        );

        assert!(matches!(
            persist(&driver, &first, Expect::Generation(2), WriteKind::Rotation).unwrap(),
            PersistOutcome::Written { generation: 3 }
        ));
        assert_eq!(
            driver
                .load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .generation,
            3
        );
        let superseded_generation = driver.identity_gen();
        state
            .replace_tokens_if_identity_unchanged(
                "winner".into(),
                Some("rt-winner".into()),
                None,
                state.identity_generation(),
            )
            .await
            .unwrap();
        assert_eq!(
            persist_at_generation(
                &driver,
                &second,
                Expect::Any,
                WriteKind::SignIn,
                superseded_generation
            )
            .unwrap_err()
            .code(),
            ErrorCode::AuthCancelled
        );
        assert_eq!(
            pair(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            pair(&first)
        );

        host.fail_reads.store(true, Ordering::SeqCst);
        assert_eq!(
            driver.load_stored_credentials().await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );
        host.fail_reads.store(false, Ordering::SeqCst);
        *host.publication.lock().unwrap() = None;
        with_store_lock(driver.backend_kind(), &stable, || {
            futures::executor::block_on(driver.delete_credentials())
        })
        .unwrap();
        assert!(
            host.secrets
                .lock()
                .unwrap()
                .keys()
                .all(|key| key.2 == "oauth_pair_generation")
        );
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let winner = oauth_secret_store::oauth_bundle("winner", Some("rt-winner"), None);
        assert!(matches!(
            persist(&driver, &winner, Expect::Generation(3), WriteKind::Rotation).unwrap(),
            PersistOutcome::Conflict { stored: None }
        ));
    }

    #[tokio::test]
    async fn interactive_and_set_writes_acquire_store_before_publication() {
        if !in_child("interactive_and_set_writes_acquire_store_before_publication") {
            return;
        }
        let host = register_host();
        let driver = driver();
        *host.publication.lock().unwrap() = Some(driver.state.clone());
        let generation = driver
            .state
            .replace_tokens_if_identity_unchanged(
                "access".into(),
                Some("refresh".into()),
                None,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let sign_in = driver.interactive_persist();
        sign_in("access", Some("refresh".into()), None, generation).unwrap();
        let bundle = oauth_secret_store::oauth_bundle("access", Some("refresh"), None);
        assert!(matches!(
            persist(&driver, &bundle, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Unchanged { generation: 1 }
        ));
        sign_in("access", None, None, generation).unwrap();
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        assert_eq!(host.lock_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn sign_in_writers_lock_and_fence_the_complete_pair() {
        if !in_child("sign_in_writers_lock_and_fence_the_complete_pair") {
            return;
        }
        let host = register_host();
        let driver = driver();
        *host.publication.lock().unwrap() = Some(driver.state.clone());
        let persist = driver.interactive_persist();
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let generation = driver
            .state
            .replace_tokens_if_identity_unchanged(
                "access".into(),
                Some("refresh".into()),
                None,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let epoch = driver.identity_epoch();
        let lease = oauth_secret_store::IdentityLease::at_generation(&epoch, generation);
        assert!(lease.is_current());
        persist("access", Some("refresh".into()), expires, generation).unwrap();
        assert_eq!(host.lock_calls.load(Ordering::SeqCst), 1);
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, 1);
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(&stored.credentials),
            Some(1)
        );
        assert_eq!(
            pair(&stored.credentials),
            pair(&oauth_secret_store::oauth_bundle(
                "access",
                Some("refresh"),
                expires,
            ))
        );

        let winner = driver
            .state
            .replace_tokens_if_identity_unchanged(
                "winner".into(),
                Some("winner-refresh".into()),
                None,
                generation,
            )
            .await
            .unwrap();
        assert!(!lease.is_current());
        persist("winner", Some("winner-refresh".into()), expires, winner).unwrap();
        let calls = host.lock_calls.load(Ordering::SeqCst);
        for refresh in [Some("stale".into()), None, Some(String::new())] {
            assert_eq!(
                persist("stale", refresh, expires, generation)
                    .unwrap_err()
                    .code(),
                ErrorCode::AuthCancelled
            );
        }
        assert_eq!(host.lock_calls.load(Ordering::SeqCst), calls);
        assert_eq!(
            pair(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            )
            .refresh_token,
            "winner-refresh"
        );
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            Some(2)
        );

        for refresh in [None, Some(String::new())] {
            persist("winner", Some("winner-refresh".into()), expires, winner).unwrap();
            let calls = host.lock_calls.load(Ordering::SeqCst);
            persist("winner", refresh, expires, winner).unwrap();
            assert_eq!(host.lock_calls.load(Ordering::SeqCst), calls + 1);
            assert!(
                host.secrets
                    .lock()
                    .unwrap()
                    .keys()
                    .all(|key| key.2 == "oauth_pair_generation")
            );
        }
    }
}
