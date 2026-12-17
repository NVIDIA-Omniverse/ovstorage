// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `ConnectionAuthDriver` for the Omniverse Storage Service backend
//! (RFC-0066). The generic `ConnectionSet<OmniverseStorageDriver>` embedded on
//! the crate's `OmniverseStorageLayer` (private) owns the `ConnectionAuthState`
//! machine, single-flight bring-up, cooldown, background-refresh scheduling,
//! cross-process coalescing, and the data-path recovery loop; this driver
//! supplies only the OAuth protocol verbs (obtain / verify / activate / refresh /
//! interactive / classify) plus secret persistence, wrapping the existing
//! `auth`/`factory` machinery. `obtain` grants against a driver-PRIVATE staging
//! `DiscoveryState` and `verify` probes over an EPHEMERAL transport, so neither
//! ever touches the live token cell; only `activate` installs a proven bearer
//! onto it at commit time. The single exception is named where it lives: a
//! REGISTERED grant on a direct-endpoint connection that is handed no
//! credential clears the live cell, because that is what removing a credential
//! means and no other verb is called on that path. One driver instance is bound to one connection (it
//! carries that connection's discovery context + shared `DiscoveryState` token
//! cell the transport interceptor reads).
//!
//! Discovery connections treat caller-supplied credential bundles as host-owned:
//! only the access token or replayable M2M grant is served, host refresh tokens
//! are ignored, and durable credentials are neither read nor changed. Interactive
//! sign-in returns ownership to the plugin; stored-row adoption is plugin-owned.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ovstorage_plugin::connection::{
    AuthErrorClass, ConnectionAuthDriver, Expect, GrantPolicy, Obtained, PersistOutcome, Refreshed,
    StoredCredentials, SuppliedAnonymousCommit, SuppliedBearerCommit, WriteKind,
};
use ovstorage_plugin::{
    AuthEventStream, AuthReason, CancellationToken, Connection, ConnectionAuthState, ConnectionId,
    Error, ErrorCode, InteractiveAuthCapability, Result, SecretBundle, SecretBytes, SecretValue,
    oauth_secret_store, race_cancel,
};

use crate::auth::{
    self, DiscoveryState, drive_client_credentials_grant, drive_interactive_login_with_fence,
    drive_refresh_token_grant,
};
use crate::config;
use crate::factory::{
    PLUGIN_NAME, SeedOutcome, discover_address_space, seed_connection_auth,
    warn_direct_credentials_unusable,
};
use crate::setup::CallDeadline;
use crate::transport::OmniverseStorageTransport;

/// Internal handoff from an interactive stream to the set's credential commit.
/// Caller-supplied ingress discards this reserved field. The set strips it from
/// the held interactive copy after its final credential fence.
/// The stamp is omitted from obtain/refresh results and durable pair serialization.
const INTERACTIVE_HOST_GENERATION: &str = "services_client_interactive_host_generation";

/// Who controls this connection's credential lineage and durable-store access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CredentialOwner {
    /// No credential is established yet; store verbs behave as for `Plugin`.
    Unassigned,
    /// The host passed the credential in: serve it and nothing else.
    Host,
    /// Interactive sign-in or warm-continue/adoption of a durable row.
    Plugin,
}

/// Temporary protection is independent of committed or parked ownership, so a
/// cancelled update restores the current credential's authority on drop.
struct HostUpdateGuard(Arc<HostUpdates>);

#[derive(Default)]
struct HostUpdates {
    // This mutex covers only enrollment and retirement, never store I/O.
    state: parking_lot::Mutex<HostUpdateState>,
    drained: tokio::sync::Notify,
}

#[derive(Default)]
struct HostUpdateState {
    active: usize,
    retired: bool,
    /// Advances on enrollment and rejection, fencing older interactive flows
    /// even after the update guard has been dropped.
    generation: u64,
}

impl HostUpdates {
    fn begin(self: &Arc<Self>) -> Option<HostUpdateGuard> {
        let mut state = self.state.lock();
        if state.retired {
            return None;
        }
        state.generation = state
            .generation
            .checked_add(1)
            .expect("host update generation exhausted");
        state.active += 1;
        Some(HostUpdateGuard(self.clone()))
    }

    fn note_rejected(&self) {
        let mut state = self.state.lock();
        state.generation = state
            .generation
            .checked_add(1)
            .expect("host update generation exhausted");
    }

    fn generation(&self) -> u64 {
        self.state.lock().generation
    }

    /// Shared fence for interactive installation, persistence, stream consumption,
    /// and the final credential commit. Enrollment or rejection keeps older flows
    /// fenced after active updates drain; a fresh flow captures the new generation.
    fn interactive_fence(&self, captured_generation: u64) -> bool {
        let state = self.state.lock();
        !state.retired && state.active == 0 && state.generation == captured_generation
    }

    fn is_pending(&self) -> bool {
        self.state.lock().active != 0
    }

    async fn finish(&self) {
        loop {
            let drained = self.drained.notified();
            tokio::pin!(drained);
            drained.as_mut().enable();
            {
                let mut state = self.state.lock();
                state.retired = true;
                if state.active == 0 {
                    return;
                }
            }
            drained.await;
        }
    }
}

impl Drop for HostUpdateGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        if state.active == 0 {
            self.0.drained.notify_waiters();
        }
    }
}

/// Per-connection OAuth driver. Holds the connection's discovery URL, the shared
/// [`DiscoveryState`] (the token cell the transport's `AuthorizationInterceptor`
/// reads, and where `refresh`/`interactive` install fresh tokens), the transport
/// for the auth-gated probe, a shared HTTP client, and the stable keyring id.
pub struct OmniverseStorageDriver {
    /// The connection's HTTP discovery root, or `None` when it is configured
    /// with a direct gRPC endpoint. `None` means there is no auth-config, so no
    /// OIDC grant of any kind can run and the connection takes no part in
    /// credential persistence — it can still carry a bearer the host supplies
    /// and replaces directly.
    discovery_url: Option<String>,
    state: DiscoveryState,
    transport: OmniverseStorageTransport,
    http: reqwest::Client,
    /// Stable cross-process/cross-restart id (discovery URL + OIDC client +
    /// durable account discriminator) for the secret store + refresh lock — the host
    /// `ConnectionId` is `pid+nanos`.
    ///
    /// `None` for a direct-endpoint connection, which has no credential to
    /// persist and therefore no durable key.
    stable: Option<ConnectionId>,
    /// Shared with the interactive flow's persistence callback.
    owner: Arc<parking_lot::Mutex<CredentialOwner>>,
    /// A rejected supplied replacement blocks row adoption and removal while parked.
    /// Consumed plugin refresh grants may still be persisted until activation.
    pending_host_update: Arc<AtomicBool>,
    /// Includes updates waiting for the local grant lock. Each attempt releases
    /// its own guard, so cancellation cannot unprotect another queued update.
    in_flight_host_updates: Arc<HostUpdates>,
    /// Recovery authority comes from the committed host bundle, not cached pairs
    /// retained by the live cell's same-identity merge.
    committed_host_m2m: Arc<AtomicBool>,
    /// Warn once per connection when a host bundle carries a refresh token.
    warned_host_refresh_ignored: AtomicBool,
    /// Warn once per connection when a credential is supplied to a deployment
    /// that publishes no auth-config, and is therefore ignored.
    warned_no_auth_config: AtomicBool,
    /// Latched the first time this connection reports that part of the bundle
    /// it was handed cannot be acted on. `obtain` runs per operation — every
    /// add, probe and recovery — and an unchanging misconfiguration does not
    /// become news by being restated.
    warned_credentials_unusable: std::sync::atomic::AtomicBool,
    /// Latched the first time this connection is seen sending a bearer over a
    /// cleartext channel. Same reasoning as the field above: `obtain` runs per
    /// operation, and a standing property of the configuration is not news each
    /// time it is restated.
    warned_plaintext_bearer: std::sync::atomic::AtomicBool,
    /// The operator's stated acceptance of sending a bearer over a cleartext
    /// channel that leaves this machine, from
    /// [`config::ALLOW_PLAINTEXT_CREDENTIALS_KEY`].
    ///
    /// A parameter rather than a config lookup at the point of use, so the one
    /// place that reads the key is the layer that builds the connection, and so
    /// every route into this driver — including this public constructor — has to
    /// answer the question rather than inherit a default.
    allow_plaintext_credentials: bool,
    /// A fingerprint of the last bearer `obtain` minted from a bundle that
    /// carried only a client pair, together with that pair. Activating that
    /// bearer installs it under the pair's origin, so the pair's later grants
    /// keep the watch identity of the bearer it first minted.
    pair_minted: parking_lot::Mutex<Option<String>>,
    /// Back-reference to the layer that owns this connection's routing
    /// instance, so the `on_authenticated` hook can discover and install the
    /// connection's address roots inside the authenticated transition. `Weak`:
    /// the layer owns the `ConnectionSet` that owns this driver, so an `Arc`
    /// would be a cycle. `None` for a driver built outside a layer (tests, and
    /// the probe path), where there is no routing view to populate.
    layer: Option<std::sync::Weak<crate::layer::OmniverseStorageLayer>>,
}

impl OmniverseStorageDriver {
    pub fn new(
        discovery_url: Option<String>,
        state: DiscoveryState,
        transport: OmniverseStorageTransport,
        http: reqwest::Client,
        persistence_id: &str,
        allow_plaintext_credentials: bool,
    ) -> Result<Self> {
        // Scope the durable key by the OIDC client identity too: two
        // connections to the same discovery URL under different clients are
        // distinct refresh-token lineages and must not share one stored secret /
        // refresh lease. `client_name` lives on the shared `DiscoveryState`.
        // `persistence_id` separates two connections that agree on both.
        // Validated here as well as in the layer: this constructor is public,
        // so it is a way into the durable key that does not pass through
        // config parsing.
        let persistence_id = oauth_secret_store::validate_persistence_id(persistence_id)?;
        // Validated even for a direct-endpoint connection, which derives no key:
        // an operator who sets `persistence_id` on one should hear that it is
        // malformed rather than have it silently ignored.
        let stable = discovery_url.as_deref().map(|url| {
            oauth_secret_store::conn_id_from_url_and_account(
                url,
                state.client_name(),
                persistence_id,
            )
        });
        Ok(Self {
            discovery_url,
            state,
            transport,
            http,
            stable,
            owner: Arc::new(parking_lot::Mutex::new(CredentialOwner::Unassigned)),
            pending_host_update: Arc::new(AtomicBool::new(false)),
            in_flight_host_updates: Arc::new(HostUpdates::default()),
            committed_host_m2m: Arc::new(AtomicBool::new(false)),
            warned_host_refresh_ignored: AtomicBool::new(false),
            warned_no_auth_config: AtomicBool::new(false),
            warned_credentials_unusable: std::sync::atomic::AtomicBool::new(false),
            warned_plaintext_bearer: std::sync::atomic::AtomicBool::new(false),
            allow_plaintext_credentials,
            pair_minted: parking_lot::Mutex::new(None),
            layer: None,
        })
    }

    /// Bind this driver to the layer whose routing instance serves its
    /// connection, so the `on_authenticated` hook can install the connection's
    /// address roots before an authenticated transition is reported.
    pub(crate) fn with_layer(
        mut self,
        layer: std::sync::Weak<crate::layer::OmniverseStorageLayer>,
    ) -> Self {
        self.layer = Some(layer);
        self
    }

    /// This connection's identity epoch, for minting a flow's lease.
    pub fn identity_epoch(&self) -> std::sync::Arc<dyn oauth_secret_store::IdentityEpoch> {
        std::sync::Arc::new(self.state.clone())
    }

    /// Whether this connection is configured with a direct gRPC endpoint, and
    /// therefore has no auth-config, no grant of any kind, and no durable key.
    fn is_direct(&self) -> bool {
        self.discovery_url.is_none()
    }

    fn owner(&self) -> CredentialOwner {
        *self.owner.lock()
    }

    fn set_owner(&self, owner: CredentialOwner) {
        *self.owner.lock() = owner;
    }

    fn is_host_owned(&self) -> bool {
        self.owner() == CredentialOwner::Host
    }

    fn has_held_host_bundle(&self) -> bool {
        self.is_host_owned() || self.pending_host_update.load(Ordering::SeqCst)
    }

    fn has_host_bundle(&self) -> bool {
        self.has_held_host_bundle() || self.in_flight_host_updates.is_pending()
    }

    fn can_regrant_host_m2m(&self) -> bool {
        self.committed_host_m2m.load(Ordering::SeqCst)
            && !self.pending_host_update.load(Ordering::SeqCst)
            && !self.in_flight_host_updates.is_pending()
    }

    /// Drop the host's refresh token. Whether the remaining credential reports
    /// an expiry is decided once, in `obtain`, by [`can_renew`].
    fn strip_host_refresh(&self, creds: &SecretBundle) -> SecretBundle {
        let mut effective = creds.clone();
        let machine = m2m_pair(creds).is_some();
        if let Some(SecretValue::OAuthToken { refresh, .. }) = effective.fields.get_mut("oauth") {
            let dropped_refresh = refresh.take().is_some_and(|rt| !rt.0.is_empty());
            if dropped_refresh
                && !self
                    .warned_host_refresh_ignored
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                let message = if machine {
                    "omniverse-storage-service: the refresh token supplied with a host credential \
                     bundle is not used on this connection; client credentials may still be used \
                     for M2M re-grants; rotate through update_connection_credentials"
                } else {
                    "omniverse-storage-service: the refresh token supplied with a host credential \
                     bundle is not used on this connection; rotate through \
                     update_connection_credentials"
                };
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    "{message}",
                );
            }
        }
        effective
    }

    /// The shared token cell (also held by the transport interceptor).
    pub fn state(&self) -> &DiscoveryState {
        &self.state
    }

    /// The transport this connection dispatches ops through.
    pub fn transport(&self) -> &OmniverseStorageTransport {
        &self.transport
    }

    async fn activate_inner(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
        replacing: bool,
    ) -> Result<bool> {
        // A proven explicit discovery replacement retires the previous
        // identity, while routine activation and direct endpoint rotation merge
        // into the current one. Ownership and tokens publish under one fence.
        let replacing = replacing && !self.is_direct();
        if let Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = credentials.fields.get("oauth")
        {
            let access = String::from_utf8(token.0.clone()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "omniverse-storage-service: oauth access token must be valid UTF-8",
                )
            })?;
            let refresh = match refresh {
                Some(rt) => Some(String::from_utf8(rt.0.clone()).map_err(|_| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "omniverse-storage-service: oauth refresh token must be valid UTF-8",
                    )
                })?),
                None => None,
            };
            let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
            // M2M (data-path recovery): if the effective bundle carries a
            // `client_credentials` pair — `obtain` stamps it through because the
            // grant ran on PRIVATE staging, so the live cell never cached it —
            // install the tokens AND cache the pair on the live cell atomically,
            // under the same identity-gen fence. This makes `has_silent_grant`
            // true the instant M2M bring-up commits (before the first background
            // refresh), so a data-path `UNAUTHENTICATED` classifies as a
            // recoverable credential and the recovery loop re-drives the grant.
            let client_credentials = m2m_pair(credentials);
            let has_m2m = client_credentials.is_some();
            let plugin_owned =
                client_credentials.is_none() && refresh.as_ref().is_some_and(|rt| !rt.is_empty());
            let host_owned = host_bundle_shape(credentials);
            let source = self.bundle_bearer_source(&access, client_credentials.as_ref());
            let committed = self
                .state
                .install_tokens_with_guarded_commit_if_identity_unchanged(
                    access,
                    refresh,
                    expires_in,
                    client_credentials,
                    expected_gen,
                    None,
                    replacing,
                    source,
                    || {
                        // Ownership and recovery authority belong to the same
                        // publication as the bearer, so a later interactive
                        // identity cannot be relabeled by this activation.
                        let owner = if replacing && !self.is_direct() && host_owned {
                            Some(CredentialOwner::Host)
                        } else if plugin_owned {
                            Some(CredentialOwner::Plugin)
                        } else if self.has_held_host_bundle() && host_owned {
                            // Stored-lineage bring-up can finish a parked add
                            // or rejected host update with the same authority.
                            Some(CredentialOwner::Host)
                        } else {
                            None
                        };
                        if let Some(owner) = owner {
                            self.committed_host_m2m
                                .store(owner == CredentialOwner::Host && has_m2m, Ordering::SeqCst);
                            self.set_owner(owner);
                            self.pending_host_update.store(false, Ordering::SeqCst);
                        }
                    },
                    |publish| publish(),
                )?
                .is_some();
            // Whether the fenced install committed (the primitive's own flag): the
            // `ConnectionSet` gates its set-side commit on this rather than a
            // post-hoc `identity_gen` re-read.
            return Ok(committed);
        }
        // A pair-only replacement installs no bearer, but its ownership still
        // belongs to this identity and must serialize with interactive commits.
        if replacing && !self.is_direct() && host_bundle_shape(credentials) {
            use oauth_secret_store::{IdentityEpoch, LeaseVerdict};
            let _publishing = self
                .state
                .publication_lock()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            return Ok(self.state.with_identity_fence(&mut |view| {
                if view.generation != expected_gen {
                    return LeaseVerdict::Superseded;
                }
                self.committed_host_m2m.store(true, Ordering::SeqCst);
                self.set_owner(CredentialOwner::Host);
                self.pending_host_update.store(false, Ordering::SeqCst);
                LeaseVerdict::Current
            }) == LeaseVerdict::Current);
        }
        // A bundle without tokens or a replacement pair installs nothing.
        Ok(true)
    }

    /// The source a bundle's bearer `access` is installed under, with the
    /// bundle's client pair `m2m`: a bearer `obtain` minted from that very
    /// pair shares the pair's origin, and any other bearer in a bundle was
    /// supplied. Every install of a bundle's bearer takes its source from here.
    fn bundle_bearer_source(
        &self,
        access: &str,
        m2m: Option<&(String, String)>,
    ) -> crate::auth::BearerSource {
        match m2m {
            Some((client_id, client_secret))
                if self.pair_minted.lock().as_deref()
                    == Some(pair_grant_fingerprint(access, client_id, client_secret).as_str()) =>
            {
                crate::auth::BearerSource::PairGrant
            }
            _ => crate::auth::BearerSource::Supplied,
        }
    }

    /// Fenced live-cell commit shared by `activate` and `refresh`:
    /// same-identity MERGE semantics, atomically caching the replayable M2M
    /// pair when one rides the bundle (so `has_silent_grant` holds the
    /// moment the commit lands), under the set-captured identity fence.
    /// The callback publishes ownership before the install releases its locks.
    /// Returns whether the install committed (a skip means a concurrent
    /// interactive success or credential update won).
    #[allow(clippy::too_many_arguments)]
    async fn commit_fenced(
        &self,
        access: String,
        refresh: Option<String>,
        expires_in: Option<Duration>,
        m2m: Option<&(String, String)>,
        expected_gen: u64,
        origin: u64,
        commit_ownership: impl FnOnce() + Send,
    ) -> bool {
        self.state
            .install_minted_tokens_with_commit_if_identity_unchanged(
                access,
                refresh,
                expires_in,
                m2m.cloned(),
                expected_gen,
                origin,
                commit_ownership,
            )
    }
}

/// Names a bearer together with the client pair it was granted from, without
/// holding either.
fn pair_grant_fingerprint(access: &str, client_id: &str, client_secret: &str) -> String {
    ovstorage_plugin::oauth_binding::fingerprint(&format!(
        "{}\n{}\n{}",
        ovstorage_plugin::oauth_binding::fingerprint(access),
        ovstorage_plugin::oauth_binding::fingerprint(client_id),
        ovstorage_plugin::oauth_binding::fingerprint(client_secret),
    ))
}

/// Extract a validated M2M `(client_id, client_secret)` pair from a bundle:
/// both fields present as UTF-8 `Bytes` and non-empty, else `None`.
fn m2m_pair(bundle: &SecretBundle) -> Option<(String, String)> {
    match (
        bundle.fields.get("client_id"),
        bundle.fields.get("client_secret"),
    ) {
        (Some(SecretValue::Bytes(id)), Some(SecretValue::Bytes(secret))) => {
            match (
                String::from_utf8(id.0.clone()),
                String::from_utf8(secret.0.clone()),
            ) {
                (Ok(id), Ok(secret)) if !id.is_empty() && !secret.is_empty() => Some((id, secret)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether the plugin can renew `bundle` itself: it carries a refresh token to
/// redeem, or a `client_id`/`client_secret` pair to re-grant.
///
/// This is the one rule for whether a connection reports an expiry. The
/// driver's `ConnectionAuthDriver::can_renew` answers with it, and the
/// `ConnectionSet` applies that to every expiry it receives, from `obtain`,
/// `refresh`, an interactive sign-in or an adopted stored pair, before
/// reporting it or arming the background refresh on it. `obtain` also drops
/// the expiry from the effective bundle it returns, so the live cell and the
/// lifecycle hold the same fact. Any other bearer, such as an access token the
/// host supplied or a sign-in whose IdP issued no refresh token, reports no
/// expiry and never parks on that token's own clock. The server judges the
/// token, a rejection surfaces as `AuthRequired` on the call, and whoever
/// supplied it renews it.
fn can_renew(bundle: &SecretBundle) -> bool {
    m2m_pair(bundle).is_some()
        || matches!(
            bundle.fields.get("oauth"),
            Some(SecretValue::OAuthToken { refresh: Some(rt), .. }) if !rt.0.is_empty()
        )
}

/// Effective caller credentials are either replayable M2M or access-only OAuth.
fn host_bundle_shape(bundle: &SecretBundle) -> bool {
    m2m_pair(bundle).is_some()
        || matches!(
            bundle.fields.get("oauth"),
            Some(SecretValue::OAuthToken { refresh, .. })
                if refresh.as_ref().is_none_or(|rt| rt.0.is_empty())
        )
}

/// Stamp the replayable M2M pair onto `bundle` so the `ConnectionSet`
/// entry keeps it in-memory for a later background / data-path refresh
/// (persistence ignores these fields — only the oauth refresh token rides
/// the secret store).
fn stamp_m2m(bundle: &mut SecretBundle, client_id: &str, client_secret: &str) {
    bundle.fields.insert(
        "client_id".into(),
        SecretValue::Bytes(SecretBytes(client_id.as_bytes().to_vec())),
    );
    bundle.fields.insert(
        "client_secret".into(),
        SecretValue::Bytes(SecretBytes(client_secret.as_bytes().to_vec())),
    );
}

/// The bearer a direct-endpoint connection can serve from, as an *effective*
/// bundle stripped to the access token alone.
///
/// A direct endpoint publishes no auth-config, so it can name no OIDC token
/// endpoint. The only credential it can act on is therefore an access token the
/// host already holds: the transport's interceptor puts it on every RPC, and
/// the host replaces it through `update_connection_credentials` when it expires.
///
/// **The stripping is load-bearing, not tidiness.** A refresh token or a
/// `client_credentials` pair reaching the live cell would make
/// `DiscoveryState::has_silent_grant` true, and [`OmniverseStorageDriver::classify`]
/// reads that to decide whether a rejected bearer is recoverable by a silent
/// grant. On this connection no such grant exists, so the recovery loop would
/// drive a `refresh` that answers `Unsupported` instead of surfacing the
/// rejection to the caller who can act on it.
///
/// The supplied expiry is dropped with the rest. Keeping it would put a real
/// `expires_in` on the live cell while the connection reports no expiry to the
/// lifecycle — one fact in two places, disagreeing, with nothing to reconcile
/// them. Nothing on this path can act on an expiry anyway: there is no
/// successor to schedule, and the host that minted the token is the party
/// holding its lifetime.
///
/// An `Err` means the credential was supplied and cannot be used as a bearer at
/// all: it is not UTF-8, or it holds a control character, which no HTTP header
/// value may carry. Both report [`ErrorCode::Unsupported`], because the lifecycle reads
/// `InvalidArgument` as a caller contract failure and the stack builder is fatal
/// on it — a malformed token in one configured connection must park that
/// connection, not stop the host.
///
/// `None` means there is no usable bearer here. What the CALLER does with that
/// is not the same in every case and is decided there: a bundle naming no
/// credential is a removal, while one that names a credential this plugin
/// models and carries nothing usable — the warm-continue placeholder shape, or
/// an environment reference that resolved to an empty string — is refused.
/// Neither ever installs an empty `authorization` header.
fn direct_bearer(creds: &SecretBundle) -> Result<Option<SecretBundle>> {
    // BOTH spellings of the same value, and the second one is not a
    // convenience. Configuration and the CLI can produce only
    // `SecretValue::Bytes`: `[connections.credentials]` entries and `--auth`
    // fields are strings, and both build every credential that way. The
    // structured `OAuthToken` is reachable from a programmatic caller — Rust,
    // or the Python binding's token constructor — but not from a config file.
    // Accepting only the structured form would leave the documented spelling
    // `oauth = "<token>"` doing nothing at all.
    //
    // Wildcard-free, for the same reason as `field_carries_material`: the two
    // functions decide one question between them, so a variant added to one and
    // not the other reopens the gap. A `_` arm here would silently answer "no
    // bearer" for a shape somebody had just taught the other function to
    // recognise.
    let token = match creds.fields.get("oauth") {
        Some(SecretValue::OAuthToken { token, .. }) | Some(SecretValue::Bytes(token)) => token,
        // Shapes this endpoint cannot turn into a bearer. They are not "no
        // credential": `offers_no_credential` sees them as material, so the
        // caller refuses rather than treating them as a removal.
        Some(SecretValue::File(_))
        | Some(SecretValue::MtlsCertPair { .. })
        | Some(SecretValue::SystemIdentity)
        | None => return Ok(None),
    };
    let access = String::from_utf8(token.0.clone()).map_err(|_| {
        // `Unsupported`, the same code the caller's refusal uses, and for the
        // same reason: the lifecycle reads `InvalidArgument` as a caller
        // contract failure and the stack builder is fatal on it, so a malformed
        // credential in one configured connection would stop the whole host.
        // "This credential cannot be used here" is one answer however the
        // credential is malformed.
        Error::new(
            ErrorCode::Unsupported,
            "omniverse-storage-service: the 'oauth' credential must be a valid UTF-8 access token",
        )
    })?;
    // A token is checked for header legality HERE, where it is accepted, and not
    // left to the interceptor that sends it. The interceptor's only answer is
    // `Status::internal`, and on this path that is fatal rather than local:
    // bring-up drives an RPC through it, `run_validation` propagates `Internal`
    // instead of parking, and the stack builder is fatal on every code except
    // `RouteConflict` — so one `[[connections]]` entry whose token carries a
    // newline would stop the whole host from starting, taking every unrelated
    // backend with it. Refusing here parks this one connection instead.
    //
    // `auth::bearer_header` is the SAME function the interceptor builds its
    // header with, so the set of tokens accepted here and the set that can be
    // sent cannot drift apart. It also trims the surrounding whitespace a
    // file-borne or Kubernetes secret arrives with, which is why the effective
    // bundle carries what it returns rather than what was supplied.
    let Some((access, _)) = auth::bearer_header(&access) else {
        return Err(Error::new(
            ErrorCode::Unsupported,
            // Says "as a credential" rather than "as a bearer token" for the
            // same reason the plaintext refusal does: `redact_message` rewrites
            // the word after "bearer", so the phrase would reach the operator as
            // "sent as a bearer REDACTED".
            "omniverse-storage-service: the 'oauth' credential holds a control character, which no \
             HTTP header value may carry, so it cannot be sent as a credential. Surrounding \
             whitespace is removed already, so this is a control character inside the token \
             itself rather than the trailing newline a file-borne secret arrives with.",
        ));
    };
    if access.is_empty() {
        return Ok(None);
    }
    Ok(Some(oauth_secret_store::oauth_bundle(access, None, None)))
}

/// Whether `creds` carries a field a direct endpoint has no way to act on,
/// *beside* a usable access token.
///
/// Both shapes named here need the OIDC token endpoint that only
/// `/api/v1/auth-config` can publish. Alongside a working bearer they are
/// reported rather than refused: an over-specified bundle is not a hostile one,
/// and the access token is perfectly usable without them.
fn carries_unusable_direct_fields(creds: &SecretBundle) -> bool {
    if field_carries_material(creds, "client_id") || field_carries_material(creds, "client_secret")
    {
        return true;
    }
    matches!(
        creds.fields.get("oauth"),
        Some(SecretValue::OAuthToken {
            refresh: Some(rt), ..
        }) if !rt.0.is_empty()
    )
}

/// Whether `key` is present in `creds` AND carries something.
///
/// A content test, for the callers that want one. A form or a secrets adapter
/// can serialize an optional field it was given nothing for, so a blank value
/// carries nothing to act on. [`offers_no_credential`] applies this only to keys
/// outside [`config::credential_schema`] — naming a modelled key is an offer
/// whatever it holds — while [`carries_unusable_direct_fields`] applies it to
/// `client_id`/`client_secret`, where the question is whether there is anything
/// to warn the operator about rather than whether anything was offered.
fn field_carries_material(creds: &SecretBundle, key: &str) -> bool {
    // Wildcard-free at BOTH levels, and the second level is the one that was
    // learned the hard way. No `_` arm, so a new `SecretValue` variant fails to
    // compile until somebody decides what it means — and no `..` inside a
    // variant either, so a new FIELD on an existing variant does too. The first
    // version of this function classified `OAuthToken` on its two token fields
    // and elided `expires_at` behind a `..`, which made a bundle carrying only
    // an expiry read as "nothing offered" — and a bundle read as nothing
    // offered CLEARS a live connection's bearer. Both directions of that
    // mistake are now a build failure rather than a thing to notice.
    match creds.fields.get(key) {
        Some(SecretValue::Bytes(b)) => !b.0.is_empty(),
        Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) => {
            !token.0.is_empty()
                || matches!(refresh, Some(rt) if !rt.0.is_empty())
                || expires_at.is_some()
        }
        Some(SecretValue::File(path)) => !path.0.is_empty(),
        Some(SecretValue::MtlsCertPair { cert_pem, key_pem }) => {
            !cert_pem.0.is_empty() || !key_pem.0.is_empty()
        }
        // Carries no bytes, but it is an OFFER — "use the ambient identity" —
        // so it is a credential this endpoint cannot use rather than an absent
        // one. Classifying it as nothing would make it a silent removal.
        Some(SecretValue::SystemIdentity) => true,
        None => false,
    }
}

/// Whether `creds` offers **no credential at all** — the only bundle that means
/// "remove the one in use".
///
/// Two rules, and which one applies is decided by whether this plugin models the
/// key — that is, whether [`config::credential_schema`] publishes it:
///
/// - a **modelled** key is an offer by PRESENCE, whatever it carries, because
///   naming one is a statement of intent and the blank arrives by accident;
/// - an **unmodelled** key is an offer by CONTENT, because a generic form or
///   secrets adapter can serialize a field it was given nothing for.
///
/// The unmodelled arm is deliberately the complement of "carries something"
/// rather than an allowlist of names. That direction is load-bearing: an
/// allowlist would read a bundle of unrecognised but *populated* fields — a
/// typo, a host that names its token differently — as a removal, and silently
/// delete a working bearer while reporting success. Written this way, a field
/// that is not understood makes the bundle a failed credential operation rather
/// than a removal, which is the safe direction.
pub(crate) fn offers_no_credential(creds: &SecretBundle) -> bool {
    // Naming a key this plugin MODELS is an offer, blank or not. That is the one
    // place presence is read rather than content, and the boundary is the
    // credential schema rather than any single key: a bundle naming a field this
    // plugin publishes is a bundle whose author believed they were supplying a
    // credential. The realistic way to get a blank into one is an environment
    // reference that resolved to nothing — an unpopulated CI secret, a
    // token-minting sidecar that wrote an empty string, a UI form submitted with
    // the boxes empty — and treating that as "remove the credential" would
    // delete a live connection's bearer and report success, which is the outcome
    // every version of this predicate has existed to prevent. That accident is a
    // property of the ENV REFERENCE, not of the key it sits under, so it reaches
    // `client_id` and `client_secret` exactly as it reaches `oauth`.
    //
    // Derived from `config::credential_schema()` rather than spelled here, so a
    // field added to the schema is covered by this rule the moment it is
    // published. A hand-written list is the shape that left this rule reaching
    // one key of the three.
    //
    // Content is then inspected only for keys the plugin does NOT model, where
    // presence carries no such intent: a generic adapter serializing a blank
    // field it knows nothing about is not an offer, while a POPULATED unmodelled
    // field is one — a typo, or a host that names its token differently. That
    // direction is load-bearing: an allowlist would read a populated but
    // unrecognised field as a removal and silently delete a working bearer.
    //
    // Removing therefore means naming no credential at all. The refusal's own
    // message says so, and an empty bundle is unambiguous in a way a blank value
    // is not.
    if config::credential_schema()
        .iter()
        .any(|field| creds.fields.contains_key(&field.key))
    {
        return false;
    }
    creds
        .fields
        .keys()
        .all(|key| !field_carries_material(creds, key))
}

/// Whether the ONLY path from `creds` to a working bearer is a *consuming*
/// refresh-token grant — the condition a [`GrantPolicy::NonConsumingOnly`]
/// `obtain` (a probe) must refuse with [`Obtained::WouldConsume`] rather than
/// burn a one-time refresh token.
///
/// A `client_credentials` pair is replayable (re-drivable), so it never consumes
/// and returns `false`. For an `oauth` bundle: a supplied access token is usable
/// as-is ONLY while it is non-empty AND still valid beyond [`auth::REFRESH_SKEW`]
/// — then `false` (probe it directly). Once the access token is empty, EXPIRED,
/// or within `REFRESH_SKEW` of expiry, the only path to a fresh bearer is a
/// consuming refresh-token grant, so this returns `true` iff a refresh token is
/// present to drive it (else there is nothing to consume — awaiting-interactive /
/// anonymous — and it returns `false`). Treating an expired-access + refresh
/// bundle as usable was the bug: the probe would then drive a refresh grant in
/// `seed_connection_auth` and burn the one-time token.
fn would_consume_only(creds: &SecretBundle) -> bool {
    // A machine-to-machine `client_credentials` grant is replayable — the pair
    // can be re-driven, so it never consumes a one-time credential.
    if creds.fields.contains_key("client_id") && creds.fields.contains_key("client_secret") {
        return false;
    }
    let Some(SecretValue::OAuthToken {
        token,
        refresh,
        expires_at,
    }) = creds.fields.get("oauth")
    else {
        // No oauth bundle and no client-credentials pair: nothing to consume.
        return false;
    };
    let has_refresh = matches!(refresh, Some(rt) if !rt.0.is_empty());
    // A supplied, non-empty access token that is still valid beyond REFRESH_SKEW
    // is usable as-is — probe it directly, no grant needed.
    let access_usable = !token.0.is_empty()
        && match expires_at {
            None => true,
            Some(at) => SystemTime::now() + auth::REFRESH_SKEW < *at,
        };
    if access_usable {
        return false;
    }
    // Empty / expired / within-REFRESH_SKEW access token: the only path to a
    // fresh bearer is a consuming refresh-token grant — would-consume iff a
    // refresh token is present to drive it.
    has_refresh
}

impl OmniverseStorageDriver {
    /// The outcome for a deployment that publishes no auth-config: the
    /// connection is anonymous and `creds` is ignored. A probe runs on a
    /// throwaway driver and reports nothing; a registered path reports a
    /// supplied credential once for this connection, however many updates
    /// follow, and an empty bundle is the ordinary anonymous case.
    fn anonymous_without_auth_config(&self, creds: &SecretBundle, policy: GrantPolicy) -> Obtained {
        if policy == GrantPolicy::AllowConsuming
            && !offers_no_credential(creds)
            && let Some(discovery_url) = self.discovery_url.as_deref()
            && !self.warned_no_auth_config.swap(true, Ordering::Relaxed)
        {
            crate::factory::warn_credentials_ignored_without_auth_config(discovery_url);
        }
        Obtained::Anonymous
    }

    async fn obtain_inner(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
        host_supplied: bool,
    ) -> Result<Obtained> {
        // FIRST, ahead of every consideration below. A direct endpoint
        // publishes no auth-config, so there is no grant to drive and no
        // one-time credential to consume, whatever bundle is attached. Deciding
        // this after the `would_consume_only` gate would make a PROBE of a
        // direct connection carrying a stale OAuth bundle report `WouldConsume`
        // — which the layer surfaces as unverifiable — while ADDING the
        // identical connection succeeded. Same config, two answers.
        //
        // Direct endpoints have no stable key, so all store verbs short-circuit.
        if self.is_direct() {
            let bearer = direct_bearer(creds)?;
            // A bearer leaving this machine in clear is a disclosure that cannot
            // be taken back, so the operator states the acceptance in the config
            // file rather than in a log line they may never read.
            //
            // The symmetry argument does not carry here, and it is the argument
            // worth writing down because it is the plausible one: the object
            // bytes already cross this same cleartext link, so what is one more
            // secret on it? The answer is that the token is not bounded by the
            // data it fetches. It is minted by the operator's IDP, its audience
            // is whatever that IDP put in it, and whoever can read this link can
            // replay it wherever else that audience is accepted. The bytes are
            // exposed on one link; the credential is exposed everywhere.
            //
            // OFF by default because of which mistake can be undone. A
            // connection that should have sent a token and parks is fixed by one
            // key in the config file; a token disclosed on a wire is disclosed,
            // and no later change retracts it. Nothing is grandfathered by the
            // choice: a direct endpoint has never served a credential in a
            // released build, so off-by-default takes no working deployment away.
            //
            // LOOPBACK is exempt because the packets reach no network. That is
            // a strictly narrower test than the one config validation applies to
            // the ADDRESS — private, shared and in-cluster space are fine to
            // speak cleartext to and are exactly where an eavesdropper who is
            // not this machine lives. Exempt is not "discloses to nobody": a
            // process on this machine with `CAP_NET_RAW` can read loopback, and
            // the exemption for the NAME `localhost` trusts local resolution.
            // Both are judgements that the shipped documentation states, not
            // properties this code establishes.
            //
            // `Unsupported`, for the blast-radius reason the refusal below
            // spells out in full: an argument error here is fatal to host
            // startup, and this refusal must park one connection.
            if bearer.is_some()
                && self.transport.is_plaintext_beyond_loopback()
                && !self.allow_plaintext_credentials
            {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    format!(
                        // Deliberately does not say "bearer token": the shared
                        // `redact_message` sanitizer rewrites the word after
                        // "bearer" to REDACTED, which is right for a message
                        // quoting a header and turns this sentence into
                        // "the supplied bearer REDACTED would expose".
                        "omniverse-storage-service: this connection is configured with a \
                         plaintext grpc:// storage or notification endpoint that is not loopback, \
                         so sending the supplied access token would expose a replayable credential to anyone \
                         who can read the link. Use grpcs://, or set '{}' on this connection to \
                         state that the link is trusted end to end.",
                        config::ALLOW_PLAINTEXT_CREDENTIALS_KEY,
                    ),
                ));
            }
            // Permitted, and still worth saying once — so the audience is the
            // operator who set the key, not every loopback dev connection.
            // Gated on the SAME predicate covering both storage and notification
            // endpoints as the refusal above, which is why
            // there is only one: a warning keyed on "the channel is cleartext"
            // would fire for every loopback development connection, where there
            // is nothing to disclose, and teach its reader to skim.
            //
            // Latched: `obtain` runs per operation, and a standing property of
            // the configuration does not become news by being restated.
            if bearer.is_some()
                && self.transport.is_plaintext_beyond_loopback()
                && !self
                    .warned_plaintext_bearer
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    // Named so an operator running several direct connections
                    // can tell which one is disclosing, and redacted like every
                    // other locator that reaches a diagnostic.
                    service_url = %self.transport.redacted_locator(),
                    "omniverse-storage-service: this connection sends its bearer token over a \
                     plaintext gRPC channel; use grpcs:// unless the link is trusted end to end",
                );
            }
            // A bundle that carries SOMETHING but no usable access token is a
            // failed credential operation, not a credential removal, and
            // keeping those two apart is the whole point of this refusal.
            //
            // The alternative — answer `Anonymous` — is the dangerous one:
            // `Anonymous` on a registered path clears the live cell below. So a
            // host that sent a client-credentials pair, or misspelled the field
            // its token goes in, would have its WORKING bearer deleted and be
            // told the update succeeded. An error leaves the live cell alone
            // and says what to send instead.
            //
            // The condition is the COMPLEMENT of "nothing was offered", not a
            // list of field names this plugin knows. An allowlist was the first
            // version and it was wrong in the direction that costs state: an
            // unrecognised but populated field fell through it and read as a
            // removal.
            //
            // `Unsupported`, NOT `InvalidArgument`, and the reason is blast
            // radius rather than taxonomy. The generic lifecycle treats
            // `InvalidArgument` as a caller contract failure: the initial
            // validation propagates it, `add_connection` deletes the staged
            // entry, and the stack builder is fatal on every code except
            // `RouteConflict` — so ONE mistyped credential in one
            // `[[connections]]` entry would stop the whole host from starting,
            // taking every unrelated backend with it. That is the exact failure
            // the builder's `RouteConflict` arm exists to avoid, and it says so
            // in as many words.
            //
            // `Unsupported` parks the connection instead. The park reason is
            // `CredentialsRotated` on a credential update — which is accurate,
            // and the one an operator actually meets — and `BackendUnreachable`
            // at bring-up, which is not: the backend was never asked. No
            // lifecycle code today means "the credential you handed me is one I
            // cannot use" without also meaning "the caller broke the contract".
            // That imprecision is the price of not being able to take a host
            // down, and it is the right way round: the error itself is returned
            // to the caller and carries the reason.
            if bearer.is_none() && !offers_no_credential(creds) {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: this connection is configured with a direct gRPC \
                     endpoint, which publishes no auth-config, so a refresh token, a \
                     client-credentials pair and any other credential needing an OIDC token \
                     endpoint cannot be redeemed. Supply an access token in the 'oauth' \
                     credential, or an empty credential bundle to remove the one in use.",
                ));
            }
            // Latched: `obtain` runs per operation — every add, probe and
            // recovery — and an unchanging misconfiguration does not become
            // news by being restated. The remaining case is a usable access
            // token arriving BESIDE something unusable, which is served from
            // the token with the rest reported and dropped.
            if bearer.is_some()
                && carries_unusable_direct_fields(creds)
                && !self
                    .warned_credentials_unusable
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                warn_direct_credentials_unusable();
            }
            return Ok(match bearer {
                // `expires_at` is deliberately `None` even when the supplied
                // bundle carries one. That field's job is scheduling —
                // `ConnectionSet::spawn_refresh` starts a background task if
                // and only if it is `Some` — and the task it would start calls
                // `refresh`, which on this connection can only answer
                // `Unsupported`. `Unsupported` classifies as `NotAuth`, which
                // the scheduler reads as a transient blip and retries on the
                // floor cadence, so reporting the expiry would buy a warning
                // every skew interval and no behaviour. From the plugin's side
                // a host-supplied bearer IS the "static creds" case that field
                // documents `None` for: there is no successor this connection
                // can mint. The party that knows when it expires is the host
                // that minted it, and rotating it is that host's call to
                // `update_connection_credentials`.
                Some(credentials) => Obtained::Bearer {
                    credentials,
                    expires_at: None,
                },
                // Reached only when NOTHING was offered — the refusal above
                // has taken every bundle that carries anything at all without a
                // usable access token. So this is the host saying "no
                // credential", and it must be honoured as one.
                None => {
                    // Removing the credential has to CLEAR the live cell, and
                    // this is the only place that can. `ConnectionSet` handles
                    // `Obtained::Anonymous` by recording the state and nothing
                    // else — it never calls `activate` — so a host that rotated
                    // to an empty bundle in order to drop its bearer would get a
                    // connection reporting `Anonymous` while the interceptor
                    // kept sending the previous token. "Remove the credential"
                    // is one of the standard credential-update verbs, so it has
                    // to actually remove it.
                    //
                    // Gated on the policy, which is exact rather than
                    // approximate: `AllowConsuming` is every REGISTERED path
                    // (bring-up, credential update, recovery) and
                    // `NonConsumingOnly` is the probe, which must not mutate
                    // anything. The probe additionally runs on a throwaway
                    // driver with its own token cell, so this is the second of
                    // two independent reasons it cannot disturb a live
                    // connection.
                    //
                    // `replace_tokens` rather than a merge: the merge form
                    // preserves the previous refresh token and the cached
                    // client-credentials pair on a `None`, which is exactly
                    // what must not survive a removal.
                    if policy == GrantPolicy::AllowConsuming {
                        self.state.replace_tokens(String::new(), None, None).await;
                    }
                    Obtained::Anonymous
                }
            });
        }
        let host_bundle =
            (host_supplied || self.has_held_host_bundle()) && policy == GrantPolicy::AllowConsuming;
        let stripped;
        let creds = if host_bundle {
            stripped = self.strip_host_refresh(creds);
            if matches!(
                stripped.fields.get("oauth"),
                Some(SecretValue::OAuthToken { token, .. }) if token.0.is_empty()
            ) && m2m_pair(&stripped).is_none()
            {
                // No bearer survives the strip. A deployment without
                // auth-config is anonymous whatever was supplied, which is
                // reported like every other ignored credential; one that
                // requires authentication needs a sign-in.
                let discovery_url = self.discovery_url.as_deref().unwrap_or_default();
                return match race_cancel(cancel.as_ref(), async {
                    auth::fetch_auth_config(&self.http, discovery_url, CallDeadline::Setup).await
                })
                .await
                {
                    Err(error) if error.code() == ErrorCode::NotConfigured => {
                        Ok(self.anonymous_without_auth_config(&stripped, policy))
                    }
                    Err(error) => Err(error),
                    Ok(_) => Ok(Obtained::AwaitingInteractive {
                        reason: AuthReason::NeverAuthenticated,
                    }),
                };
            }
            &stripped
        } else {
            creds
        };
        // Host OAuth bundles carry no refresh token. Whether the result reports
        // an expiry is decided after the seed, by `can_renew`.
        // A probe (`NonConsumingOnly`) must never burn a one-time refresh token:
        // if the ONLY path to a bearer is a consuming refresh-token grant, report
        // `WouldConsume` up front — before touching the network. The generic
        // `ConnectionSet` maps this to `ProbeOutcome::Unverifiable`.
        if policy == GrantPolicy::NonConsumingOnly && would_consume_only(creds) {
            return Ok(Obtained::WouldConsume);
        }
        // Grant against a PRIVATE staging `DiscoveryState` — never the live
        // `self.state` the transport interceptor reads and never the secret store (the
        // `ConnectionSet` owns the secret store reload/persist, under its cross-process
        // lock). Because the candidate tokens land only on this throwaway state, a
        // concurrent RPC on the live connection can never observe an unverified
        // candidate, and a probe is structurally side-effect-free.
        let staging = DiscoveryState::new(self.state.client_name().to_string());
        // Thread `policy` through: a `NonConsumingOnly` probe whose bundle still
        // reaches the `token_needs_refresh && refresh present` branch (empty /
        // expired / near-expiry access token) reports `WouldConsume` from the seed
        // rather than driving the consuming refresh-token grant.
        let auth_state = match seed_connection_auth(
            &staging,
            self.discovery_url.as_deref(),
            &self.http,
            creds,
            policy,
            cancel,
        )
        .await?
        {
            SeedOutcome::WouldConsume => return Ok(Obtained::WouldConsume),
            SeedOutcome::NoAuthConfig => {
                return Ok(self.anonymous_without_auth_config(creds, policy));
            }
            SeedOutcome::State(state) => state,
        };
        Ok(match auth_state {
            ConnectionAuthState::Authenticated { .. } => {
                // Read the effective (post-rotation) bundle out of `staging` — a
                // warm-continue seed may have driven a refresh-token grant that
                // rotated the refresh token.
                let access = staging.access_token().await.unwrap_or_default();
                let refresh = staging.refresh_token().await;
                let exp = staging.access_token_expires_at().await;
                let mut effective =
                    oauth_secret_store::oauth_bundle(&access, refresh.as_deref(), exp);
                // M2M: if the input `creds` carried a `client_credentials`
                // (client_id + client_secret) pair, the grant ran on the PRIVATE
                // `staging` state, so the live cell never cached it. Carry the
                // replayable pair through in the effective bundle so a later
                // background / data-path `refresh` can re-seed it onto the live
                // cell and re-drive the client-credentials grant (a
                // client_credentials connection has no refresh token to fall back
                // on). Persistence ignores these fields — only the oauth refresh
                // token rides the secret store — so the pair stays in-memory on the
                // `ConnectionSet` entry's credentials. A refresh-token / oauth
                // grant carries no such pair and the bundle is unchanged.
                if let Some((client_id, client_secret)) = m2m_pair(creds) {
                    stamp_m2m(&mut effective, &client_id, &client_secret);
                    // A bundle with no `oauth` credential was granted from its
                    // pair (see `seed_connection_auth`).
                    if !creds.fields.contains_key("oauth") {
                        *self.pair_minted.lock() =
                            Some(pair_grant_fingerprint(&access, &client_id, &client_secret));
                    }
                }
                // The expiry is reported, and carried in the effective bundle,
                // only for a credential the plugin can renew.
                let expires_at = if can_renew(&effective) {
                    exp
                } else {
                    if let Some(SecretValue::OAuthToken { expires_at, .. }) =
                        effective.fields.get_mut("oauth")
                    {
                        *expires_at = None;
                    }
                    None
                };
                Obtained::Bearer {
                    credentials: effective,
                    expires_at,
                }
            }
            ConnectionAuthState::Anonymous => Obtained::Anonymous,
            ConnectionAuthState::AwaitingAuth { reason, .. } => {
                Obtained::AwaitingInteractive { reason }
            }
            ConnectionAuthState::AuthFailed { .. } => Obtained::AwaitingInteractive {
                reason: AuthReason::NeverAuthenticated,
            },
        })
    }
}

#[async_trait]
impl ConnectionAuthDriver for OmniverseStorageDriver {
    fn backend_kind(&self) -> &str {
        config::KIND
    }

    /// A direct endpoint only forwards the bearer its host supplied, however
    /// it is spelled: a static key, not a token this plugin obtains.
    fn shares_access_token(&self) -> bool {
        !self.is_direct()
    }

    fn stable_id(&self) -> Option<ConnectionId> {
        self.stable.clone()
    }

    fn can_renew(&self, credentials: &SecretBundle) -> bool {
        can_renew(credentials)
    }

    async fn obtain(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
    ) -> Result<Obtained> {
        self.obtain_inner(creds, policy, cancel, false).await
    }

    fn note_supplied(&self, creds: &SecretBundle) {
        if self.is_direct() || creds.fields.is_empty() {
            return;
        }
        // Record provenance before the set publishes an entry or attempts its
        // store lock. A parked initial add must never adopt or remove a row.
        let mut owner = self.owner.lock();
        if *owner == CredentialOwner::Unassigned {
            *owner = CredentialOwner::Host;
        }
    }

    async fn begin_supplied_update(
        &self,
        creds: &SecretBundle,
    ) -> Result<Option<Box<dyn Send + Sync>>> {
        if self.is_direct() || creds.fields.is_empty() {
            return Ok(None);
        }
        // Serialize enrollment with deletion without waiting on a synchronous
        // store publication mutex on a runtime worker. The returned guard holds
        // no lock across the update's awaits; abandoned results release it too.
        let state = self.state.clone();
        let updates = self.in_flight_host_updates.clone();
        let guard = tokio::task::spawn_blocking(move || {
            let _publishing = state
                .publication_lock()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            updates
                .begin()
                .map(|guard| Box::new(guard) as Box<dyn Send + Sync>)
        })
        .await
        .expect("supplied update enrollment panicked")
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Cancelled,
                "connection removal retired supplied updates",
            )
        })?;
        Ok(Some(guard))
    }

    async fn finish_supplied_updates(&self) {
        self.in_flight_host_updates.finish().await;
    }

    fn defer_supplied_credentials_until_verified(&self, creds: &SecretBundle) -> bool {
        // These grants neither consume a refresh token nor own a durable row.
        // Keep the current credential until verification commits a replacement
        // or rejection parks the connection with the caller's candidate.
        !self.is_direct() && !creds.fields.is_empty()
    }

    fn note_supplied_rejected(&self, creds: &SecretBundle, expected_identity_gen: u64) -> bool {
        use oauth_secret_store::{IdentityEpoch, LeaseVerdict};
        self.state.with_identity_fence(&mut |view| {
            if view.generation != expected_identity_gen {
                return LeaseVerdict::Superseded;
            }
            if self.defer_supplied_credentials_until_verified(creds) {
                self.in_flight_host_updates.note_rejected();
                self.pending_host_update.store(true, Ordering::SeqCst);
            }
            LeaseVerdict::Current
        }) == LeaseVerdict::Current
    }

    async fn commit_supplied_anonymous(
        &self,
        creds: &SecretBundle,
        expected_identity_gen: u64,
        cancel: Option<CancellationToken>,
        commit: SuppliedAnonymousCommit,
    ) -> Result<Option<u64>> {
        if !self.defer_supplied_credentials_until_verified(creds) {
            return commit(&mut || Ok(Some(expected_identity_gen)));
        }
        // The blocking commit keeps its own guard: dropping the update future
        // must not let removal finish while this task still owns a candidate.
        let update = self
            .in_flight_host_updates
            .begin()
            .ok_or_else(|| Error::new(ErrorCode::Cancelled, "connection removal is in progress"))?;
        let state = self.state.clone();
        let owner = self.owner.clone();
        let pending = self.pending_host_update.clone();
        let committed_m2m = self.committed_host_m2m.clone();
        let has_m2m = m2m_pair(creds).is_some();
        tokio::task::spawn_blocking(move || {
            let _update = update;
            state.clear_tokens_if_identity_unchanged(
                expected_identity_gen,
                cancel.as_ref(),
                || {
                    committed_m2m.store(has_m2m, Ordering::SeqCst);
                    *owner.lock() = CredentialOwner::Host;
                    pending.store(false, Ordering::SeqCst);
                },
                commit,
            )
        })
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("anonymous commit task failed: {error}"),
            )
        })?
    }

    async fn commit_supplied_bearer(
        &self,
        credentials: &SecretBundle,
        expected_identity_gen: u64,
        cancel: Option<CancellationToken>,
        commit: SuppliedBearerCommit,
    ) -> Result<Option<u64>> {
        let Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = credentials.fields.get("oauth")
        else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "verified supplied bearer has no oauth token",
            ));
        };
        let access = String::from_utf8(token.0.clone()).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "oauth access token must be valid UTF-8",
            )
        })?;
        let refresh = refresh
            .as_ref()
            .map(|refresh| String::from_utf8(refresh.0.clone()))
            .transpose()
            .map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "oauth refresh token must be valid UTF-8",
                )
            })?;
        let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
        let m2m = m2m_pair(credentials);
        let has_m2m = m2m.is_some();
        let source = self.bundle_bearer_source(&access, m2m.as_ref());
        // A blocking worker retains protection even if cancellation drops the
        // awaiting update. Removal drains this guard before deleting the row.
        let update = self
            .in_flight_host_updates
            .begin()
            .ok_or_else(|| Error::new(ErrorCode::Cancelled, "connection removal is in progress"))?;
        let state = self.state.clone();
        let owner = self.owner.clone();
        let pending = self.pending_host_update.clone();
        let committed_m2m = self.committed_host_m2m.clone();
        tokio::task::spawn_blocking(move || {
            let _update = update;
            state.install_tokens_with_guarded_commit_if_identity_unchanged(
                access,
                refresh,
                expires_in,
                m2m,
                expected_identity_gen,
                cancel.as_ref(),
                true,
                source,
                || {
                    committed_m2m.store(has_m2m, Ordering::SeqCst);
                    *owner.lock() = CredentialOwner::Host;
                    pending.store(false, Ordering::SeqCst);
                },
                commit,
            )
        })
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("supplied bearer commit task failed: {error}"),
            )
        })?
    }

    async fn obtain_supplied(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
    ) -> Result<Obtained> {
        // Direct driver callers receive the same ingress sanitation as the set.
        let mut stripped;
        let creds = if creds.fields.contains_key(INTERACTIVE_HOST_GENERATION) {
            stripped = creds.clone();
            self.strip_interactive_metadata(&mut stripped);
            &stripped
        } else {
            creds
        };
        // The set's update guard protects the previous lineage while staging
        // and verification run. Only commit or rejection changes held ownership;
        // cancellation and supersession release temporary protection on drop.
        let host_supplied = policy == GrantPolicy::AllowConsuming && !creds.fields.is_empty();
        if host_supplied {
            self.note_supplied(creds);
        }
        self.obtain_inner(creds, policy, cancel, host_supplied)
            .await
    }

    async fn verify(
        &self,
        credentials: &SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // Prove the backend accepts the bearer with read-only discovery over an
        // EPHEMERAL transport: a fresh private `DiscoveryState` seeded with only
        // `credentials`' bearer, wrapped around the live transport's CHANNEL (so a
        // test-injected in-memory channel and a discovered production channel both
        // work) but reading its bearer from the private state — so `verify` never
        // installs the candidate on the live cell, drives a grant, or persists.
        let vstate = DiscoveryState::new(self.state.client_name().to_string());
        if let Some(SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = credentials.fields.get("oauth")
        {
            let access = String::from_utf8(token.0.clone()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "omniverse-storage-service: oauth access token must be valid UTF-8",
                )
            })?;
            let refresh = match refresh {
                Some(rt) => Some(String::from_utf8(rt.0.clone()).map_err(|_| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "omniverse-storage-service: oauth refresh token must be valid UTF-8",
                    )
                })?),
                None => None,
            };
            let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
            vstate.install_tokens(access, refresh, expires_in).await;
        }
        let vt = self.transport.probe_with_state(vstate);
        let roots =
            race_cancel(cancel.as_ref(), async { discover_address_space(&vt).await }).await?;
        // On a connection add, the listing that proved the bearer is the one
        // the add's root discovery would make next. Record it on the
        // connection's own transport, keyed by a digest of the bearer it was
        // listed with (made in place, never copying the token), so the add
        // lists the address space once. After the add has claimed it, the
        // transport records nothing.
        self.transport.seed_discovery(vt.auth_state(), roots);
        Ok(())
    }

    async fn activate(&self, credentials: &SecretBundle, expected_gen: u64) -> Result<bool> {
        self.activate_inner(credentials, expected_gen, false).await
    }

    async fn activate_replacing(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
    ) -> Result<bool> {
        self.activate_inner(credentials, expected_gen, true).await
    }

    fn identity_gen(&self) -> u64 {
        self.state.identity_generation()
    }

    /// Fence the queued flow against host updates as well as refresh rotation.
    /// Host updates may supersede a queued flow before installing tokens, so a
    /// retained refresh token alone does not prove the flow is still current.
    fn credentials_are_current(&self, credentials: &SecretBundle) -> bool {
        if let Some(stamp) = credentials.fields.get(INTERACTIVE_HOST_GENERATION) {
            let SecretValue::Bytes(stamp) = stamp else {
                return false;
            };
            let Ok(bytes) = <[u8; 8]>::try_from(stamp.as_bytes()) else {
                return false;
            };
            if !self
                .in_flight_host_updates
                .interactive_fence(u64::from_le_bytes(bytes))
            {
                return false;
            }
        }
        oauth_secret_store::bundle_carries_published_credential(&self.state, credentials)
    }

    fn strip_interactive_metadata(&self, credentials: &mut SecretBundle) {
        credentials.fields.remove(INTERACTIVE_HOST_GENERATION);
    }

    async fn on_authenticated(
        &self,
        connection: &Connection,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // The `ConnectionSet` runs this inside every authenticated transition,
        // BEFORE the interactive adapter forwards `Succeeded` and before
        // `update_credentials` returns. A connection that reaches it with no
        // advertised addresses (it parked `AwaitingAuth` at bring-up, so its
        // root discovery was skipped) has its roots listed and installed here,
        // so the transition it completes carries a routable connection.
        //
        // An error is the correct answer when discovery fails or the server
        // publishes no roots: the set parks the connection
        // (`AwaitingAuth { BackendUnreachable }`), the interactive stream
        // reports `Failed` instead of `Succeeded`, and `update_credentials`
        // returns the error. Reporting success would hand the caller an
        // `Authenticated` connection nothing can route to.
        //
        // `Weak::upgrade` failing means the layer is dropping — there is no
        // routing view left to populate.
        match self.layer.as_ref().and_then(std::sync::Weak::upgrade) {
            Some(layer) => layer.on_connection_authenticated(connection, cancel).await,
            None => Ok(()),
        }
    }

    async fn refresh(
        &self,
        current: &SecretBundle,
        cancel: Option<CancellationToken>,
        expected_gen: u64,
    ) -> Result<Refreshed> {
        // `expected_gen` is the identity generation the `ConnectionSet` captured
        // at the START of this grant — the supersession fence for the whole
        // refresh. Mirroring the broker driver (and this driver's own
        // `obtain`): the grant runs on driver-PRIVATE staging, so the live cell
        // the transport interceptor reads is never mutated mid-grant, and only
        // the fenced commit below ever touches it — a concurrent interactive
        // sign-in that bumps `identity_gen` wins, and this refresh's now-stale
        // bundle is skipped rather than clobbering the winner's bearer.
        race_cancel(cancel.as_ref(), async {
            // Host recovery requires a committed M2M bundle. A cached pair
            // left by a previous identity cannot authorize a new grant.
            if self.has_host_bundle() && !self.can_regrant_host_m2m() {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: this connection serves a host-owned access token; \
                     no refresh token is redeemed; rotate through update_connection_credentials",
                ));
            }
            // Prefer the held bundle; the cache supports a same-identity M2M
            // refresh. Interactive replacement clears both sources.
            let m2m = match m2m_pair(current) {
                Some(pair) => Some(pair),
                None => self.state.client_credentials().await,
            };
            if m2m.is_none() && self.has_host_bundle() {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: no client credentials for host-owned recovery",
                ));
            }

            // `obtain` ran OIDC discovery on PRIVATE staging, so the live cell may
            // still lack the auth/OIDC config a grant needs (token endpoint,
            // client id/scope). Load it here, idempotently — this is
            // identity-neutral config, not a token write — then seed a PRIVATE
            // staging cell from it for the grant itself.
            if self.state.oidc_config().await.is_none() {
                let Some(discovery_url) = self.discovery_url.as_deref() else {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        "omniverse-storage-service: this connection is configured with a direct \
                         gRPC endpoint, which publishes no auth-config, so there is no OIDC token \
                         endpoint to refresh against",
                    ));
                };
                let auth_config =
                    auth::fetch_auth_config(&self.http, discovery_url, CallDeadline::Unbounded)
                        .await?;
                self.state.install_auth_config(auth_config.clone()).await;
                let oidc =
                    auth::fetch_oidc_config(&self.http, &auth_config, CallDeadline::Unbounded)
                        .await?;
                self.state.install_oidc_config(oidc).await;
            }
            let staging = DiscoveryState::new(self.state.client_name().to_string());
            if let Some(cfg) = self.state.auth_config().await {
                staging.install_auth_config(cfg).await;
            }
            if let Some(oidc) = self.state.oidc_config().await {
                staging.install_oidc_config(oidc).await;
            }

            // Prefer the machine-to-machine grant; else the OAuth refresh-token
            // grant. Both run on the PRIVATE `staging` cell, never the live one.
            // The minted bearer takes the origin of the credential it was
            // minted from, so a grant from a credential that came from
            // somewhere other than the live bearer's source never shares what
            // that bearer was authorized for.
            let origin;
            if let Some((client_id, client_secret)) = &m2m {
                origin = self.state.grant_origin_for_pair(client_id, client_secret);
                drive_client_credentials_grant(&self.http, &staging, client_id, client_secret)
                    .await?;
            } else {
                // Seed the refresh token onto STAGING: prefer the reloaded
                // (possibly rotated) token from `current` (the freshness-skip
                // fallback carries a sibling process's persisted successor),
                // else the live cell's current refresh.
                let seed_refresh = match current.fields.get("oauth") {
                    Some(SecretValue::OAuthToken {
                        refresh: Some(rt), ..
                    }) => String::from_utf8(rt.0.clone())
                        .ok()
                        .filter(|s| !s.is_empty()),
                    _ => None,
                };
                let seed = match seed_refresh {
                    Some(rt) => Some(rt),
                    None => self.state.refresh_token().await,
                };
                origin = match &seed {
                    Some(rt) => self.state.grant_origin_for_refresh(rt),
                    None => self.state.bearer_with_identity().1.supplied,
                };
                if let Some(rt) = seed {
                    staging.install_refresh_token(rt).await;
                }
                drive_refresh_token_grant(&self.http, &staging).await?;
            }

            // Commit the freshly-minted bearer to the LIVE cell with
            // same-identity MERGE semantics, fenced on the set-captured
            // identity generation. If a concurrent interactive success bumped
            // `identity_gen` since that capture, the merge is SKIPPED and the
            // live cell keeps the winning identity; the minted bundle is still
            // returned so the set-side commit applies its own fence.
            let access = staging.access_token().await.unwrap_or_default();
            // A `client_credentials` bearer is access-only and re-mintable —
            // carry NO refresh token onto the committed / returned bundle.
            let refresh = if m2m.is_some() {
                None
            } else {
                staging.refresh_token().await
            };
            let expires_at = staging.access_token_expires_at().await;
            let expires_in = expires_at.and_then(|at| at.duration_since(SystemTime::now()).ok());
            // (The old unstaged path seeded the pair via
            // `set_client_credentials`, which was unfenced AND bumped
            // `identity_gen`; `commit_fenced` caches it atomically under the
            // same fence, keeping `has_silent_grant` true after the first
            // background refresh.)
            let _committed = self
                .commit_fenced(
                    access.clone(),
                    refresh.clone(),
                    expires_in,
                    m2m.as_ref(),
                    expected_gen,
                    origin,
                    || {},
                )
                .await;
            let mut credentials =
                oauth_secret_store::oauth_bundle(&access, refresh.as_deref(), expires_at);
            // Stamp the M2M pair back onto the returned bundle (mirroring
            // `obtain`) so the set-side entry keeps the replayable pair and a
            // fenced `activate` can cache it on the live cell.
            if let Some((client_id, client_secret)) = &m2m {
                stamp_m2m(&mut credentials, client_id, client_secret);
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
        // FIRST, ahead of the capability check. `Unsupported` is the code
        // `Layer::authenticate_connection` documents for a backend with no flow
        // at all, as opposed to `AuthRequired`, which is a flow that exists and
        // could not be driven. That is the distinction the cloud backends
        // settled on: a driver with no flow must refuse rather than emit a
        // terminal success event, which would promote a parked connection to
        // authenticated on no grant and nothing proven.
        if self.is_direct() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: this connection is configured with a direct gRPC \
                 endpoint, which publishes no auth-config, so there is no interactive \
                 authentication flow to drive",
            ));
        }
        if matches!(capability, InteractiveAuthCapability::None) {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "omniverse-storage-service: host declared no interactive auth capability",
            ));
        }
        // Persist the complete pair before the flow thread forwards Succeeded.
        let stable = self
            .stable
            .as_ref()
            .expect("interactive returns Unsupported for a direct endpoint before this point")
            .clone();
        let epoch = self.identity_epoch();
        let publication = self.state.clone();
        let owner = self.owner.clone();
        let pending_host_update = self.pending_host_update.clone();
        let committed_host_m2m = self.committed_host_m2m.clone();
        let in_flight_host_updates = self.in_flight_host_updates.clone();
        // Enrollment conservatively fences this flow even if the update later
        // fails without changing ownership or the row. Its live tokens may
        // already be installed when persistence reports Transient; a fresh
        // sign-in after the update settles can complete the ownership transfer.
        let host_update_generation = in_flight_host_updates.generation();
        let queued_host_updates = in_flight_host_updates.clone();
        let install_host_updates = in_flight_host_updates.clone();
        let transfer_error = Arc::new(parking_lot::Mutex::new(None));
        let persist_error = transfer_error.clone();
        let persist: auth::PersistRefresh = std::sync::Arc::new(
            move |access: &str, refresh: Option<String>, expires_at, generation: u64| {
                // Lease the generation established by this flow's own commit.
                let lease = oauth_secret_store::IdentityLease::at_generation(&epoch, generation);
                let protected_row = || {
                    *owner.lock() == CredentialOwner::Host
                        || pending_host_update.load(Ordering::SeqCst)
                        || in_flight_host_updates.is_pending()
                };
                let check_host_update = || {
                    if !in_flight_host_updates.interactive_fence(host_update_generation) {
                        let error = Error::new(
                            ErrorCode::Transient,
                            "host credential update prevented interactive persistence; retry sign-in",
                        );
                        // The flow has already installed its live tokens. Do not
                        // let its success event authorize a set-side store write.
                        *persist_error.lock() = Some(error.clone());
                        return Err(error);
                    }
                    Ok(())
                };
                // check_host_update gates writes against overlapping host updates.
                // This snapshot only classifies store errors; a current sign-in
                // may replace a protected row and reclaim plugin ownership.
                let mut row_was_protected;
                {
                    let _publishing = publication
                        .publication_lock()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !lease.is_current() {
                        return Err(lease.superseded_error());
                    }
                    check_host_update()?;
                    row_was_protected = protected_row();
                }
                // A protected row belongs to the plugin only after the durable
                // replacement or removal succeeds. Keep the store/publication
                // lock order and hold publication through the ownership commit.
                let result = oauth_secret_store::with_store_lock(config::KIND, &stable, || {
                    let _publishing = publication
                        .publication_lock()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !lease.is_current() {
                        return Err(lease.superseded_error());
                    }
                    // Enrollment also takes publication, so an update cannot
                    // start between this recheck and the durable operation.
                    // A new flow after a parked rejection may reclaim the row;
                    // an older flow must leave that protected row untouched.
                    check_host_update()?;
                    row_was_protected = protected_row();
                    match refresh {
                        Some(rt) if !rt.is_empty() => oauth_secret_store::replace_pair(
                            PLUGIN_NAME,
                            config::KIND,
                            &stable,
                            &oauth_secret_store::StoredPair {
                                refresh_token: rt,
                                access_token: access.to_owned(),
                                access_expires_at: expires_at,
                                refresh_expires_at: None,
                                generation: 0,
                                sign_in_generation: 0,
                            },
                        )
                        .map(|_| ()),
                        _ => oauth_secret_store::delete_pair(PLUGIN_NAME, config::KIND, &stable),
                    }?;
                    *owner.lock() = CredentialOwner::Plugin;
                    committed_host_m2m.store(false, Ordering::SeqCst);
                    pending_host_update.store(false, Ordering::SeqCst);
                    Ok(())
                });
                // Supersession is a credential-less success for the winning
                // identity, not a failed transfer of the losing flow's row.
                if let Err(error) = &result
                    && error.code() != ErrorCode::AuthCancelled
                    && (row_was_protected || protected_row())
                {
                    // The generic flow keeps installed tokens on a store error.
                    // A failed ownership transfer must not publish a success
                    // that lets the set activate or retry against the old row.
                    *persist_error.lock() = Some(error.clone());
                }
                result
            },
        );
        race_cancel(cancel.as_ref(), async {
            // Ensure auth-config + OIDC discovery are loaded on the shared state
            // before driving the flow (idempotent; `validate` usually did this).
            if self.state.oidc_config().await.is_none() {
                let discovery_url = self
                    .discovery_url
                    .as_deref()
                    .expect("interactive refuses a direct endpoint before this point");
                let auth_config =
                    auth::fetch_auth_config(&self.http, discovery_url, CallDeadline::Unbounded)
                        .await?;
                self.state.install_auth_config(auth_config.clone()).await;
                let oidc =
                    auth::fetch_oidc_config(&self.http, &auth_config, CallDeadline::Unbounded)
                        .await?;
                self.state.install_oidc_config(oidc).await;
            }
            // The cancel token here is the ConnectionSet entry's lifecycle
            // child (cancelled on remove_connection): the flow thread uses it
            // as its liveness fence before installing/persisting (3539558624).
            let stream = drive_interactive_login_with_fence(
                &self.state,
                connection,
                capability,
                persist,
                cancel.clone(),
                Arc::new(move || install_host_updates.interactive_fence(host_update_generation)),
            )
            .await?;
            Ok(Box::new(stream.map(move |mut event| {
                if matches!(
                    event,
                    Ok(ovstorage_plugin::AuthEvent::Succeeded { .. }
                        | ovstorage_plugin::AuthEvent::Failed { .. })
                ) && !queued_host_updates.interactive_fence(host_update_generation)
                {
                    // Supersession also takes precedence over a saved store
                    // error: an obsolete flow must not park the winning update.
                    return Err(Error::new(
                        ErrorCode::AuthCancelled,
                        "interactive authentication was superseded by a host credential update",
                    ));
                }
                if matches!(
                    event,
                    Ok(ovstorage_plugin::AuthEvent::Succeeded {
                        credentials: Some(_),
                        ..
                    })
                ) && let Some(error) = transfer_error.lock().take()
                {
                    return Ok(ovstorage_plugin::AuthEvent::Failed { error });
                }
                if let Ok(ovstorage_plugin::AuthEvent::Succeeded {
                    credentials: Some(credentials),
                    ..
                }) = &mut event
                {
                    // The set may wait for a store lock after consuming this
                    // event. Carry the fence through that wait so its final
                    // credentials_are_current check also rejects a late result.
                    credentials.fields.insert(
                        INTERACTIVE_HOST_GENERATION.into(),
                        SecretValue::Bytes(SecretBytes(
                            host_update_generation.to_le_bytes().to_vec(),
                        )),
                    );
                }
                event
            })) as AuthEventStream)
        })
        .await
    }

    fn classify(&self, error: &Error) -> AuthErrorClass {
        match error.code() {
            // Expired-credential codes: a refresh always may recover.
            ErrorCode::AuthExpired | ErrorCode::CredentialExpired => {
                AuthErrorClass::RecoverableCredential
            }
            // gRPC UNAUTHENTICATED maps to `AuthRequired` (see `convert.rs`).
            // It is ambiguous: it means "the access token was rejected". If we
            // still hold a non-interactive grant (refresh token / client
            // credentials) the token has almost certainly just expired — route
            // to a silent refresh + retry-once instead of forcing an
            // interactive prompt, which would be a dead end where a refresh
            // would have recovered. With no silent grant, interactive re-auth
            // genuinely is required.
            ErrorCode::AuthRequired
                if self.state.has_silent_grant()
                    && (!self.has_host_bundle() || self.can_regrant_host_m2m()) =>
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
        if self.is_host_owned() {
            return Ok(PersistOutcome::NotPersistable);
        }
        let Some(stable) = self.stable.as_ref() else {
            return Ok(PersistOutcome::NotPersistable);
        };
        if m2m_pair(creds).is_some() {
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
        if self.is_host_owned() {
            return Ok(PersistOutcome::NotPersistable);
        }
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
        let outcome = match write(PLUGIN_NAME, config::KIND, stable, &pair, expected)? {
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
        };
        if kind == WriteKind::SignIn
            && matches!(
                outcome,
                PersistOutcome::Written { .. } | PersistOutcome::Unchanged { .. }
            )
        {
            // Set-side reconciliation establishes the same ownership as the
            // interactive callback, after the durable write succeeds and while
            // publication still fences live credential and ownership changes.
            self.set_owner(CredentialOwner::Plugin);
        }
        Ok(outcome)
    }

    async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
        if self.has_held_host_bundle() {
            return Ok(None);
        }
        if self.in_flight_host_updates.is_pending() {
            // Observation is deferred, not evidence that the durable row is
            // absent. Keep the plugin's lineage while fencing peer adoption.
            return Err(Error::new(
                ErrorCode::Transient,
                "credential update in progress",
            ));
        }
        let Some(stable) = self.stable.as_ref() else {
            return Ok(None);
        };
        // A shared interactive pair must not replace a cached service
        // principal. An explicit interactive sign-in clears the M2M cache.
        if self.state.client_credentials().await.is_some() {
            return Ok(None);
        }
        Ok(
            oauth_secret_store::read_pair(PLUGIN_NAME, config::KIND, stable)?.map(|pair| {
                StoredCredentials {
                    credentials: pair.to_bundle(),
                    generation: pair.generation,
                }
            }),
        )
    }

    async fn delete_credentials(&self) -> Result<()> {
        if self.has_held_host_bundle() {
            return Ok(());
        }
        if self.in_flight_host_updates.is_pending() {
            return Err(Error::new(
                ErrorCode::Transient,
                "credential update in progress",
            ));
        }
        // Explicit removal deletes the pair and legacy fields under the caller's
        // store lock. Propagate failures so the caller can retry. Direct endpoints
        // have no durable key and never delete another connection's credentials.
        let Some(stable) = self.stable.as_ref() else {
            return Ok(());
        };
        // The set holds the store lock; publication follows it and covers both
        // the generation checkpoint and deletion, just as it covers pair writes.
        let _publishing = self
            .state
            .publication_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.has_held_host_bundle() {
            return Ok(());
        }
        if self.in_flight_host_updates.is_pending() {
            return Err(Error::new(
                ErrorCode::Transient,
                "credential update in progress",
            ));
        }
        oauth_secret_store::delete_pair(PLUGIN_NAME, config::KIND, stable)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "credential_replacement_tests.rs"]
mod credential_replacement_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::connection::credential_conformance::{
        CredentialSnapshot, CredentialTransactionSubject,
    };
    use ovstorage_plugin::oauth_secret_store::{IdentityEpoch, LeaseVerdict};
    use ovstorage_plugin::{Capabilities, ConnectionSource, UserMetadata};

    #[test]
    fn interactive_fence_rejects_active_and_superseded_host_generations() {
        let updates = Arc::new(HostUpdates::default());
        let original = updates.generation();
        assert!(updates.interactive_fence(original));

        let guard = updates.begin().unwrap();
        let enrolled = updates.generation();
        assert!(!updates.interactive_fence(original));
        assert!(!updates.interactive_fence(enrolled));

        drop(guard);
        assert!(!updates.interactive_fence(original));
        assert!(updates.interactive_fence(updates.generation()));

        updates.note_rejected();
        assert!(!updates.interactive_fence(enrolled));
        assert!(updates.interactive_fence(updates.generation()));
    }

    /// The real driver's reading of its own credential transaction, for the
    /// shared conformance harness. The identity generation and the published
    /// credential are read inside ONE identity fence, so they are a
    /// coherent observation rather than two independent loads.
    ///
    /// `interactive_lineage` is constant `false`: the state has no independent
    /// lineage bit. Replacement tests assert the credential slots it owns.
    #[async_trait]
    impl CredentialTransactionSubject for OmniverseStorageDriver {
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
                interactive_lineage: false,
                generation: self.state.generation(),
                identity_generation,
                published_credential,
            }
        }
    }

    pub(super) fn detached_driver() -> OmniverseStorageDriver {
        use tonic::transport::{Channel, Endpoint};
        // Channel never connects; these tests exercise only the server-free
        // driver surface (backend_kind / stable_id / classify / the
        // interactive None-capability guard).
        let endpoint = Endpoint::try_from("http://[::1]:1").unwrap();
        let channel = Channel::balance_list(std::iter::once(endpoint));
        let state = DiscoveryState::new("default");
        let transport = OmniverseStorageTransport::with_channel(channel, state.clone());
        OmniverseStorageDriver::new(
            Some("https://svc.example".to_string()),
            state,
            transport,
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap()
    }

    async fn mock_discovery() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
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
                "issuer": "https://idp.example",
                "token_endpoint": format!("{}/token", oidc.uri()),
                "device_authorization_endpoint": format!("{}/device", oidc.uri())
            })))
            .mount(&oidc)
            .await;
        oidc
    }

    #[tokio::test]
    async fn host_refresh_warning_is_latched_and_secret_free() {
        let logs = ovstorage_test_log::ThreadLogs::start();
        let driver = detached_driver();
        let peer = detached_driver();
        let access_only_driver = detached_driver();
        let mut supplied = oauth_secret_store::oauth_bundle(
            "private-access",
            Some("private-refresh"),
            Some(SystemTime::UNIX_EPOCH),
        );
        stamp_m2m(&mut supplied, "private-client", "private-secret");
        for refresh in [None, Some("")] {
            let empty = oauth_secret_store::oauth_bundle("access", refresh, None);
            let _ = driver.strip_host_refresh(&empty);
        }
        assert!(logs.warnings().is_empty());
        assert!(logs.events_at(tracing::Level::ERROR).is_empty());
        let mut expected =
            oauth_secret_store::oauth_bundle("private-access", None, Some(SystemTime::UNIX_EPOCH));
        stamp_m2m(&mut expected, "private-client", "private-secret");
        for _ in 0..3 {
            assert_eq!(driver.strip_host_refresh(&supplied), expected);
        }
        assert_eq!(peer.strip_host_refresh(&supplied), expected);
        let access_only = oauth_secret_store::oauth_bundle(
            "private-access-only",
            Some("private-access-only-refresh"),
            Some(SystemTime::UNIX_EPOCH),
        );
        // Stripping drops only the refresh token; whether the expiry is
        // reported is `obtain`'s `can_renew` decision.
        for _ in 0..3 {
            assert_eq!(
                access_only_driver.strip_host_refresh(&access_only),
                oauth_secret_store::oauth_bundle(
                    "private-access-only",
                    None,
                    Some(SystemTime::UNIX_EPOCH)
                )
            );
        }
        let output = logs.warnings().join("\n");
        assert_eq!(output.lines().count(), 3, "{output}");
        for (index, line) in output.lines().enumerate() {
            assert!(line.contains("WARN"), "{line}");
            assert!(
                line.contains("ovstorage.omniverse_storage_service.auth"),
                "{line}"
            );
            assert!(
                line.contains("plugin=\"omniverse-storage-service\""),
                "{line}"
            );
            assert!(line.contains("update_connection_credentials"), "{line}");
            assert!(
                line.contains("bundle is not used on this connection"),
                "{line}"
            );
            assert_eq!(
                line.contains("client credentials may still be used for M2M re-grants"),
                index < 2,
                "{line}"
            );
        }
        for secret in [
            "private-access",
            "private-refresh",
            "private-client",
            "private-secret",
            "svc.example",
        ] {
            for line in logs.lines() {
                assert!(!line.contains(secret), "{line}");
            }
        }
        assert!(matches!(
            supplied.fields.get("oauth"),
            Some(SecretValue::OAuthToken {
                refresh: Some(_),
                expires_at: Some(_),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn host_oauth_bring_up_and_recovery_never_redeem_refresh() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let oidc = mock_discovery().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&oidc)
            .await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let supplied = oauth_secret_store::oauth_bundle(
            "host-access",
            Some("host-refresh"),
            Some(SystemTime::UNIX_EPOCH),
        );
        let effective = oauth_secret_store::oauth_bundle("host-access", None, None);
        assert_eq!(driver.owner(), CredentialOwner::Unassigned);
        let Obtained::Bearer {
            credentials,
            expires_at,
        } = driver
            .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("host access token must be usable")
        };
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert_eq!(credentials, effective);
        assert_eq!(expires_at, None);
        assert!(
            driver.state.access_token().await.is_none(),
            "obtain only stages"
        );
        assert!(
            driver
                .activate_replacing(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("host-access")
        );
        assert!(driver.state.refresh_token().await.is_none());
        assert!(driver.state.access_token_expires_at().await.is_none());
        // Stored-lineage bring_up must retain host ownership even when handed
        // the original bundle, as well as the effective one held by the set.
        for bundle in [&supplied, &effective] {
            let Obtained::Bearer {
                credentials,
                expires_at,
            } = driver
                .obtain(bundle, GrantPolicy::AllowConsuming, None)
                .await
                .unwrap()
            else {
                panic!("host access token must remain usable")
            };
            assert_eq!(credentials, effective);
            assert_eq!(expires_at, None);
        }
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::NeedsInteractive
        );
        let requests = oidc.received_requests().await.unwrap().len();
        let err = driver
            .refresh(&supplied, None, driver.identity_gen())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
        assert!(err.message().contains("update_connection_credentials"));
        assert_eq!(oidc.received_requests().await.unwrap().len(), requests);
    }

    #[tokio::test]
    async fn empty_host_access_awaits_sign_in_without_a_grant_and_probes_keep_their_policy() {
        let oidc = mock_discovery().await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let supplied = oauth_secret_store::oauth_bundle("", Some("host-refresh"), None);
        assert!(matches!(
            driver
                .obtain_supplied(&supplied, GrantPolicy::NonConsumingOnly, None)
                .await
                .unwrap(),
            Obtained::WouldConsume
        ));
        assert_eq!(driver.owner(), CredentialOwner::Unassigned);
        assert!(
            !driver
                .warned_host_refresh_ignored
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        assert!(matches!(
            driver
                .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
                .await
                .unwrap(),
            Obtained::AwaitingInteractive {
                reason: AuthReason::NeverAuthenticated
            }
        ));
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert!(driver.state.access_token().await.is_none());
        assert!(matches!(
            driver
                .obtain_supplied(&supplied, GrantPolicy::NonConsumingOnly, None)
                .await
                .unwrap(),
            Obtained::WouldConsume
        ));
        // Only the auth-config lookup reached the deployment: no grant ran.
        let requests = oidc.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .all(|request| request.url.path() == "/api/v1/auth-config"),
            "{requests:?}"
        );

        let direct = OmniverseStorageDriver::new(
            None,
            driver.state.clone(),
            driver.transport.clone(),
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap();
        let supplied = oauth_secret_store::oauth_bundle(
            "access",
            Some("refresh"),
            Some(SystemTime::UNIX_EPOCH),
        );
        for policy in [GrantPolicy::NonConsumingOnly, GrantPolicy::AllowConsuming] {
            let Obtained::Bearer {
                credentials,
                expires_at,
            } = direct
                .obtain_supplied(&supplied, policy, None)
                .await
                .unwrap()
            else {
                panic!("direct endpoint serves the access token")
            };
            assert_eq!(
                credentials,
                oauth_secret_store::oauth_bundle("access", None, None)
            );
            assert_eq!(expires_at, None);
            assert_eq!(direct.owner(), CredentialOwner::Unassigned);
            assert!(direct.stable_id().is_none());
        }
    }

    #[tokio::test]
    async fn supplied_ingress_discards_interactive_metadata_before_classifying_credentials() {
        let discovery = detached_driver();
        let driver = OmniverseStorageDriver::new(
            None,
            discovery.state.clone(),
            discovery.transport.clone(),
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap();
        for stamp in [vec![1, 2, 3], u64::MAX.to_le_bytes().to_vec()] {
            for policy in [GrantPolicy::NonConsumingOnly, GrantPolicy::AllowConsuming] {
                let mut supplied = oauth_secret_store::oauth_bundle("supplied-access", None, None);
                supplied.fields.insert(
                    INTERACTIVE_HOST_GENERATION.into(),
                    SecretValue::Bytes(SecretBytes(stamp.clone())),
                );
                let Obtained::Bearer { credentials, .. } = driver
                    .obtain_supplied(&supplied, policy, None)
                    .await
                    .unwrap()
                else {
                    panic!("caller metadata does not prevent serving the supplied bearer");
                };
                assert_eq!(
                    credentials,
                    oauth_secret_store::oauth_bundle("supplied-access", None, None)
                );
                assert!(driver.credentials_are_current(&credentials));

                supplied.fields.remove("oauth");
                driver
                    .state
                    .install_tokens("live-access".into(), None, None)
                    .await;
                assert!(matches!(
                    driver
                        .obtain_supplied(&supplied, policy, None)
                        .await
                        .unwrap(),
                    Obtained::Anonymous
                ));
                assert_eq!(
                    driver.state.access_token().await.as_deref(),
                    match policy {
                        GrantPolicy::NonConsumingOnly => Some("live-access"),
                        GrantPolicy::AllowConsuming => Some(""),
                    },
                    "a reserved-field-only bundle behaves like an empty bundle"
                );
                assert!(supplied.fields.contains_key(INTERACTIVE_HOST_GENERATION));
            }
        }
    }

    #[tokio::test]
    async fn supplied_update_guards_protect_until_every_attempt_finishes() {
        for machine in [false, true] {
            let driver = detached_driver();
            let mut current = oauth_secret_store::oauth_bundle(
                "current-access",
                (!machine).then_some("current-refresh"),
                None,
            );
            if machine {
                stamp_m2m(&mut current, "current-service", "current-secret");
                assert!(driver.activate_replacing(&current, 0).await.unwrap());
            } else {
                assert!(driver.activate(&current, 0).await.unwrap());
            }
            let owner = driver.owner();
            let refused = Error::new(ErrorCode::AuthRequired, "401");
            assert_eq!(
                driver.classify(&refused),
                AuthErrorClass::RecoverableCredential
            );
            let supplied = oauth_secret_store::oauth_bundle("host-access", None, None);
            let first = driver
                .begin_supplied_update(&supplied)
                .await
                .unwrap()
                .unwrap();
            let second = driver
                .begin_supplied_update(&supplied)
                .await
                .unwrap()
                .unwrap();
            let mut finishing = Box::pin(driver.finish_supplied_updates());
            assert!(futures::poll!(finishing.as_mut()).is_pending());
            drop(first);
            assert!(futures::poll!(finishing.as_mut()).is_pending());
            assert_eq!(driver.owner(), owner);
            assert_eq!(driver.classify(&refused), AuthErrorClass::NeedsInteractive);
            if machine {
                assert!(driver.load_stored_credentials().await.unwrap().is_none());
            } else {
                assert_eq!(
                    driver.load_stored_credentials().await.unwrap_err().code(),
                    ErrorCode::Transient
                );
                assert_eq!(
                    driver.delete_credentials().await.unwrap_err().code(),
                    ErrorCode::Transient
                );
            }
            assert_eq!(
                driver.refresh(&current, None, 0).await.unwrap_err().code(),
                ErrorCode::Unsupported
            );
            drop(second);
            tokio::time::timeout(Duration::from_secs(2), finishing)
                .await
                .expect("removal waits until every supplied update releases its guard");
            let Err(error) = driver.begin_supplied_update(&supplied).await else {
                panic!("removal rejects enrollment of another supplied update")
            };
            assert_eq!(error.code(), ErrorCode::Cancelled);
            assert_eq!(driver.owner(), owner);
            assert_eq!(
                driver.classify(&refused),
                AuthErrorClass::RecoverableCredential
            );
            assert_eq!(
                driver.state.access_token().await.as_deref(),
                Some("current-access")
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn supplied_update_waits_for_publication_without_blocking_the_runtime() {
        let driver = Arc::new(detached_driver());
        let state = driver.state.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let publisher = std::thread::spawn(move || {
            let _publishing = state.publication_lock().lock().unwrap();
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).is_ok()
        });
        entered_rx.await.unwrap();
        let mut update = tokio::spawn(async move {
            let supplied = oauth_secret_store::oauth_bundle("host-access", None, None);
            driver.begin_supplied_update(&supplied).await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut update)
                .await
                .is_err(),
            "the runtime timer progresses while publication remains locked"
        );
        release_tx.send(()).unwrap();
        let guard = tokio::time::timeout(Duration::from_secs(2), update)
            .await
            .expect("the update starts after publication unlocks")
            .unwrap()
            .unwrap()
            .expect("the update installs its protection guard");
        assert!(publisher.join().unwrap());
        drop(guard);
    }

    #[tokio::test]
    async fn cancelled_supplied_grant_keeps_a_prior_rejected_update_pending() {
        let oidc = mock_discovery().await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let plugin =
            oauth_secret_store::oauth_bundle("plugin-access", Some("plugin-refresh"), None);
        assert!(
            driver
                .activate(&plugin, driver.identity_gen())
                .await
                .unwrap()
        );
        let rejected = oauth_secret_store::oauth_bundle("", Some("host-refresh"), None);
        assert!(matches!(
            driver
                .obtain_supplied(&rejected, GrantPolicy::AllowConsuming, None)
                .await
                .unwrap(),
            Obtained::AwaitingInteractive { .. }
        ));
        // The set notifies the driver when this rejected candidate is parked.
        assert!(!driver.has_host_bundle());
        assert!(!driver.note_supplied_rejected(&rejected, driver.identity_gen() + 1));
        assert!(!driver.has_host_bundle());
        assert!(driver.note_supplied_rejected(&rejected, driver.identity_gen()));
        let cancel = CancellationToken::new();
        cancel.cancel();
        let supplied = oauth_secret_store::oauth_bundle("host-access", None, None);
        assert_eq!(
            driver
                .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, Some(cancel))
                .await
                .unwrap_err()
                .code(),
            ErrorCode::Cancelled
        );
        assert_eq!(driver.owner(), CredentialOwner::Plugin);
        assert!(driver.has_host_bundle());
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::NeedsInteractive
        );
        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("plugin-access")
        );
    }

    #[tokio::test]
    async fn ownership_changes_only_on_committed_activations() {
        let oidc = mock_discovery().await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let plugin =
            oauth_secret_store::oauth_bundle("plugin-access", Some("plugin-refresh"), None);
        assert!(
            !driver
                .activate(&plugin, driver.identity_gen() + 1)
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Unassigned);
        assert!(
            driver
                .activate(&plugin, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Plugin);
        let supplied = oauth_secret_store::oauth_bundle("host-access", Some("host-refresh"), None);
        let Obtained::Bearer { credentials, .. } = driver
            .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("host access token must be staged")
        };
        assert_eq!(
            driver.owner(),
            CredentialOwner::Plugin,
            "a staged update can still be rejected"
        );
        assert!(
            !driver
                .activate_replacing(&credentials, driver.identity_gen() + 1)
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Plugin);
        assert_eq!(
            driver.state.access_token().await.as_deref(),
            Some("plugin-access")
        );
        assert!(
            driver
                .activate_replacing(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert_eq!(
            driver.state.refresh_token().await.as_deref(),
            None,
            "an explicit discovery replacement clears the previous identity's refresh slot"
        );
        assert!(!driver.state.has_silent_grant());
        assert!(!driver.state.has_cached_client_credentials());
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::NeedsInteractive
        );
        assert_eq!(
            driver
                .refresh(&credentials, None, driver.identity_gen())
                .await
                .unwrap_err()
                .code(),
            ErrorCode::Unsupported
        );
        assert!(
            !driver
                .activate(&plugin, driver.identity_gen() + 1)
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert!(
            driver
                .activate(&plugin, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Plugin);
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::RecoverableCredential
        );
    }

    /// A bearer the host supplies, through activation or a credential update,
    /// is a new watch identity whenever it differs from the live one: the
    /// driver installs both as supplied.
    #[tokio::test]
    async fn host_supplied_bearers_are_new_watch_identities() {
        let oidc = mock_discovery().await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let first = oauth_secret_store::oauth_bundle("host-a", None, None);
        assert!(
            driver
                .activate(&first, driver.identity_gen())
                .await
                .unwrap()
        );
        let (_, a) = driver.state.bearer_with_identity();
        let update = oauth_secret_store::oauth_bundle("host-b", None, None);
        driver
            .commit_supplied_bearer(
                &update,
                driver.identity_gen(),
                None,
                Box::new(|publish| publish()),
            )
            .await
            .unwrap();
        let (bearer, b) = driver.state.bearer_with_identity();
        assert_eq!(bearer.as_deref(), Some("host-b"));
        assert_ne!(b, a, "a credential update is a new identity");
        let third = oauth_secret_store::oauth_bundle("host-c", None, None);
        assert!(
            driver
                .activate(&third, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_ne!(
            driver.state.bearer_with_identity().1,
            b,
            "an activation is a new identity"
        );
    }

    /// Mount a client-credentials token endpoint that mints `tokens` in order,
    /// one per grant, so a test can tell each grant's bearer apart.
    async fn mount_sequential_machine_tokens(oidc: &wiremock::MockServer, tokens: &[&str]) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        for (index, token) in tokens.iter().enumerate() {
            Mock::given(method("POST"))
                .and(path("/token"))
                .and(body_string_contains("grant_type=client_credentials"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": token, "token_type": "Bearer", "expires_in": 3600
                })))
                .up_to_n_times(1)
                .with_priority(u8::try_from(index + 1).unwrap())
                .mount(oidc)
                .await;
        }
    }

    /// A refresh mints its bearer under the origin of the credential it ran
    /// from: the first client-credentials grant from a pair that arrived with
    /// another bearer is a new watch identity, and later grants from that pair
    /// keep it, though each mints a different bearer.
    #[tokio::test]
    async fn a_refresh_from_a_bundled_pair_mints_a_bearer_of_the_pairs_identity() {
        let oidc = mock_discovery().await;
        mount_sequential_machine_tokens(&oidc, &["machine-access-1", "machine-access-2"]).await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let mut bundle = oauth_secret_store::oauth_bundle("user-access", None, None);
        stamp_m2m(&mut bundle, "machine-id", "machine-secret");
        assert!(
            driver
                .activate(&bundle, driver.identity_gen())
                .await
                .unwrap()
        );
        let (_, user) = driver.state.bearer_with_identity();
        driver
            .refresh(&bundle, None, driver.identity_gen())
            .await
            .unwrap();
        let (bearer, machine) = driver.state.bearer_with_identity();
        assert_eq!(bearer.as_deref(), Some("machine-access-1"));
        assert_ne!(
            machine, user,
            "the pair's bearer is not the user's identity"
        );
        driver
            .refresh(&bundle, None, driver.identity_gen())
            .await
            .unwrap();
        let (bearer, again) = driver.state.bearer_with_identity();
        assert_eq!(bearer.as_deref(), Some("machine-access-2"));
        assert_eq!(
            again, machine,
            "later grants from the same pair share its identity"
        );
    }

    /// A connection given only a client pair installs the bearer `obtain`
    /// minted from that pair under the pair's own origin, so the pair's next
    /// grant keeps the watch identity: one service account, one stream per
    /// folder. Checked on every path that installs a bundle's bearer: the
    /// first activation and a host credential update.
    #[tokio::test]
    async fn a_pair_only_connection_keeps_its_identity_across_grants() {
        for update in [false, true] {
            let oidc = mock_discovery().await;
            mount_sequential_machine_tokens(&oidc, &["machine-access-1", "machine-access-2"]).await;
            let driver = detached_driver_at(&oidc.uri(), "");
            let mut bundle = SecretBundle::default();
            stamp_m2m(&mut bundle, "machine-id", "machine-secret");
            let obtained = if update {
                driver
                    .obtain_supplied(&bundle, GrantPolicy::AllowConsuming, None)
                    .await
            } else {
                driver
                    .obtain(&bundle, GrantPolicy::AllowConsuming, None)
                    .await
            };
            let Obtained::Bearer { credentials, .. } = obtained.unwrap() else {
                panic!("the pair mints a bearer")
            };
            if update {
                driver
                    .commit_supplied_bearer(
                        &credentials,
                        driver.identity_gen(),
                        None,
                        Box::new(|publish| publish()),
                    )
                    .await
                    .unwrap()
                    .expect("the update commits");
            } else {
                assert!(
                    driver
                        .activate(&credentials, driver.identity_gen())
                        .await
                        .unwrap()
                );
            }
            let (bearer, first) = driver.state.bearer_with_identity();
            assert_eq!(
                bearer.as_deref(),
                Some("machine-access-1"),
                "update={update}"
            );
            driver
                .refresh(&credentials, None, driver.identity_gen())
                .await
                .unwrap();
            let (bearer, second) = driver.state.bearer_with_identity();
            assert_eq!(
                bearer.as_deref(),
                Some("machine-access-2"),
                "update={update}"
            );
            assert_eq!(
                second, first,
                "the pair's grants share one identity (update={update})"
            );
        }
    }

    #[tokio::test]
    async fn host_m2m_regrants_in_memory_even_with_an_incidental_refresh_token() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let oidc = mock_discovery().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "machine-access", "refresh_token": "incidental-refresh",
                "token_type": "Bearer", "expires_in": 3600
            })))
            .expect(2)
            .mount(&oidc)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&oidc)
            .await;
        let driver = detached_driver_at(&oidc.uri(), "");
        let plugin =
            oauth_secret_store::oauth_bundle("plugin-access", Some("plugin-refresh"), None);
        assert!(
            driver
                .activate(&plugin, driver.identity_gen())
                .await
                .unwrap()
        );
        let mut supplied = SecretBundle::default();
        stamp_m2m(&mut supplied, "machine-id", "machine-secret");
        let Obtained::Bearer { credentials, .. } = driver
            .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("client credentials must grant")
        };
        assert!(host_bundle_shape(&credentials));
        assert_eq!(driver.owner(), CredentialOwner::Plugin);
        assert!(
            driver
                .activate_replacing(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert!(
            driver
                .activate(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(
            driver.owner(),
            CredentialOwner::Host,
            "an incidental M2M refresh token does not transfer ownership"
        );
        assert!(driver.state.has_cached_client_credentials());
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::RecoverableCredential
        );
        let mut expired = credentials.clone();
        if let Some(SecretValue::OAuthToken { expires_at, .. }) = expired.fields.get_mut("oauth") {
            *expires_at = Some(SystemTime::UNIX_EPOCH);
        }
        let Obtained::Bearer {
            expires_at,
            credentials: warm,
        } = driver
            .obtain(&expired, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("stored-lineage M2M bring-up serves the held bearer")
        };
        assert!(expires_at.is_some_and(|at| at <= SystemTime::now()));
        assert!(matches!(
            warm.fields.get("oauth"),
            Some(SecretValue::OAuthToken { refresh: None, .. })
        ));
        assert_eq!(m2m_pair(&warm), m2m_pair(&supplied));

        // Exercise the cached-pair fallback, without carrying it in current.
        let refreshed = driver
            .refresh(&SecretBundle::default(), None, driver.identity_gen())
            .await
            .unwrap();
        assert_eq!(m2m_pair(&refreshed.credentials), m2m_pair(&supplied));
        assert!(matches!(
            refreshed.credentials.fields.get("oauth"),
            Some(SecretValue::OAuthToken { refresh: None, .. })
        ));
        assert!(
            driver
                .activate(&refreshed.credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(driver.owner(), CredentialOwner::Host);
        assert!(matches!(
            driver
                .persist_stored_credentials(
                    &credentials,
                    Expect::Absent,
                    WriteKind::Rotation,
                    driver.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::NotPersistable
        ));

        let access_only = oauth_secret_store::oauth_bundle("host-access", None, None);
        let Obtained::Bearer { credentials, .. } = driver
            .obtain_supplied(&access_only, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("host access-only replacement stages a bearer")
        };
        assert!(
            driver
                .activate_replacing(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert!(!driver.state.has_cached_client_credentials());
        assert_eq!(
            driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
            AuthErrorClass::NeedsInteractive
        );
        assert_eq!(
            driver
                .refresh(&credentials, None, driver.identity_gen())
                .await
                .unwrap_err()
                .code(),
            ErrorCode::Unsupported
        );
    }

    /// A signed-shaped bearer whose claims name alice at the test issuer and
    /// client; payload
    /// `{"iss":"https://idp.example","sub":"alice","azp":"default"}`.
    const ALICE_BEARER: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlIiwic3ViIjoiYWxpY2UiLCJhenAiOiJkZWZhdWx0In0.c2ln";

    /// The same shape naming bob; payload
    /// `{"iss":"https://idp.example","sub":"bob","azp":"default"}`.
    const BOB_BEARER: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlIiwic3ViIjoiYm9iIiwiYXpwIjoiZGVmYXVsdCJ9.c2ln";

    mod pair_persistence {
        use super::*;
        use ovstorage_plugin::connection::{Expect, PersistOutcome};
        use ovstorage_plugin::oauth_secret_store::{StoredPair, with_store_lock};
        use ovstorage_plugin::{Error, Result, ffi};
        use std::collections::HashMap;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        type Key = (String, String, String);

        #[derive(Default)]
        struct Host {
            secrets: Mutex<HashMap<Key, SecretBytes>>,
            refresh: Mutex<()>,
            publication: Mutex<Option<DiscoveryState>>,
            owner: Mutex<Option<(Arc<parking_lot::Mutex<CredentialOwner>>, CredentialOwner)>>,
            fail_put: AtomicBool,
            lock_calls: AtomicUsize,
            secret_calls: AtomicUsize,
        }

        impl Host {
            fn check_write_locks(&self) -> Result<()> {
                if self
                    .owner
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|(owner, expected)| *owner.lock() != *expected)
                {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        "writer changed ownership before its durable operation",
                    ));
                }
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
            if std::env::var("OVSTORAGE_SERVICES_UNIT_PAIR_CHILD").as_deref() == Ok(name) {
                return true;
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("driver::tests::pair_persistence::{name}"),
                    "--nocapture",
                ])
                .env("OVSTORAGE_SERVICES_UNIT_PAIR_CHILD", name)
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
                tracer: std::ptr::null(),
                auth_refresh_lock_try_with_refresh: None,
                metrics: std::ptr::null(),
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
                host.secret_calls.fetch_add(1, Ordering::SeqCst);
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
                host.secret_calls.fetch_add(1, Ordering::SeqCst);
                if let Err(error) = host.check_write_locks() {
                    return error_ptr(error);
                }
                if host.fail_put.load(Ordering::SeqCst) {
                    return error_ptr(Error::new(
                        ErrorCode::CredentialUnavailable,
                        "injected secret write failure",
                    ));
                }
                let bytes =
                    std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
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
                host.secret_calls.fetch_add(1, Ordering::SeqCst);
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
                let Ok(_lock) = host.refresh.try_lock() else {
                    return error_ptr(Error::new(ErrorCode::Internal, "nested store lock"));
                };
                host.lock_calls.fetch_add(1, Ordering::SeqCst);
                refresh_fn(refresh_state)
            }
        }

        unsafe extern "C" fn log(
            _state: *mut core::ffi::c_void,
            _level: u8,
            _target: *const ffi::Str,
            _message: *const ffi::Str,
        ) {
        }

        fn persist(
            driver: &OmniverseStorageDriver,
            bundle: &SecretBundle,
            expected: Expect,
            kind: WriteKind,
        ) -> Result<PersistOutcome> {
            persist_at_generation(driver, bundle, expected, kind, driver.identity_gen())
        }

        fn persist_at_generation(
            driver: &OmniverseStorageDriver,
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

        fn pair(access: &str, refresh: &str) -> StoredPair {
            StoredPair {
                refresh_token: refresh.into(),
                access_token: access.into(),
                access_expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
                refresh_expires_at: None,
                generation: 0,
                sign_in_generation: 1,
            }
        }

        fn assert_pair_credentials_eq(actual: &SecretBundle, expected: &SecretBundle) {
            let mut actual = StoredPair::from_bundle(actual, 0).unwrap();
            let mut expected = StoredPair::from_bundle(expected, 0).unwrap();
            // Credential comparisons ignore store-assigned revision metadata.
            actual.sign_in_generation = 0;
            expected.sign_in_generation = 0;
            assert_eq!(actual, expected);
        }

        #[tokio::test]
        async fn parked_host_credentials_leave_a_foreign_row_untouched() {
            if !in_child("parked_host_credentials_leave_a_foreign_row_untouched") {
                return;
            }
            let host = register_host();
            let oidc = mock_discovery().await;
            let peer = detached_driver_at(&oidc.uri(), "foreign");
            let driver = detached_driver_at(&oidc.uri(), "foreign");
            let stored = pair(ALICE_BEARER, "foreign-refresh").to_bundle();
            *host.publication.lock().unwrap() = Some(peer.state.clone());
            assert!(matches!(
                persist(&peer, &stored, Expect::Absent, WriteKind::SignIn).unwrap(),
                PersistOutcome::Written { .. }
            ));
            let before = host.secrets.lock().unwrap().clone();
            let calls = host.secret_calls.load(Ordering::SeqCst);
            let locks = host.lock_calls.load(Ordering::SeqCst);
            let supplied = oauth_secret_store::oauth_bundle("", Some("host-refresh"), None);
            assert!(matches!(
                driver
                    .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
                    .await
                    .unwrap(),
                Obtained::AwaitingInteractive {
                    reason: AuthReason::NeverAuthenticated
                }
            ));
            assert_eq!(driver.owner(), CredentialOwner::Host);
            assert!(driver.load_stored_credentials().await.unwrap().is_none());
            for kind in [WriteKind::SignIn, WriteKind::Rotation] {
                // Even a refresh-bearing candidate and a stale identity fence
                // must short-circuit before any publication or store access.
                assert!(matches!(
                    driver
                        .persist_stored_credentials(
                            &stored,
                            Expect::Any,
                            kind,
                            driver.identity_gen() + 1
                        )
                        .await
                        .unwrap(),
                    PersistOutcome::NotPersistable
                ));
            }
            driver.delete_credentials().await.unwrap();
            driver.purge_credentials().await.unwrap();
            assert_eq!(host.secret_calls.load(Ordering::SeqCst), calls);
            assert_eq!(host.lock_calls.load(Ordering::SeqCst), locks);
            assert_eq!(*host.secrets.lock().unwrap(), before);
        }

        #[tokio::test]
        async fn host_replacement_preserves_the_row_and_interactive_reclaims_it() {
            if !in_child("host_replacement_preserves_the_row_and_interactive_reclaims_it") {
                return;
            }
            use ovstorage_plugin::AuthEvent;
            use wiremock::matchers::{body_string_contains, method, path};
            use wiremock::{Mock, ResponseTemplate};
            let host = register_host();
            let oidc = mock_discovery().await;
            Mock::given(method("POST"))
                .and(path("/device"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "device_code": "device-code", "user_code": "user-code",
                    "verification_uri": format!("{}/login", oidc.uri()),
                    "expires_in": 300, "interval": 1
                })))
                .mount(&oidc)
                .await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .and(body_string_contains("grant_type=refresh_token"))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&oidc)
                .await;
            for (index, refresh) in [Some("interactive-refresh"), None, Some("")]
                .into_iter()
                .enumerate()
            {
                let driver = detached_driver_at(&oidc.uri(), &format!("interactive-{index}"));
                *host.publication.lock().unwrap() = Some(driver.state.clone());
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Plugin));
                let plugin = pair(ALICE_BEARER, "plugin-refresh").to_bundle();
                assert!(
                    driver
                        .activate(&plugin, driver.identity_gen())
                        .await
                        .unwrap()
                );
                assert!(matches!(
                    persist(&driver, &plugin, Expect::Absent, WriteKind::SignIn).unwrap(),
                    PersistOutcome::Written { generation: 1 }
                ));
                let before = host.secrets.lock().unwrap().clone();

                let rejected = oauth_secret_store::oauth_bundle("", Some("host-refresh"), None);
                assert!(matches!(
                    driver
                        .obtain_supplied(&rejected, GrantPolicy::AllowConsuming, None)
                        .await
                        .unwrap(),
                    Obtained::AwaitingInteractive { .. }
                ));
                assert_eq!(driver.owner(), CredentialOwner::Plugin);
                assert!(matches!(
                    persist(&driver, &plugin, Expect::Generation(1), WriteKind::Rotation).unwrap(),
                    PersistOutcome::Unchanged { generation: 1 }
                ));

                let supplied =
                    oauth_secret_store::oauth_bundle("host-access", Some("host-refresh"), None);
                let Obtained::Bearer { credentials, .. } = driver
                    .obtain_supplied(&supplied, GrantPolicy::AllowConsuming, None)
                    .await
                    .unwrap()
                else {
                    panic!("host access token must be staged")
                };
                // The set offers the effective candidate for persistence before
                // verify/activate; a host replacement leaves the prior row alone.
                let calls = host.secret_calls.load(Ordering::SeqCst);
                assert!(matches!(
                    driver
                        .persist_stored_credentials(
                            &credentials,
                            Expect::Generation(1),
                            WriteKind::SignIn,
                            driver.identity_gen()
                        )
                        .await
                        .unwrap(),
                    PersistOutcome::NotPersistable
                ));
                assert!(
                    driver
                        .activate_replacing(&credentials, driver.identity_gen())
                        .await
                        .unwrap()
                );
                assert_eq!(driver.owner(), CredentialOwner::Host);
                assert!(driver.load_stored_credentials().await.unwrap().is_none());
                driver.purge_credentials().await.unwrap();
                assert_eq!(host.secret_calls.load(Ordering::SeqCst), calls);
                assert_eq!(*host.secrets.lock().unwrap(), before);
                assert!(
                    driver
                        .interactive(dummy_connection(), InteractiveAuthCapability::None, None)
                        .await
                        .is_err()
                );
                assert_eq!(driver.owner(), CredentialOwner::Host);

                Mock::given(method("POST"))
                    .and(path("/token"))
                    .and(body_string_contains(
                        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
                    ))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": BOB_BEARER, "token_type": "Bearer",
                        "expires_in": 3600, "refresh_token": refresh
                    })))
                    .up_to_n_times(2)
                    .expect(2)
                    .mount(&oidc)
                    .await;
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Host));
                host.fail_put.store(true, Ordering::SeqCst);
                let failed = driver
                    .interactive(
                        dummy_connection(),
                        InteractiveAuthCapability::Headless,
                        None,
                    )
                    .await
                    .unwrap();
                let events = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::task::spawn_blocking(move || failed.collect::<Vec<_>>()),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Ok(AuthEvent::Failed { error })
                            if error.code() == ErrorCode::CredentialUnavailable
                    )),
                    "{events:?}"
                );
                assert!(
                    !events
                        .iter()
                        .any(|event| matches!(event, Ok(AuthEvent::Succeeded { .. })))
                );
                assert_eq!(driver.owner(), CredentialOwner::Host);
                assert_eq!(*host.secrets.lock().unwrap(), before);
                let calls = host.secret_calls.load(Ordering::SeqCst);
                assert!(driver.load_stored_credentials().await.unwrap().is_none());
                driver.delete_credentials().await.unwrap();
                assert_eq!(host.secret_calls.load(Ordering::SeqCst), calls);
                assert_eq!(*host.secrets.lock().unwrap(), before);

                host.fail_put.store(false, Ordering::SeqCst);
                let stream = driver
                    .interactive(
                        dummy_connection(),
                        InteractiveAuthCapability::Headless,
                        None,
                    )
                    .await
                    .unwrap();
                let events = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>()),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Ok(AuthEvent::Succeeded {
                            credentials: Some(_),
                            ..
                        })
                    )),
                    "{events:?}"
                );
                assert_eq!(driver.owner(), CredentialOwner::Plugin);
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Plugin));
                assert_eq!(
                    driver.state.access_token().await.as_deref(),
                    Some(BOB_BEARER)
                );
                let loaded = driver.load_stored_credentials().await.unwrap();
                if refresh.is_some_and(|rt| !rt.is_empty()) {
                    let stored = StoredPair::from_bundle(&loaded.unwrap().credentials, 0).unwrap();
                    assert_eq!(stored.access_token, BOB_BEARER);
                    assert_eq!(stored.refresh_token, refresh.unwrap());
                    // Once plugin-owned, explicit removal deletes its durable row.
                    with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
                        futures::executor::block_on(driver.delete_credentials())
                    })
                    .unwrap();
                    assert!(driver.load_stored_credentials().await.unwrap().is_none());
                } else {
                    assert!(
                        loaded.is_none(),
                        "refresh-less sign-in deletes the previous row"
                    );
                }
            }
        }

        #[tokio::test]
        async fn a_cancelled_bearer_publication_keeps_plugin_ownership_for_removal() {
            if !in_child("a_cancelled_bearer_publication_keeps_plugin_ownership_for_removal") {
                return;
            }
            let host = register_host();
            for drop_update in [false, true] {
                let driver = detached_driver_keyed(&format!("bearer-removal-{drop_update}"));
                *host.publication.lock().unwrap() = Some(driver.state.clone());
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Plugin));
                let plugin = pair(ALICE_BEARER, "plugin-refresh").to_bundle();
                assert!(
                    driver
                        .activate(&plugin, driver.identity_gen())
                        .await
                        .unwrap()
                );
                assert!(matches!(
                    persist(&driver, &plugin, Expect::Absent, WriteKind::SignIn).unwrap(),
                    PersistOutcome::Written { .. }
                ));

                let (held_tx, held_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let state = driver.state.clone();
                let publication = tokio::task::spawn_blocking(move || {
                    let _held = state.publication_lock().lock().unwrap();
                    held_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                });
                held_rx.await.unwrap();
                let supplied = oauth_secret_store::oauth_bundle("host-access", None, None);
                let cancel = CancellationToken::new();
                let mut update = Box::pin(driver.commit_supplied_bearer(
                    &supplied,
                    driver.identity_gen(),
                    Some(cancel.clone()),
                    Box::new(|publish| publish()),
                ));
                assert!(futures::poll!(update.as_mut()).is_pending());
                let mut removal = Box::pin(driver.finish_supplied_updates());
                assert!(futures::poll!(removal.as_mut()).is_pending());
                cancel.cancel();
                if drop_update {
                    drop(update);
                    // The blocking worker's guard keeps cleanup waiting even
                    // after the async update future has been abandoned.
                    assert!(futures::poll!(removal.as_mut()).is_pending());
                    release_tx.send(()).unwrap();
                } else {
                    release_tx.send(()).unwrap();
                    assert_eq!(update.await.unwrap_err().code(), ErrorCode::Cancelled);
                }
                publication.await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), removal)
                    .await
                    .unwrap();
                assert_eq!(driver.owner(), CredentialOwner::Plugin);
                assert!(!driver.pending_host_update.load(Ordering::SeqCst));
                assert_eq!(
                    driver.state.access_token().await.as_deref(),
                    Some(ALICE_BEARER)
                );
                assert_eq!(
                    driver.state.refresh_token().await.as_deref(),
                    Some("plugin-refresh")
                );
                with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
                    futures::executor::block_on(driver.delete_credentials())
                })
                .unwrap();
                assert!(driver.load_stored_credentials().await.unwrap().is_none());
                // Deletion keeps only the non-secret generation checkpoint.
                assert!(
                    host.secrets
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|((_, _, field), value)| {
                            field == "oauth_pair_generation" && value.as_bytes() == b"1"
                        })
                );
            }
        }

        #[tokio::test]
        async fn activation_publishes_ownership_before_a_winning_interactive_sign_in() {
            if !in_child("activation_publishes_ownership_before_a_winning_interactive_sign_in") {
                return;
            }
            use ovstorage_plugin::AuthEvent;
            use wiremock::matchers::{body_string_contains, method, path};
            use wiremock::{Mock, ResponseTemplate};
            let host = register_host();
            let oidc = mock_discovery().await;
            Mock::given(method("POST"))
                .and(path("/device"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "device_code": "device-code", "user_code": "user-code",
                    "verification_uri": format!("{}/login", oidc.uri()),
                    "expires_in": 300, "interval": 1
                })))
                .mount(&oidc)
                .await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .and(body_string_contains(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": BOB_BEARER, "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": "interactive-refresh"
                })))
                .expect(4)
                .mount(&oidc)
                .await;
            for (index, (replacing, m2m)) in
                [(false, false), (false, true), (true, false), (true, true)]
                    .into_iter()
                    .enumerate()
            {
                let driver = Arc::new(detached_driver_at(
                    &oidc.uri(),
                    &format!("ownership-race-{index}"),
                ));
                if replacing {
                    let plugin = oauth_secret_store::oauth_bundle(
                        "plugin-access",
                        Some("plugin-refresh"),
                        None,
                    );
                    assert!(
                        driver
                            .activate(&plugin, driver.identity_gen())
                            .await
                            .unwrap()
                    );
                }
                let mut supplied = oauth_secret_store::oauth_bundle("host-access", None, None);
                if m2m {
                    stamp_m2m(&mut supplied, "host-client", "host-secret");
                }
                driver.note_supplied(&supplied);
                *host.publication.lock().unwrap() = Some(driver.state.clone());
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Host));
                let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let racing_driver = driver.clone();
                let activation = tokio::task::spawn_blocking(move || {
                    let owner = racing_driver.owner.lock();
                    let generation = racing_driver.state.generation();
                    let expected_identity_gen = racing_driver.identity_gen();
                    let installing = racing_driver.clone();
                    let worker = std::thread::spawn(move || {
                        futures::executor::block_on(async {
                            if replacing {
                                installing
                                    .activate_replacing(&supplied, expected_identity_gen)
                                    .await
                            } else {
                                installing.activate(&supplied, expected_identity_gen).await
                            }
                        })
                    });
                    let started = std::time::Instant::now();
                    while racing_driver.state.generation() == generation
                        && started.elapsed() < Duration::from_secs(5)
                    {
                        std::thread::yield_now();
                    }
                    let installed = racing_driver.state.generation() != generation;
                    // Observe the paused activation before starting interactive
                    // auth, whose persistence also holds publication while it
                    // waits for owner. Publication must stay held throughout
                    // the interval, not just at the generation bump.
                    let observed = std::time::Instant::now();
                    let publishing = loop {
                        if !matches!(
                            racing_driver.state.publication_lock().try_lock(),
                            Err(std::sync::TryLockError::WouldBlock)
                        ) {
                            break false;
                        }
                        if observed.elapsed() >= Duration::from_millis(100) {
                            break true;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    };
                    let _ = paused_tx.send(());
                    let released = release_rx.recv_timeout(Duration::from_secs(10)).is_ok();
                    drop(owner);
                    let committed = worker.join().unwrap().unwrap();
                    (installed, publishing, released, committed)
                });
                paused_rx.await.unwrap();
                let stream = driver
                    .interactive(
                        dummy_connection(),
                        InteractiveAuthCapability::Headless,
                        None,
                    )
                    .await
                    .unwrap();
                // Let the interactive grant reach the provider while activation
                // is paused, then let both commits finish before asserting.
                let granted = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let requests = oidc.received_requests().await.unwrap();
                        if requests
                            .iter()
                            .filter(|request| request.url.path() == "/token")
                            .count()
                            > index
                        {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await;
                let identity_before_release = driver.identity_gen();
                let _ = release_tx.send(());
                let (installed, publishing, released, committed) = activation.await.unwrap();
                let events = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>()),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(installed && released && committed);
                assert!(
                    granted.is_ok(),
                    "interactive grant did not reach the provider"
                );
                assert!(
                    publishing,
                    "activation released publication before committing ownership"
                );
                assert_eq!(identity_before_release, u64::from(replacing));
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Ok(AuthEvent::Succeeded {
                            credentials: Some(_),
                            ..
                        })
                    )),
                    "{events:?}"
                );
                assert_eq!(driver.owner(), CredentialOwner::Plugin);
                assert_eq!(driver.identity_gen(), u64::from(replacing) + 1);
                assert_eq!(
                    driver.state.access_token().await.as_deref(),
                    Some(BOB_BEARER)
                );
                assert_eq!(
                    driver.state.refresh_token().await.as_deref(),
                    Some("interactive-refresh")
                );
                assert!(!driver.state.has_cached_client_credentials());
                assert!(!driver.committed_host_m2m.load(Ordering::SeqCst));
                assert!(!driver.pending_host_update.load(Ordering::SeqCst));
                assert_eq!(
                    driver.classify(&Error::new(ErrorCode::AuthRequired, "401")),
                    AuthErrorClass::RecoverableCredential
                );
                let stored = driver.load_stored_credentials().await.unwrap().unwrap();
                let stored = StoredPair::from_bundle(&stored.credentials, 0).unwrap();
                assert_eq!(stored.access_token, BOB_BEARER);
                assert_eq!(stored.refresh_token, "interactive-refresh");
                *host.owner.lock().unwrap() = Some((driver.owner.clone(), CredentialOwner::Plugin));
                with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
                    futures::executor::block_on(driver.delete_credentials())
                })
                .unwrap();
                assert!(driver.load_stored_credentials().await.unwrap().is_none());
            }
        }

        #[tokio::test]
        async fn sign_in_pair_writes_are_anchored_to_the_committed_lease() {
            if !in_child("sign_in_pair_writes_are_anchored_to_the_committed_lease") {
                return;
            }
            let host = register_host();
            let driver = detached_driver_keyed("lease");
            *host.publication.lock().unwrap() = Some(driver.state.clone());
            let epoch = driver.identity_epoch();
            let stable = driver.stable_id().unwrap();
            let alice = pair(ALICE_BEARER, "alice-rt");
            let before_commit = oauth_secret_store::IdentityLease::capture(&epoch);
            let gen_a = driver
                .state
                .replace_tokens_if_identity_unchanged(
                    alice.access_token.clone(),
                    Some(alice.refresh_token.clone()),
                    Some(Duration::from_secs(3600)),
                    driver.identity_gen(),
                )
                .await
                .unwrap();
            assert!(!before_commit.is_current());
            let lease_a = oauth_secret_store::IdentityLease::at_generation(&epoch, gen_a);
            oauth_secret_store::replace_pair_under_lock(
                PLUGIN_NAME,
                config::KIND,
                &stable,
                &lease_a,
                driver.state.publication_lock(),
                &alice,
            )
            .unwrap();
            let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
            assert_eq!(
                oauth_secret_store::sign_in_generation_of(&loaded.credentials),
                Some(1)
            );
            assert_pair_credentials_eq(&loaded.credentials, &alice.to_bundle());

            let bob = pair(BOB_BEARER, "bob-rt");
            let gen_b = driver
                .state
                .replace_tokens_if_identity_unchanged(
                    bob.access_token.clone(),
                    Some(bob.refresh_token.clone()),
                    Some(Duration::from_secs(3600)),
                    gen_a,
                )
                .await
                .unwrap();
            let lease_b = oauth_secret_store::IdentityLease::at_generation(&epoch, gen_b);
            oauth_secret_store::replace_pair_under_lock(
                PLUGIN_NAME,
                config::KIND,
                &stable,
                &lease_b,
                driver.state.publication_lock(),
                &bob,
            )
            .unwrap();
            let calls = host.lock_calls.load(Ordering::SeqCst);
            let error = oauth_secret_store::replace_pair_under_lock(
                PLUGIN_NAME,
                config::KIND,
                &stable,
                &lease_a,
                driver.state.publication_lock(),
                &alice,
            )
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthCancelled);
            assert_eq!(host.lock_calls.load(Ordering::SeqCst), calls);
            let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
            assert_eq!(
                oauth_secret_store::sign_in_generation_of(&loaded.credentials),
                Some(2)
            );
            assert_pair_credentials_eq(&loaded.credentials, &bob.to_bundle());

            driver
                .state
                .set_client_credentials("client".into(), "secret".into())
                .await;
            assert!(
                !lease_b.is_current(),
                "an explicit credential update supersedes sign-in"
            );
            assert_eq!(
                oauth_secret_store::replace_pair_under_lock(
                    PLUGIN_NAME,
                    config::KIND,
                    &stable,
                    &lease_b,
                    driver.state.publication_lock(),
                    &bob,
                )
                .unwrap_err()
                .code(),
                ErrorCode::AuthCancelled
            );
        }

        #[tokio::test]
        async fn rotation_persists_the_published_pair_and_refuses_its_predecessor() {
            if !in_child("rotation_persists_the_published_pair_and_refuses_its_predecessor") {
                return;
            }
            let host = register_host();
            let driver = detached_driver_keyed("rotation");
            *host.publication.lock().unwrap() = Some(driver.state.clone());
            let initial = pair(ALICE_BEARER, "rt-0");
            driver
                .state
                .replace_tokens(ALICE_BEARER.into(), Some("rt-0".into()), None)
                .await;
            assert!(matches!(
                persist(
                    &driver,
                    &initial.to_bundle(),
                    Expect::Absent,
                    WriteKind::SignIn
                )
                .unwrap(),
                PersistOutcome::Written { generation: 1 }
            ));
            let generation = driver.identity_gen();
            let rotated = pair(ALICE_BEARER, "rt-1");
            assert!(
                driver
                    .state
                    .install_tokens_if_identity_unchanged(
                        ALICE_BEARER.into(),
                        Some("rt-1".into()),
                        None,
                        generation,
                    )
                    .await
            );
            assert_eq!(driver.identity_gen(), generation);
            assert!(matches!(
                persist(
                    &driver,
                    &rotated.to_bundle(),
                    Expect::Generation(1),
                    WriteKind::Rotation
                )
                .unwrap(),
                PersistOutcome::Written { generation: 2 }
            ));
            assert!(matches!(
                persist(
                    &driver,
                    &initial.to_bundle(),
                    Expect::Generation(1),
                    WriteKind::Rotation
                )
                .unwrap(),
                PersistOutcome::Conflict { .. }
            ));
            let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
            assert_eq!(loaded.generation, 2);
            assert_eq!(
                oauth_secret_store::sign_in_generation_of(&loaded.credentials),
                Some(1)
            );
            assert_pair_credentials_eq(&loaded.credentials, &rotated.to_bundle());
        }

        #[tokio::test]
        async fn a_conditional_credential_replacement_starts_a_new_sign_in() {
            if !in_child("a_conditional_credential_replacement_starts_a_new_sign_in") {
                return;
            }
            let host = register_host();
            let driver = detached_driver_keyed("replacement");
            *host.publication.lock().unwrap() = Some(driver.state.clone());
            let initial = pair(ALICE_BEARER, "refresh").to_bundle();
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
            assert_pair_credentials_eq(&stored.credentials, &replacement);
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
        async fn m2m_connection_ignores_an_interactive_siblings_pair() {
            if !in_child("m2m_connection_ignores_an_interactive_siblings_pair") {
                return;
            }
            let host = register_host();
            let peer = detached_driver_keyed("shared");
            let machine = detached_driver_keyed("shared");
            assert_eq!(machine.stable_id(), peer.stable_id());
            let interactive = pair(ALICE_BEARER, "interactive-refresh").to_bundle();
            *host.publication.lock().unwrap() = Some(peer.state.clone());
            assert!(matches!(
                persist(&peer, &interactive, Expect::Absent, WriteKind::SignIn).unwrap(),
                PersistOutcome::Written { generation: 1 }
            ));
            let mut credentials = oauth_secret_store::oauth_bundle("machine-access", None, None);
            for (key, value) in [("client_id", "service"), ("client_secret", "secret")] {
                credentials.fields.insert(
                    key.into(),
                    SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
                );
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
            assert_eq!(
                machine.state.client_credentials().await,
                Some(("service".into(), "secret".into()))
            );

            machine
                .state
                .replace_tokens(
                    ALICE_BEARER.into(),
                    Some("interactive-refresh".into()),
                    None,
                )
                .await;
            assert!(machine.state.client_credentials().await.is_none());
            assert_pair_credentials_eq(
                &machine
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials,
                &interactive,
            );
            assert_pair_credentials_eq(
                &peer
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials,
                &interactive,
            );
        }

        #[tokio::test]
        async fn a_connection_adopts_a_peers_stored_pair_whatever_identity_it_names() {
            if !in_child("a_connection_adopts_a_peers_stored_pair_whatever_identity_it_names") {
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
                    "issuer": "https://idp.example",
                    "token_endpoint": format!("{}/token", oidc.uri())
                })))
                .mount(&oidc)
                .await;
            let live = detached_driver_at(&oidc.uri(), "shared");
            let peer = detached_driver_at(&oidc.uri(), "shared");
            assert_eq!(live.stable_id(), peer.stable_id());
            let alice = pair(ALICE_BEARER, "alice-rt");
            *host.publication.lock().unwrap() = Some(live.state.clone());
            live.state
                .replace_tokens(ALICE_BEARER.into(), Some("alice-rt".into()), None)
                .await;
            persist(&live, &alice.to_bundle(), Expect::Absent, WriteKind::SignIn).unwrap();
            let mut bob = pair(BOB_BEARER, "bob-rt");
            bob.access_expires_at = None;
            *host.publication.lock().unwrap() = Some(peer.state.clone());
            peer.state
                .replace_tokens(BOB_BEARER.into(), Some("bob-rt".into()), None)
                .await;
            assert!(matches!(
                persist(
                    &peer,
                    &bob.to_bundle(),
                    Expect::Generation(1),
                    WriteKind::SignIn
                )
                .unwrap(),
                PersistOutcome::Written { generation: 2 }
            ));

            // The head carries Bob while this connection still serves Alice.
            let stored = live.load_stored_credentials().await.unwrap().unwrap();
            let generation = live.identity_gen();
            let Obtained::Bearer { credentials, .. } = live
                .obtain(&stored.credentials, GrantPolicy::AllowConsuming, None)
                .await
                .unwrap()
            else {
                panic!("the stored access token is usable")
            };
            assert_pair_credentials_eq(&credentials, &bob.to_bundle());
            assert_eq!(
                live.state.access_token().await.as_deref(),
                Some(ALICE_BEARER)
            );
            assert!(live.activate(&credentials, generation).await.unwrap());
            assert_eq!(live.state.access_token().await.as_deref(), Some(BOB_BEARER));
            *host.publication.lock().unwrap() = Some(live.state.clone());
            assert!(matches!(
                persist(
                    &live,
                    &credentials,
                    Expect::Generation(stored.generation),
                    WriteKind::Rotation
                )
                .unwrap(),
                PersistOutcome::Unchanged { generation: 2 }
            ));

            // A sibling probe leaves the durable head and live publication usable.
            let probe = detached_driver_at(&oidc.uri(), "shared");
            let refresh_only = oauth_secret_store::oauth_bundle("", Some("unconsumed"), None);
            assert!(matches!(
                probe
                    .obtain(&refresh_only, GrantPolicy::NonConsumingOnly, None)
                    .await
                    .unwrap(),
                Obtained::WouldConsume
            ));
            assert_pair_credentials_eq(
                &live
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials,
                &bob.to_bundle(),
            );
            assert!(matches!(
                persist(
                    &live,
                    &credentials,
                    Expect::Generation(2),
                    WriteKind::Rotation
                )
                .unwrap(),
                PersistOutcome::Unchanged { generation: 2 }
            ));
            assert!(
                oidc.received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .all(|request| request.url.path() != "/token")
            );
        }
    }

    fn detached_driver_keyed(persistence_id: &str) -> OmniverseStorageDriver {
        detached_driver_at("https://svc.example", persistence_id)
    }

    fn detached_driver_at(discovery_url: &str, persistence_id: &str) -> OmniverseStorageDriver {
        use tonic::transport::{Channel, Endpoint};
        let endpoint = Endpoint::try_from("http://[::1]:1").unwrap();
        let channel = Channel::balance_list(std::iter::once(endpoint));
        let state = DiscoveryState::new("default");
        let transport = OmniverseStorageTransport::with_channel(channel, state.clone());
        OmniverseStorageDriver::new(
            Some(discovery_url.to_string()),
            state,
            transport,
            reqwest::Client::new(),
            persistence_id,
            false,
        )
        .unwrap()
    }

    fn dummy_connection() -> Connection {
        Connection {
            id: ConnectionId("c1".into()),
            backend_kind: config::KIND.into(),
            display_name: "svc".into(),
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
        assert_eq!(driver.backend_kind(), config::KIND);
        assert!(
            driver.stable_id().is_some(),
            "stable id derives from the discovery url"
        );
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

    /// Preserves the assertion from the retired factory `authenticate_rejects_no_capability`
    /// test: an interactive request with no host capability fails fast with
    /// `AuthRequired`, before any network work.
    #[tokio::test]
    async fn interactive_rejects_no_capability() {
        let driver = detached_driver();
        // `AuthEventStream` (a boxed iterator) isn't `Debug`, so match rather
        // than `unwrap_err`.
        match driver
            .interactive(dummy_connection(), InteractiveAuthCapability::None, None)
            .await
        {
            Err(err) => assert_eq!(err.code(), ErrorCode::AuthRequired),
            Ok(_) => panic!("None capability must fail fast"),
        }
    }

    /// The two direct-mode credential predicates, driven directly.
    ///
    /// They are unit-tested rather than only exercised through `obtain` because
    /// one of them gates a `tracing::warn!`, and a warning is invisible to every
    /// behavioural test in this crate — including the ones that would otherwise
    /// look like coverage for it.
    ///
    /// **The row that matters most is the first**: the canonical, correct input
    /// for this mode — one access token, nothing else — must produce a bearer
    /// and must NOT be reported as unusable. A predicate that warned there would
    /// tell every correctly-configured operator that their credentials do
    /// nothing, which is exactly the shape of defect a new refusal or a new
    /// warning tends to ship with.
    #[test]
    fn the_direct_credential_predicates_read_each_bundle_shape() {
        fn m2m(bundle: &mut SecretBundle) {
            bundle.fields.insert(
                "client_id".into(),
                SecretValue::Bytes(SecretBytes(b"an-id".to_vec())),
            );
            bundle.fields.insert(
                "client_secret".into(),
                SecretValue::Bytes(SecretBytes(b"a-secret".to_vec())),
            );
        }

        // (description, bundle, expect a bearer, expect "something unusable")
        let mut only_m2m = SecretBundle::default();
        m2m(&mut only_m2m);
        let mut access_and_m2m = oauth_secret_store::oauth_bundle("tok", None, None);
        m2m(&mut access_and_m2m);

        let cases: Vec<(&str, SecretBundle, bool, bool)> = vec![
            (
                "the canonical shape: one access token and nothing else",
                oauth_secret_store::oauth_bundle("tok", None, None),
                true,
                false,
            ),
            // The spelling a TOML `[connections.credentials]` entry and the
            // CLI's `--auth` both produce: every credential they build is
            // `Bytes`. If this row failed, the feature would work from Rust
            // and from nowhere an operator can reach.
            (
                "a raw token, as configuration and the CLI spell it",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "oauth".into(),
                        SecretValue::Bytes(SecretBytes(b"tok".to_vec())),
                    );
                    b
                },
                true,
                false,
            ),
            (
                "an access token with an expiry is still just a bearer",
                oauth_secret_store::oauth_bundle("tok", None, Some(SystemTime::now())),
                true,
                false,
            ),
            (
                "no credential at all",
                SecretBundle::default(),
                false,
                false,
            ),
            (
                "the warm-continue placeholder: empty access, refresh present",
                oauth_secret_store::oauth_bundle("", Some("rt"), None),
                false,
                true,
            ),
            (
                "an access token carrying a refresh token that cannot be redeemed",
                oauth_secret_store::oauth_bundle("tok", Some("rt"), None),
                true,
                true,
            ),
            (
                "an empty refresh token is not a refresh token",
                oauth_secret_store::oauth_bundle("tok", Some(""), None),
                true,
                false,
            ),
            ("a client-credentials pair alone", only_m2m, false, true),
            (
                "an access token beside a client-credentials pair",
                access_and_m2m,
                true,
                true,
            ),
        ];

        for (what, bundle, expect_bearer, expect_unusable) in cases {
            let bearer = direct_bearer(&bundle).expect("no case here is malformed");
            assert_eq!(bearer.is_some(), expect_bearer, "bearer, for {what}");
            assert_eq!(
                carries_unusable_direct_fields(&bundle),
                expect_unusable,
                "unusable fields, for {what}",
            );
            if let Some(effective) = bearer {
                assert!(
                    !effective.fields.contains_key("client_id")
                        && !effective.fields.contains_key("client_secret"),
                    "the effective bundle keeps no client-credentials pair, for {what}",
                );
                // Destructured exhaustively, with no `..`: a field elided here is
                // a field this table does not pin, and `expires_at` was elided
                // while the doc above called dropping it load-bearing.
                let Some(SecretValue::OAuthToken {
                    token: _,
                    refresh,
                    expires_at,
                }) = effective.fields.get("oauth")
                else {
                    panic!("a bearer carries an oauth field, for {what}");
                };
                assert!(
                    refresh.is_none(),
                    "the effective bundle keeps no refresh token, for {what}",
                );
                // The supplied expiry is dropped, and the row above supplies one
                // so that this can fail. Keeping it would put a real `expires_in`
                // on the live cell and start a refresh schedule whose only
                // possible answer on this connection is `Unsupported`.
                assert!(
                    expires_at.is_none(),
                    "the effective bundle keeps no expiry, for {what}",
                );
            }
        }
    }

    /// Which bundles mean "remove the credential in use", and which do not.
    ///
    /// The distinction is the one that costs state if it is drawn wrongly: a
    /// bundle read as a removal CLEARS a live connection's bearer, so anything
    /// that carries something must not be read as one. The first version of
    /// this predicate was an allowlist of the field names this plugin knows,
    /// and a populated field outside that list — a host that names its token
    /// differently, or a typo — fell through it and deleted a working bearer
    /// while reporting success.
    ///
    /// The rows carry both arms of the rule. A key the plugin MODELS is an offer
    /// by presence — `oauth`, `client_id` and `client_secret` alike, blank or not
    /// — because the blank arrives by accident, from an environment reference
    /// that resolved to nothing or a form submitted empty, and the accident
    /// belongs to the reference rather than to the key. A key it does NOT model
    /// is an offer by content, so a blank unmodelled field is a removal and a
    /// populated one is not.
    ///
    /// [`presence_covers_every_credential_schema_field`] is what keeps the first
    /// arm honest across the whole schema; the rows here pin the second arm and
    /// the `SecretValue` variants.
    #[test]
    fn only_a_bundle_offering_nothing_counts_as_a_removal() {
        fn bytes(value: &[u8]) -> SecretValue {
            SecretValue::Bytes(SecretBytes(value.to_vec()))
        }
        let mut blank_m2m = SecretBundle::default();
        blank_m2m.fields.insert("client_id".into(), bytes(b""));
        blank_m2m.fields.insert("client_secret".into(), bytes(b""));

        let mut unmodelled = SecretBundle::default();
        unmodelled
            .fields
            .insert("api_token".into(), bytes(b"a-real-secret"));

        let mut blank_unmodelled = SecretBundle::default();
        blank_unmodelled
            .fields
            .insert("api_token".into(), bytes(b""));

        let mut populated_m2m = SecretBundle::default();
        populated_m2m
            .fields
            .insert("client_id".into(), bytes(b"an-id"));

        for (what, bundle, is_removal) in [
            ("nothing at all", SecretBundle::default(), true),
            // Naming `oauth` is an offer whatever it carries. The realistic
            // way to arrive here is an environment reference that resolved to
            // an empty string, and reading that as "remove the credential"
            // deletes a live bearer and reports success.
            (
                "an oauth field carrying neither token",
                oauth_secret_store::oauth_bundle("", None, None),
                false,
            ),
            (
                "a blank oauth string, as an unset env reference resolves",
                {
                    let mut b = SecretBundle::default();
                    b.fields
                        .insert("oauth".into(), SecretValue::Bytes(SecretBytes(Vec::new())));
                    b
                },
                false,
            ),
            // Modelled keys, so naming them is the offer. A half-populated UI
            // form and an unresolved `${CLIENT_ID}` / `${CLIENT_SECRET}` pair
            // both arrive in exactly this shape, and reading it as a removal
            // would clear a live bearer and report success — the same accident
            // as a blank `oauth`, reached through the sibling fields.
            (
                "blank optional fields, as a form or a secrets adapter emits them",
                blank_m2m,
                false,
            ),
            // Not modelled, so there is no intent in the name and the blank is
            // all there is to read.
            ("a blank unmodelled field", blank_unmodelled, true),
            (
                "a POPULATED field this plugin does not model",
                unmodelled,
                false,
            ),
            ("a populated client id", populated_m2m, false),
            (
                "a refresh token",
                oauth_secret_store::oauth_bundle("", Some("rt"), None),
                false,
            ),
            // No token and no refresh, but an expiry, under a key the plugin
            // does NOT model — so the presence rule does not answer and
            // `field_carries_material` must, which makes the `expires_at`
            // clause there the only thing holding this row up. Elided behind a
            // `..` in the first version of that predicate, which made a bundle
            // carrying only an expiry clear a live bearer. Keyed under `oauth`
            // the row would pass on presence alone and pin nothing.
            (
                "an expiry and nothing else, under an unmodelled key",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "legacy_oauth".into(),
                        SecretValue::OAuthToken {
                            token: SecretBytes(Vec::new()),
                            refresh: None,
                            expires_at: Some(SystemTime::now()),
                        },
                    );
                    b
                },
                false,
            ),
            // The other two disjuncts of the same `OAuthToken` arm, each alone
            // and each under an unmodelled key, so that deleting any one of the
            // three reddens a row. Under `oauth` all three are answered by
            // presence and none of them is pinned.
            (
                "an access token alone, under an unmodelled key",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "legacy_oauth".into(),
                        SecretValue::OAuthToken {
                            token: SecretBytes(b"tok".to_vec()),
                            refresh: None,
                            expires_at: None,
                        },
                    );
                    b
                },
                false,
            ),
            (
                "a refresh token alone, under an unmodelled key",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "legacy_oauth".into(),
                        SecretValue::OAuthToken {
                            token: SecretBytes(Vec::new()),
                            refresh: Some(SecretBytes(b"rt".to_vec())),
                            expires_at: None,
                        },
                    );
                    b
                },
                false,
            ),
            // Every field of the same variant blank: nothing to act on, and no
            // modelled key naming it, so it IS a removal. The polarity control
            // for the three rows above — without it they would all pass against
            // an arm that simply answered `true` for any `OAuthToken`.
            (
                "a wholly blank oauth token, under an unmodelled key",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "legacy_oauth".into(),
                        SecretValue::OAuthToken {
                            token: SecretBytes(Vec::new()),
                            refresh: Some(SecretBytes(Vec::new())),
                            expires_at: None,
                        },
                    );
                    b
                },
                true,
            ),
            (
                "a blank file path",
                {
                    let mut b = SecretBundle::default();
                    b.fields
                        .insert("key".into(), SecretValue::File(SecretBytes(Vec::new())));
                    b
                },
                true,
            ),
            (
                "a file path",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "key".into(),
                        SecretValue::File(SecretBytes(b"/etc/token".to_vec())),
                    );
                    b
                },
                false,
            ),
            (
                "a blank mTLS pair",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "cert".into(),
                        SecretValue::MtlsCertPair {
                            cert_pem: SecretBytes(Vec::new()),
                            key_pem: SecretBytes(Vec::new()),
                        },
                    );
                    b
                },
                true,
            ),
            (
                "an mTLS pair",
                {
                    let mut b = SecretBundle::default();
                    b.fields.insert(
                        "cert".into(),
                        SecretValue::MtlsCertPair {
                            cert_pem: SecretBytes(b"-----BEGIN".to_vec()),
                            key_pem: SecretBytes(Vec::new()),
                        },
                    );
                    b
                },
                false,
            ),
            // Carries no bytes, and is still an OFFER: "use the ambient
            // identity" is a credential this endpoint cannot use, not an
            // absent one.
            (
                "a system-identity request",
                {
                    let mut b = SecretBundle::default();
                    b.fields
                        .insert("identity".into(), SecretValue::SystemIdentity);
                    b
                },
                false,
            ),
        ] {
            assert_eq!(
                offers_no_credential(&bundle),
                is_removal,
                "removal, for {what}",
            );
        }
    }

    /// EVERY field the credential schema publishes is an offer by presence, not
    /// just the one this rule was first written for.
    ///
    /// Enumerated from [`config::credential_schema`] rather than from a list
    /// spelled here, so the coverage cannot fall behind the schema: a field
    /// added there arrives in this test on the same commit that publishes it.
    /// The rule reaching `oauth` alone, with `client_id` and `client_secret`
    /// falling through to a content test, is what let a half-populated form
    /// clear a live bearer and report success.
    #[test]
    fn presence_covers_every_credential_schema_field() {
        let schema = config::credential_schema();
        // The enumeration is only worth as much as the thing enumerated; a
        // schema that came back empty would make every assertion below vacuous.
        assert!(
            schema.len() >= 3,
            "the credential schema publishes the fields this rule ranges over",
        );
        for field in &schema {
            let mut blank = SecretBundle::default();
            blank.fields.insert(
                field.key.clone(),
                SecretValue::Bytes(SecretBytes(Vec::new())),
            );
            assert!(
                !offers_no_credential(&blank),
                "a blank '{}' is an offer, not a removal",
                field.key,
            );
        }
        // The polarity control. Without it the assertions above would all hold
        // for a predicate that simply never reported a removal, and the removal
        // arm is the one that costs state.
        assert!(
            offers_no_credential(&SecretBundle::default()),
            "naming no credential at all is still a removal",
        );
    }

    /// A token that cannot ride in an HTTP header is refused where it is
    /// ACCEPTED, and the honest spellings still pass.
    ///
    /// The refusal is the point: left to the interceptor, an illegal token
    /// answers `Status::internal`, which bring-up propagates rather than parks
    /// and the stack builder is fatal on — so one `[[connections]]` entry would
    /// stop the whole host. `Unsupported` parks the one connection.
    ///
    /// The accepted rows are half the test. A refusal added without them is the
    /// shape that refuses the commonest legitimate input, and a token arriving
    /// with a trailing newline out of a file or a Kubernetes secret is the
    /// commonest legitimate input there is.
    #[test]
    fn a_token_that_cannot_ride_in_a_header_is_refused_where_it_is_accepted() {
        fn bundle_of(token: &str) -> SecretBundle {
            let mut bundle = SecretBundle::default();
            bundle.fields.insert(
                "oauth".into(),
                SecretValue::Bytes(SecretBytes(token.as_bytes().to_vec())),
            );
            bundle
        }
        /// A refusal must not arrive at the operator with a hole in it.
        ///
        /// `Error::new` runs every message through the shared `redact_message`,
        /// which rewrites the token following the word "bearer" — right for a
        /// message quoting a header, wrong for one merely using the phrase.
        /// "cannot be sent as a bearer token" reaches the operator as "as a
        /// bearer REDACTED". Both refusals on this path were written that way
        /// once, which is why this is a test rather than a comment.
        ///
        /// Asserted on the CONSTRUCTED message, not by re-running the sanitizer:
        /// `Error::new` has already applied it, so `redact_message(msg) == msg`
        /// is idempotence and holds however the message was written. Measured —
        /// the first version of this check was that comparison, and rewording
        /// either refusal back to "bearer token" left it green.
        fn assert_survives_redaction(message: &str, what: &str) {
            assert!(
                !message.contains("REDACTED"),
                "the diagnostic must not be mangled by the shared redactor, for {what}: {message}",
            );
        }

        fn bearer_of(bundle: &SecretBundle) -> String {
            let effective = direct_bearer(bundle)
                .expect("a legal token is not refused")
                .expect("a legal token is a bearer");
            let Some(SecretValue::OAuthToken { token, .. }) = effective.fields.get("oauth") else {
                panic!("a bearer carries an oauth field");
            };
            String::from_utf8(token.0.clone()).expect("the token round-trips as UTF-8")
        }

        // Refused. Each carries a CONTROL character, in a position trimming
        // cannot reach, so header legality is the only thing that can catch it.
        //
        // Control characters, not "non-ASCII": `HeaderValue` admits the obs-text
        // range `0x80..=0xff`, so `tok\u{e9}` is a legal header value and is
        // accepted. Asserting a refusal there would be asserting a rule this
        // code does not implement.
        for (what, token) in [
            ("an interior newline", "tok\nmore"),
            ("an interior carriage return", "tok\rmore"),
            ("an interior NUL", "tok\0more"),
            ("a DEL", "tok\u{7f}more"),
        ] {
            let err = direct_bearer(&bundle_of(token))
                .expect_err(&format!("{what} cannot ride in a header"));
            assert_eq!(err.code(), ErrorCode::Unsupported, "code, for {what}");
            assert!(
                !err.to_string().contains(token),
                "the diagnostic names the credential, never its value, for {what}",
            );
            assert_survives_redaction(&err.to_string(), what);
        }

        // Accepted unchanged. A bearer token's alphabet is `b64token`, so these
        // are the shapes an IDP actually mints.
        for (what, token) in [
            ("an opaque token", "AbC0-9._~+/=="),
            (
                "a JWT",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.s1gn-4tur3_x",
            ),
            // The row the comment above turns on, so that claim is measured
            // rather than asserted in prose. `HeaderValue` admits the obs-text
            // range, so this is ACCEPTED; a reader going by `MetadataValue`'s
            // "visible ASCII" description predicts a refusal, and the
            // disagreement is settled here rather than in a comment.
            ("a non-ASCII character", "tok\u{e9}"),
        ] {
            assert_eq!(bearer_of(&bundle_of(token)), token, "unchanged, for {what}");
        }

        // Accepted, with the surrounding whitespace removed. The effective
        // bundle must carry the TRIMMED token: asserting only that these are not
        // refused would pass while the untrimmed value went on to fail every RPC.
        for (what, token) in [
            (
                "a trailing newline, as a file-borne secret carries",
                "tok\n",
            ),
            ("a trailing CRLF", "tok\r\n"),
            ("leading and trailing spaces", "  tok\t"),
        ] {
            assert_eq!(bearer_of(&bundle_of(token)), "tok", "trimmed, for {what}");
        }

        // Whitespace and nothing else is no bearer rather than a refusal — and
        // the caller does not read it as a removal either, because naming
        // `oauth` is an offer.
        let only_space = bundle_of(" \n");
        assert!(
            direct_bearer(&only_space)
                .expect("whitespace is not malformed")
                .is_none(),
            "a token of only whitespace offers no bearer",
        );
        assert!(
            !offers_no_credential(&only_space),
            "and it is still an offer, so the caller refuses rather than removing",
        );
    }

    /// A non-UTF-8 access token is refused rather than silently dropped.
    /// Reporting "no credential supplied" for a credential that was supplied and
    /// could not be read is the absorbing behaviour this mode exists not to have.
    ///
    /// `Unsupported`, like every other "this credential cannot be used here"
    /// answer on this path: the lifecycle reads an argument error as a caller
    /// contract failure and the stack builder is fatal on it, so a malformed
    /// credential in one configured connection would stop the whole host.
    #[test]
    fn a_malformed_access_token_is_reported_rather_than_dropped() {
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "oauth".into(),
            SecretValue::OAuthToken {
                token: SecretBytes(vec![0xff, 0xfe]),
                refresh: None,
                expires_at: None,
            },
        );
        let err = direct_bearer(&bundle).expect_err("invalid UTF-8 is not a usable bearer");
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }
}
