// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OIDC discovery state + bearer interceptor for the Omniverse Storage Service gRPC client.
//!
//! Adapted from `ovstorage-plugin-broker/src/auth.rs`. The Omniverse Storage Service
//! discovery surface is the HTTP root that serves services discovery
//! (`/api/v2/services`, falling back to `/api/v1/services`) and
//! `/api/v1/auth-config`; the rest of the OIDC dance is identical to the
//! broker pattern.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use ovstorage_plugin::{
    AuthEvent, AuthEventStream, BackendId, CancellationToken, Connection, ConnectionId, Error,
    ErrorCode, InteractiveAuthCapability, Result, SecretValue,
};
use parking_lot::RwLock as SyncRwLock;
use serde::Deserialize;
use tokio::sync::{Notify, RwLock};
use tonic::metadata::MetadataValue;
use tonic::service::Interceptor;
use tonic::{Request, Status};
use tracing::Instrument;

use crate::setup::CallDeadline;

/// Refresh proactively when less than this much lifetime remains; absorbs
/// client/IDP clock skew.
pub const REFRESH_SKEW: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthConfig {
    pub openid_configuration: String,
    #[serde(default)]
    pub clients: std::collections::BTreeMap<String, AuthClientConfig>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthClientConfig {
    pub client_id: String,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct OidcConfig {
    pub issuer: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

impl OidcConfig {
    /// The OAuth endpoints for `client`, each copied from its own field of
    /// this document. Which one a flow starts at is the flow's choice
    /// ([`ovstorage::OAuthFlow::validate`]), not this plugin's.
    pub fn oauth_endpoints(&self, client: AuthClientConfig) -> Result<ovstorage::OAuthEndpoints> {
        ovstorage::OAuthEndpoints::from_urls(
            "omniverse-storage-service",
            &self.token_endpoint,
            self.authorization_endpoint.as_deref(),
            self.device_authorization_endpoint.as_deref(),
            client.client_id,
            client.scope,
        )
    }
}

/// What a bearer is known to have been issued to, for sharing what it
/// authorized: two bearers with equal identities were installed for one
/// principal, from credentials of one origin, as far as [`DiscoveryState`] can
/// prove. Only equality is meaningful: a bearer minted from an earlier
/// credential can carry an earlier origin than the bearer it replaces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BearerIdentity {
    /// The principal epoch (see [`DiscoveryState::bearer_with_principal`]).
    pub principal: u64,
    /// The origin of the bearer: a bearer that arrived in a credential bundle
    /// takes a fresh origin, and a bearer a grant minted takes the origin of
    /// the refresh token or client pair it was minted from.
    pub supplied: u64,
}

/// Where a bearer being installed came from, which decides its
/// [`BearerIdentity::supplied`] origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BearerSource {
    /// It arrived in a credential bundle, from whoever it was issued to. A
    /// bearer that differs from the live one takes a fresh origin, its
    /// refresh token takes the same origin, and a client pair that differs
    /// from the cached one takes an origin of its own.
    Supplied,
    /// A grant minted it from a credential with this origin
    /// ([`DiscoveryState::grant_origin_for_refresh`],
    /// [`DiscoveryState::grant_origin_for_pair`]). The bearer and anything the
    /// grant returned with it take that origin.
    Minted(u64),
    /// A grant minted it from the client pair installed with it, which arrived
    /// in a credential bundle. The bearer and the pair share one origin: the
    /// cached pair's when the pair is exactly the cached one, else a fresh
    /// origin. Without a pair it is installed as [`Self::Supplied`].
    PairGrant,
    /// Nothing is known of its source; the live bearer's origin is kept.
    Unattributed,
}

#[derive(Clone)]
pub struct DiscoveryState {
    inner: Arc<DiscoveryStateInner>,
}

struct DiscoveryStateInner {
    generation: AtomicU64,
    /// Bumped ONLY by identity-changing writes — [`DiscoveryState::replace_tokens`]
    /// (interactive sign-in), explicit credential replacements, the restore
    /// paths (candidate rollback), and [`DiscoveryState::set_client_credentials`] —
    /// NOT by same-identity `install_tokens` merges (routine refresh grants).
    /// The interactive flow's supersession guard keys on this, so a background
    /// refresh of the SAME identity completing during a minutes-long sign-in
    /// does not make the guard misfire and drop the sign-in tokens.
    identity_gen: AtomicU64,
    /// Moves whenever the principal behind the next bearer may differ from the
    /// last one's: on every identity-changing write, and on an install that
    /// caches a different `client_id`. Unlike `identity_gen` it fences nothing;
    /// it only labels bearers (see `bearer_principal`).
    principal_epoch: AtomicU64,
    /// The `principal_epoch` the bearer in `access_token` was installed under.
    /// Written only while the `access_token` write guard is held, so a reader
    /// holding its read guard sees the pair one install left behind.
    bearer_principal: AtomicU64,
    /// The source of fresh credential origins. A credential that arrives in a
    /// bundle names whatever principal it was issued to, which this state
    /// cannot read, so each one takes an origin no earlier credential has:
    /// nothing authorized for a bearer of one origin is shared with a bearer
    /// of another.
    supplied_epoch: AtomicU64,
    /// The origin of the bearer in `access_token`, written with
    /// `bearer_principal`.
    bearer_supplied: AtomicU64,
    /// The origin of the refresh token in `refresh_token`. A grant redeeming
    /// it mints a bearer of this origin.
    refresh_supplied: AtomicU64,
    /// The origin of the pair in `client_credentials`. A grant from it mints a
    /// bearer of this origin.
    pair_supplied: AtomicU64,
    /// The credential cells are `parking_lot::RwLock`, not `tokio::sync::RwLock`:
    /// the publication lock is a `std::sync::Mutex` and is acquired BEFORE them
    /// (see the crate's credential lock order), which an async guard would make
    /// impossible — a `std::sync::MutexGuard` held across a `.write().await`
    /// makes the enclosing future `!Send`, and `ConnectionAuthDriver` is a boxed
    /// `Send` future. No credential guard is held across an `.await`.
    access_token: SyncRwLock<Option<String>>,
    refresh_token: SyncRwLock<Option<String>>,
    expires_at: SyncRwLock<Option<SystemTime>>,
    auth_config: RwLock<Option<AuthConfig>>,
    oidc_config: RwLock<Option<OidcConfig>>,
    /// Serializes identity generation observations with identity-changing writes.
    identity_fence: std::sync::Mutex<()>,
    /// A [`fingerprint`](ovstorage_plugin::oauth_binding::fingerprint) of the
    /// refresh token the connection is serving on,
    /// reassigned by every write that leaves the refresh slot assigned — a
    /// same-identity rotation included, not only an identity change. Written
    /// while the refresh slot's own write guard is held, so it cannot name a
    /// token the live cell does not hold.
    published_credential: std::sync::Mutex<Option<String>>,
    /// Serializes a durable credential write against an identity-changing
    /// install. See the crate's credential lock order.
    publication: std::sync::Mutex<()>,
    client_name: String,
    /// Cached `(client_id, client_secret)` for the `client_credentials`
    /// grant. Populated by the factory when a connection is instantiated
    /// with `client_id`/`client_secret` credentials so the background
    /// refresh loop can re-drive the grant without prompting the user.
    /// `None` when the connection is using the interactive refresh-token
    /// grant or is anonymous.
    client_credentials: SyncRwLock<Option<(String, String)>>,
    /// Woken after every write that bumps `generation`. Lets
    /// `wait_for_token` block the dynamic-roots watcher until the OIDC flow
    /// completes, and `generation_changed` wake an open watch to move to the
    /// new bearer — without busy-polling.
    token_arrived: Notify,
}

/// The identity fence is a mutex that every identity-changing
/// write holds across its generation bump. See the crate's credential lock
/// order for what may run inside it.
impl ovstorage_plugin::oauth_secret_store::IdentityEpoch for DiscoveryState {
    fn with_identity_fence(
        &self,
        f: &mut dyn FnMut(
            ovstorage_plugin::oauth_secret_store::EpochView<'_>,
        ) -> ovstorage_plugin::oauth_secret_store::LeaseVerdict,
    ) -> ovstorage_plugin::oauth_secret_store::LeaseVerdict {
        let _fence = self.identity_fence();
        let published = self
            .inner
            .published_credential
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(ovstorage_plugin::oauth_secret_store::EpochView {
            generation: self.inner.identity_gen.load(Ordering::SeqCst),
            published_credential: published.as_deref(),
        })
    }
}

impl DiscoveryState {
    /// Build the shared token cell. Background refresh is owned by the generic
    /// `ConnectionSet` (RFC-0066), not this state — the state only holds
    /// the tokens the transport interceptor reads and the driver's grants
    /// install into.
    pub fn new(client_name: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(DiscoveryStateInner {
                generation: AtomicU64::new(0),
                identity_gen: AtomicU64::new(0),
                principal_epoch: AtomicU64::new(0),
                bearer_principal: AtomicU64::new(0),
                supplied_epoch: AtomicU64::new(0),
                bearer_supplied: AtomicU64::new(0),
                refresh_supplied: AtomicU64::new(0),
                pair_supplied: AtomicU64::new(0),
                access_token: SyncRwLock::new(None),
                refresh_token: SyncRwLock::new(None),
                expires_at: SyncRwLock::new(None),
                auth_config: RwLock::new(None),
                oidc_config: RwLock::new(None),
                identity_fence: std::sync::Mutex::new(()),
                published_credential: std::sync::Mutex::new(None),
                publication: std::sync::Mutex::new(()),
                client_name: client_name.into(),
                client_credentials: SyncRwLock::new(None),
                token_arrived: Notify::new(),
            }),
        }
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }

    /// Resolve with the current generation once it differs from `seen`.
    ///
    /// Every install of a bearer bumps the generation, so a caller holding the
    /// generation it last acted on learns of each install, including one that
    /// landed before this call. Cancel-safe: dropping the future loses nothing,
    /// because the comparison is made against the generation itself.
    pub async fn generation_changed(&self, seen: u64) -> u64 {
        loop {
            let notified = self.inner.token_arrived.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let current = self.generation();
            if current != seen {
                return current;
            }
            notified.await;
        }
    }

    /// Generation of identity-changing writes only (see `identity_gen`).
    pub fn identity_generation(&self) -> u64 {
        self.inner.identity_gen.load(Ordering::SeqCst)
    }

    /// The live bearer and the principal epoch it was installed under, as one
    /// pair. Two bearers with the same epoch were installed for the same
    /// principal as far as this state can tell: no identity-changing write and
    /// no change of cached `client_id` came between them. A bearer the host
    /// supplies directly carries no principal this state can read, so two such
    /// bearers share an epoch whoever they were issued to;
    /// [`Self::bearer_with_identity`] tells them apart.
    pub fn bearer_with_principal(&self) -> (Option<String>, u64) {
        let access = self.inner.access_token.read();
        (
            access.clone(),
            self.inner.bearer_principal.load(Ordering::SeqCst),
        )
    }

    /// An HMAC-SHA256 under `key` of the live bearer, or `None` when there is
    /// none. The token is read in place under the cell's read guard and never
    /// cloned, so this leaves no uncleared copy of it in freed heap (unlike
    /// [`Self::bearer_with_principal`], whose owned `String` is freed as is).
    pub(crate) fn bearer_digest(&self, key: &ring::hmac::Key) -> Option<[u8; 32]> {
        let access = self.inner.access_token.read();
        access.as_deref().map(|token| {
            let tag = ring::hmac::sign(key, token.as_bytes());
            let mut digest = [0; 32];
            digest.copy_from_slice(tag.as_ref());
            digest
        })
    }

    /// The live bearer and the [`BearerIdentity`] it was installed under, as
    /// one pair.
    pub fn bearer_with_identity(&self) -> (Option<String>, BearerIdentity) {
        let access = self.inner.access_token.read();
        (
            access.clone(),
            BearerIdentity {
                principal: self.inner.bearer_principal.load(Ordering::SeqCst),
                supplied: self.inner.bearer_supplied.load(Ordering::SeqCst),
            },
        )
    }

    /// Label the bearer just written with the current principal epoch. Its
    /// origin is the caller's to set. The caller holds the `access_token`
    /// write guard.
    fn label_bearer(&self) {
        self.inner.bearer_principal.store(
            self.inner.principal_epoch.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
    }

    /// An origin no credential has had.
    fn fresh_origin(&self) -> u64 {
        self.inner
            .supplied_epoch
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1)
    }

    /// The origin a grant redeeming `refresh_token` mints its bearer under:
    /// the live refresh token's when it is that token, and a fresh one for any
    /// other, whose source this state did not see.
    pub(crate) fn grant_origin_for_refresh(&self, refresh_token: &str) -> u64 {
        let live = self.inner.refresh_token.read();
        if live.as_deref() == Some(refresh_token) {
            self.inner.refresh_supplied.load(Ordering::SeqCst)
        } else {
            self.fresh_origin()
        }
    }

    /// The origin a client-credentials grant from the pair `client_id`,
    /// `client_secret` mints its bearer under: the cached pair's when it is
    /// exactly that pair, and a fresh one for any other, a rotated secret
    /// included, as the install of that pair would give it.
    pub(crate) fn grant_origin_for_pair(&self, client_id: &str, client_secret: &str) -> u64 {
        let cached = self.inner.client_credentials.read();
        if cached
            .as_ref()
            .is_some_and(|(id, secret)| id == client_id && secret == client_secret)
        {
            self.inner.pair_supplied.load(Ordering::SeqCst)
        } else {
            self.fresh_origin()
        }
    }

    pub async fn access_token(&self) -> Option<String> {
        self.inner.access_token.read().clone()
    }

    pub async fn refresh_token(&self) -> Option<String> {
        self.inner.refresh_token.read().clone()
    }

    pub async fn access_token_expires_at(&self) -> Option<SystemTime> {
        *self.inner.expires_at.read()
    }

    pub async fn auth_config(&self) -> Option<AuthConfig> {
        self.inner.auth_config.read().await.clone()
    }

    pub async fn oidc_config(&self) -> Option<OidcConfig> {
        self.inner.oidc_config.read().await.clone()
    }

    pub fn client_name(&self) -> &str {
        &self.inner.client_name
    }

    /// Cache the `(client_id, client_secret)` pair so the background
    /// refresh loop can re-drive the `client_credentials` grant without
    /// re-fetching credentials from the host. Called by the factory when
    /// a connection is instantiated (or has its credentials updated) with
    /// `client_id`/`client_secret` fields.
    pub async fn set_client_credentials(&self, client_id: String, client_secret: String) {
        self.set_client_credentials_inner(client_id, client_secret, || {})
            .await;
    }

    /// [`Self::set_client_credentials`] with an observation seam.
    ///
    /// `after_identity_bump` runs inside the critical section, holding BOTH the
    /// publication lock and the `client_credentials` write guard. Both are
    /// synchronous and non-reentrant, so the callback may not take either:
    /// calling [`Self::publication_lock`] from it — directly, or through a
    /// durable write such as `ConnectionAuthDriver::persist_stored_credentials` — is a
    /// self-deadlock on this very thread. Keep it to a bounded, lock-free
    /// observation.
    async fn set_client_credentials_inner(
        &self,
        client_id: String,
        client_secret: String,
        after_identity_bump: impl FnOnce(),
    ) {
        // Publication lock FIRST, before any credential guard, per the crate's
        // credential lock order: this bumps the identity generation, so it is an
        // identity-changing install and must not interleave a durable write.
        // Taking it first is what keeps a secret-store round trip off the credential
        // cells; taking it here but after the pair — while `replace_tokens_inner`
        // takes it first — would close the lock graph into a cycle and deadlock
        // the connection's whole credential path.
        let _publishing = self.publishing();
        // Keep the pair locked through the identity bump. Otherwise an
        // interleaving fenced interactive commit can observe the old generation,
        // clear the newly written pair, and silently win with stale credentials.
        let mut client_credentials = self.inner.client_credentials.write();
        let fence = self.identity_fence();
        *client_credentials = Some((client_id, client_secret));
        let origin = self.fresh_origin();
        self.inner.pair_supplied.store(origin, Ordering::SeqCst);
        // An explicit credential update is an identity change: a slow
        // interactive flow dispatched before it must not clobber it.
        self.publish_live_credential(None);
        self.inner.identity_gen.fetch_add(1, Ordering::SeqCst);
        self.inner.principal_epoch.fetch_add(1, Ordering::SeqCst);
        drop(fence);
        // The production observer is a no-op; the regression test uses this
        // point to pin that the pair is still locked after the bump.
        after_identity_bump();
        drop(client_credentials);
    }

    /// Read the cached `(client_id, client_secret)` pair, if any. Returns
    /// `None` for connections using the interactive / refresh-token grant
    /// or for anonymous connections.
    pub async fn client_credentials(&self) -> Option<(String, String)> {
        self.inner.client_credentials.read().clone()
    }

    /// Whether a *non-interactive* grant is available right now — a stored
    /// refresh token or a cached `client_credentials` pair. The driver's
    /// (sync) `classify` uses this to route a gRPC `UNAUTHENTICATED`
    /// (→ [`ErrorCode::AuthRequired`]) to a silent refresh + retry-once (the
    /// data-path recovery) instead of a dead-end interactive prompt when a
    /// refresh would recover. Uses non-blocking `try_read`; a momentarily
    /// write-locked slot reports `false` (the op then surfaces and the caller
    /// re-drives) rather than blocking the data path.
    pub fn has_silent_grant(&self) -> bool {
        let has_refresh = self
            .inner
            .refresh_token
            .try_read()
            .map(|g| g.as_ref().is_some_and(|t| !t.is_empty()))
            .unwrap_or(false);
        let has_client_credentials = self
            .inner
            .client_credentials
            .try_read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        has_refresh || has_client_credentials
    }

    /// Whether a replayable `client_credentials` pair is cached right now. Like
    /// [`Self::has_silent_grant`], this uses non-blocking `try_read`; contention
    /// reports `false`.
    #[cfg(test)]
    pub(crate) fn has_cached_client_credentials(&self) -> bool {
        self.inner
            .client_credentials
            .try_read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Seed only the refresh token slot — used by the warm-continue path
    /// where the caller has a stored refresh_token but no access_token yet
    /// and is about to drive a refresh-token grant.
    ///
    /// Under the publication lock like every other install, though it takes a
    /// single credential guard and so could not close the graph on its own: the
    /// crate's rule is a property of the SITE, not of how many locks it happens
    /// to need today, and a seam exempted from it is where a later slot write
    /// gets added in the wrong order.
    pub async fn install_refresh_token(&self, refresh_token: String) {
        let _publishing = self.publishing();
        *self.inner.refresh_token.write() = Some(refresh_token);
    }

    pub async fn install_tokens(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
    ) {
        let expires_at = expires_in.map(|d| SystemTime::now() + d);
        // Publication lock FIRST, before every credential guard, per the crate's
        // credential lock order — see [`Self::publishing`].
        let _publishing = self.publishing();
        // Hold ALL credential write guards across the slot writes AND the
        // generation bump — in the same access→refresh→expires→client_credentials
        // order `replace_tokens_inner`/`install_tokens_if_identity_unchanged` use,
        // so no deadlock — so a concurrent identity-gen-guarded writer can never
        // observe a TORN set (slots written but `generation` not yet bumped)
        // (3539858147). On `None` refresh the slot is left unchanged (merge
        // semantics: the IdP legitimately omits an unchanged refresh token).
        let mut access = self.inner.access_token.write();
        let mut refresh = self.inner.refresh_token.write();
        let mut expires = self.inner.expires_at.write();
        let _client_credentials = self.inner.client_credentials.write();
        *access = Some(access_token);
        self.label_bearer();
        if let Some(rt) = refresh_token {
            *refresh = Some(rt);
            self.inner.refresh_supplied.store(
                self.inner.bearer_supplied.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
        }
        *expires = expires_at;
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        drop((_client_credentials, expires, refresh, access));
        self.inner.token_arrived.notify_waiters();
    }

    /// [`Self::install_tokens`] (merge semantics: `None` refresh preserves the
    /// existing token, the cached `client_credentials` is untouched, and
    /// `identity_gen` is NOT bumped), but committed ONLY if the identity
    /// generation still equals `expected_identity_gen`. The compare happens while
    /// holding every credential write lock, so the check-then-install is atomic
    /// with respect to concurrent writers (no TOCTOU window). Returns whether the
    /// install was committed.
    ///
    /// This is the driver's `activate` primitive: it lands a PROVEN bring-up /
    /// refresh / warm-continue bearer on the live cell, fenced so a concurrent
    /// interactive success or explicit credential update (each an identity change
    /// that bumped `identity_gen`) is never regressed to this now-stale bundle. A
    /// `false` return means the bundle was superseded — the newer identity wins.
    pub async fn install_tokens_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        expected_identity_gen: u64,
    ) -> bool {
        self.install_tokens_with_commit_if_identity_unchanged(
            access_token,
            refresh_token,
            expires_in,
            None,
            expected_identity_gen,
            || {},
        )
    }

    /// [`Self::install_tokens_if_identity_unchanged`], but ALSO caches the
    /// `(client_id, client_secret)` machine-to-machine pair on the live cell —
    /// atomically, under the SAME identity-gen guard, and WITHOUT bumping
    /// `identity_gen`. This is the driver's `activate` primitive for an M2M
    /// bring-up: the `client_credentials` grant ran on driver-PRIVATE staging, so
    /// the live cell never saw the pair; caching it here (rather than waiting for
    /// the first background `refresh`) makes [`Self::has_silent_grant`] report
    /// `true` IMMEDIATELY after bring-up, so the data-path recovery can
    /// re-drive the grant before the scheduler ever runs. A `false` return means
    /// a concurrent identity-changing write (interactive success / credential
    /// update) already won — the pair is NOT resurrected onto the live cell, and
    /// the newer identity stands.
    pub async fn install_tokens_and_client_credentials_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        client_id: String,
        client_secret: String,
        expected_identity_gen: u64,
    ) -> bool {
        self.install_tokens_with_commit_if_identity_unchanged(
            access_token,
            refresh_token,
            expires_in,
            Some((client_id, client_secret)),
            expected_identity_gen,
            || {},
        )
    }

    /// Merge tokens and an optional M2M pair, then commit ownership before
    /// releasing the publication and credential locks. The callback runs only
    /// when the identity fence accepts the install; it must not access the
    /// secret store or token cells.
    pub(crate) fn install_tokens_with_commit_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        m2m: Option<(String, String)>,
        expected_identity_gen: u64,
        commit_ownership: impl FnOnce(),
    ) -> bool {
        self.install_tokens_with_guarded_commit_if_identity_unchanged(
            access_token,
            refresh_token,
            expires_in,
            m2m,
            expected_identity_gen,
            None,
            false,
            BearerSource::Unattributed,
            commit_ownership,
            |publish| publish(),
        )
        .expect("an uncancelled token merge has no fallible step")
        .is_some()
    }

    /// [`Self::install_tokens_with_commit_if_identity_unchanged`] for a bearer
    /// a grant minted from a credential of origin `origin`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install_minted_tokens_with_commit_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        m2m: Option<(String, String)>,
        expected_identity_gen: u64,
        origin: u64,
        commit_ownership: impl FnOnce(),
    ) -> bool {
        self.install_tokens_with_guarded_commit_if_identity_unchanged(
            access_token,
            refresh_token,
            expires_in,
            m2m,
            expected_identity_gen,
            None,
            false,
            BearerSource::Minted(origin),
            commit_ownership,
            |publish| publish(),
        )
        .expect("an uncancelled token merge has no fallible step")
        .is_some()
    }

    /// Acquire publication, then let the set fence membership and credential
    /// generation before installing the bearer and ownership. Replacements
    /// advance the identity epoch and clear omitted grant slots; routine merges
    /// preserve them. `source` decides the origin the bearer, its refresh token
    /// and its client pair are installed under (see [`BearerSource`]). Token cells are
    /// acquired only inside the set's callback, in access, refresh, expiry and
    /// client-credentials order. Neither ownership nor token-cell code may
    /// re-enter the set. Cancellation or a refused fence changes nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install_tokens_with_guarded_commit_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        m2m: Option<(String, String)>,
        expected_identity_gen: u64,
        cancel: Option<&CancellationToken>,
        replacing: bool,
        source: BearerSource,
        commit_ownership: impl FnOnce(),
        commit: impl FnOnce(&mut dyn FnMut() -> Result<Option<u64>>) -> Result<Option<u64>>,
    ) -> Result<Option<u64>> {
        let expires_at = expires_in.map(|d| SystemTime::now() + d);
        let _publishing = self.publishing();
        let mut candidate = Some((access_token, refresh_token, m2m, commit_ownership));
        commit(&mut || {
            let mut access = self.inner.access_token.write();
            let mut refresh = self.inner.refresh_token.write();
            let mut expires = self.inner.expires_at.write();
            let mut client_credentials = self.inner.client_credentials.write();
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(Error::new(ErrorCode::Cancelled, "bearer update cancelled"));
            }
            let fence = self.identity_fence();
            if self.inner.identity_gen.load(Ordering::SeqCst) != expected_identity_gen {
                return Ok(None);
            }
            let (access_token, refresh_token, m2m, commit_ownership) = candidate
                .take()
                .expect("a supplied credential mutation runs only once");
            // Origins, decided against the cells as they stand before the write.
            let new_pair = m2m.as_ref().is_some_and(|(client_id, client_secret)| {
                replacing
                    || client_credentials
                        .as_ref()
                        .is_none_or(|(id, secret)| id != client_id || secret != client_secret)
            });
            let source = match source {
                BearerSource::PairGrant if m2m.is_none() => BearerSource::Supplied,
                source => source,
            };
            let bearer_origin = match source {
                BearerSource::Supplied if access.as_deref() != Some(access_token.as_str()) => {
                    self.fresh_origin()
                }
                BearerSource::Minted(origin) => origin,
                BearerSource::PairGrant if !new_pair => {
                    self.inner.pair_supplied.load(Ordering::SeqCst)
                }
                BearerSource::PairGrant => self.fresh_origin(),
                BearerSource::Supplied | BearerSource::Unattributed => {
                    self.inner.bearer_supplied.load(Ordering::SeqCst)
                }
            };
            if refresh_token.is_some() || replacing {
                self.inner
                    .refresh_supplied
                    .store(bearer_origin, Ordering::SeqCst);
            }
            if new_pair {
                let pair_origin = match source {
                    BearerSource::Minted(origin) => origin,
                    BearerSource::PairGrant => bearer_origin,
                    BearerSource::Supplied | BearerSource::Unattributed => self.fresh_origin(),
                };
                self.inner
                    .pair_supplied
                    .store(pair_origin, Ordering::SeqCst);
            }
            if replacing {
                // A supplied discovery bearer may name another account. Replace
                // every grant slot and retire snapshots and reconnect tokens
                // from the old identity under the same publication fence.
                *client_credentials = m2m;
                *refresh = refresh_token;
                self.inner.identity_gen.fetch_add(1, Ordering::SeqCst);
                self.inner.principal_epoch.fetch_add(1, Ordering::SeqCst);
            } else {
                if let Some((client_id, client_secret)) = m2m {
                    if client_credentials
                        .as_ref()
                        .is_none_or(|(cached_id, _)| *cached_id != client_id)
                    {
                        self.inner.principal_epoch.fetch_add(1, Ordering::SeqCst);
                    }
                    *client_credentials = Some((client_id, client_secret));
                }
                if let Some(rt) = refresh_token {
                    *refresh = Some(rt);
                }
            }
            *access = Some(access_token);
            self.label_bearer();
            self.inner
                .bearer_supplied
                .store(bearer_origin, Ordering::SeqCst);
            *expires = expires_at;
            self.publish_live_credential(refresh.as_deref());
            self.inner.generation.fetch_add(1, Ordering::SeqCst);
            let generation = self.inner.identity_gen.load(Ordering::SeqCst);
            commit_ownership();
            drop(fence);
            drop((client_credentials, expires, refresh, access));
            self.inner.token_arrived.notify_waiters();
            Ok(Some(generation))
        })
    }

    /// **Replace** the credential state for an interactively-authenticated
    /// identity (3537944901): unlike the merge-style [`Self::install_tokens`]
    /// (which preserves the old refresh token on `None` and never touches the
    /// cached `client_credentials`), this OVERWRITES the refresh slot — including
    /// CLEARING it when the response carried none — and CLEARS the cached
    /// `client_credentials` pair. Interactive sign-in establishes a new identity,
    /// so a later background `refresh` must not silently revert to the previous
    /// service (client-credentials) or user (stale refresh) identity. Reserve the
    /// merge semantics of `install_tokens` for refresh-grant responses (where the
    /// IdP legitimately omits an unchanged refresh token).
    pub async fn replace_tokens(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
    ) {
        let _ = self
            .replace_tokens_inner(access_token, refresh_token, expires_in, None, || true)
            .await;
    }

    /// [`Self::replace_tokens`], but committed ONLY if no identity-changing
    /// write landed since `expected_identity_gen` was observed — the compare
    /// happens while holding every credential write lock, so the
    /// check-then-install is atomic with respect to concurrent writers (no
    /// TOCTOU window). Returns the installed identity generation, if committed.
    pub async fn replace_tokens_if_identity_unchanged(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        expected_identity_gen: u64,
    ) -> Option<u64> {
        self.replace_tokens_inner(
            access_token,
            refresh_token,
            expires_in,
            Some(expected_identity_gen),
            || true,
        )
        .await
    }

    async fn replace_tokens_inner(
        &self,
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<Duration>,
        expected_identity_gen: Option<u64>,
        publication_fence: impl FnOnce() -> bool,
    ) -> Option<u64> {
        let expires_at = expires_in.map(|d| SystemTime::now() + d);
        // Publication lock FIRST, before every credential guard and before the
        // identity fence, per the crate's credential lock order: a durable write
        // and an identity-changing install must not interleave, the durable
        // write must not run under the identity fence itself, and a reader of
        // the credential cells must never end up queued behind an secret store
        // round trip.
        let _publishing = self.publishing();
        if !publication_fence() {
            return None;
        }
        // Hold ALL credential write locks for the compare + install (writers
        // acquire in this same order, so no deadlock and no interleaving).
        let mut access = self.inner.access_token.write();
        let mut refresh = self.inner.refresh_token.write();
        let mut expires = self.inner.expires_at.write();
        let mut client_credentials = self.inner.client_credentials.write();
        // Hold the identity fence across the generation compare and bump.
        let fence = self.identity_fence();
        if let Some(expected) = expected_identity_gen
            && self.inner.identity_gen.load(Ordering::SeqCst) != expected
        {
            return None;
        }
        let published_refresh = refresh_token.clone();
        *access = Some(access_token);
        *refresh = refresh_token;
        *expires = expires_at;
        // A replacement retains only the new identity's replayable credentials.
        *client_credentials = None;
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        self.publish_live_credential(published_refresh.as_deref());
        self.inner.identity_gen.fetch_add(1, Ordering::SeqCst);
        // The generation this write leaves behind, so the caller can hold a
        // lease on the identity it just established rather than on the one it
        // started at — which its own bump has already moved past.
        let generation = self.inner.identity_gen.load(Ordering::SeqCst);
        self.inner.principal_epoch.fetch_add(1, Ordering::SeqCst);
        self.label_bearer();
        self.inner.refresh_supplied.store(
            self.inner.bearer_supplied.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
        drop(fence);
        self.inner.token_arrived.notify_waiters();
        Some(generation)
    }

    /// Clear every live credential when a supplied update commits as anonymous.
    /// After acquiring publication, the set's commit callback checks liveness
    /// and credential generation, then holds its state lock through the clear
    /// and its matching state change. No token or identity lock precedes it.
    /// The ownership callback runs under the same publication and identity
    /// fences as the clear; it must not access the secret store or token cells.
    pub(crate) fn clear_tokens_if_identity_unchanged(
        &self,
        expected_identity_gen: u64,
        cancel: Option<&CancellationToken>,
        mut commit_ownership: impl FnMut(),
        commit: impl FnOnce(&mut dyn FnMut() -> Result<Option<u64>>) -> Result<Option<u64>>,
    ) -> Result<Option<u64>> {
        let _publishing = self.publishing();
        commit(&mut || {
            let mut access = self.inner.access_token.write();
            let mut refresh = self.inner.refresh_token.write();
            let mut expires = self.inner.expires_at.write();
            let mut client_credentials = self.inner.client_credentials.write();
            let fence = self.identity_fence();
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "anonymous update cancelled",
                ));
            }
            if self.inner.identity_gen.load(Ordering::SeqCst) != expected_identity_gen {
                return Ok(None);
            }
            *access = None;
            *refresh = None;
            *expires = None;
            *client_credentials = None;
            self.publish_live_credential(None);
            self.inner.generation.fetch_add(1, Ordering::SeqCst);
            let generation = self
                .inner
                .identity_gen
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            self.inner.principal_epoch.fetch_add(1, Ordering::SeqCst);
            self.label_bearer();
            commit_ownership();
            drop(fence);
            drop((client_credentials, expires, refresh, access));
            self.inner.token_arrived.notify_waiters();
            Ok(Some(generation))
        })
    }

    /// Block until an access token is present, for a cold-start path that must
    /// defer its first auth-required call until interactive sign-in completes.
    ///
    /// The dynamic-roots watcher is the only such caller. Services discovery is
    /// NOT one: `fetch_services_document` reads the token optionally and sends
    /// the request either way, so it never waits here.
    ///
    /// Nothing wakes this on a connection that will never hold a token, so a
    /// caller that can be in that position must not reach it — see
    /// `OmniverseStorageTransport::requires_bearer`.
    /// Uses the register-then-check pattern — `notify_waiters` doesn't
    /// store permits, so a naive `notified().await` after a None check
    /// would race with `install_tokens`.
    pub async fn wait_for_token(&self) {
        loop {
            let notified = self.inner.token_arrived.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // An EMPTY access token is not a usable bearer — it is the
            // warm-continue placeholder shape (`oauth_bundle("", refresh)`).
            // Treating it as token-ready would release a credential-gated
            // waiter (e.g. the one-shot root watcher) to probe with an empty
            // bearer, fail UNAUTHENTICATED, and exit permanently — leaving the
            // connection with no routes even after a later interactive
            // sign-in succeeds.
            if self
                .access_token()
                .await
                .is_some_and(|token| !token.is_empty())
            {
                return;
            }
            notified.await;
        }
    }

    /// This connection's publication lock. See the crate's credential lock
    /// order: held across a durable write and across an identity-changing
    /// install, and never across an `.await`.
    pub fn publication_lock(&self) -> &std::sync::Mutex<()> {
        &self.inner.publication
    }

    /// Record the refresh token the live cell now holds, so a later durable
    /// write can prove it carries THIS credential rather than a stale flow's.
    ///
    /// Called by every write that leaves the refresh slot assigned, while that
    /// slot's write guard is still held. Recording only at an identity change
    /// would leave the field naming the token live at the last sign-in: a
    /// background refresh rotates through the merge primitive, so the next
    /// persist would offer the successor, fail the compare, and strand the
    /// keyring on a predecessor the grant has already consumed.
    fn publish_live_credential(&self, refresh: Option<&str>) {
        *self
            .inner
            .published_credential
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            refresh.map(ovstorage_plugin::oauth_secret_store::fingerprint);
    }

    /// Enter the publication critical section — the FIRST lock every write to
    /// the live credential cell takes, ahead of every credential guard and the
    /// identity fence, per the crate's credential lock order.
    ///
    /// Every install site calls this, including same-identity merges. Durable
    /// persistence holds the same lock while checking the captured identity
    /// generation and writing, so an identity replacement cannot land between
    /// that check and the store write. Routing every install through this method
    /// keeps the lock order consistent.
    ///
    /// The guard must be taken BEFORE any credential guard, never after: these
    /// are synchronous, non-reentrant locks, so a single site taking a
    /// credential guard first closes the graph into a cycle and permanently
    /// deadlocks the connection's credential path. Nothing called while it is
    /// held may take it again, for the same reason.
    fn publishing(&self) -> std::sync::MutexGuard<'_, ()> {
        self.inner
            .publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn identity_fence(&self) -> std::sync::MutexGuard<'_, ()> {
        self.inner
            .identity_fence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub async fn install_auth_config(&self, config: AuthConfig) {
        *self.inner.auth_config.write().await = Some(config);
    }

    pub async fn install_oidc_config(&self, config: OidcConfig) {
        *self.inner.oidc_config.write().await = Some(config);
    }

    pub async fn token_needs_refresh(&self) -> bool {
        let token = self.inner.access_token.read();
        let expires_at = self.inner.expires_at.read();
        let needs = match (token.as_ref(), *expires_at) {
            (None, _) => true,
            // An empty access token is not a usable bearer — this is the
            // warm-continue shape (`oauth_bundle("", Some(refresh), None)`),
            // where a stored refresh token seeds the state but no access token
            // has been minted yet. Treat it as needing refresh so
            // `seed_connection_auth` drives the refresh-token grant rather than
            // reporting `Authenticated` with an empty `Bearer` that fails every
            // RPC with UNAUTHENTICATED.
            (Some(t), _) if t.is_empty() => true,
            (Some(_), None) => false,
            (Some(_), Some(at)) => SystemTime::now() + REFRESH_SKEW >= at,
        };
        if needs {
            tracing::debug!(
                target: "ovstorage.omniverse_storage_service.auth",
                plugin = "omniverse-storage-service",
                cache.hit = false,
                cache.kind = "oauth_token",
                "omniverse-storage-service: token cache miss — refresh required",
            );
        } else {
            tracing::debug!(
                target: "ovstorage.omniverse_storage_service.auth",
                plugin = "omniverse-storage-service",
                cache.hit = true,
                cache.kind = "oauth_token",
                "omniverse-storage-service: token cache hit",
            );
        }
        needs
    }
}

#[derive(Clone)]
pub struct AuthorizationInterceptor {
    state: DiscoveryState,
}

impl AuthorizationInterceptor {
    pub fn new(state: DiscoveryState) -> Self {
        Self { state }
    }
}

/// The `authorization` header value carrying `token`, and the token as it will
/// actually be sent.
///
/// `None` means `token` cannot ride in an HTTP header at all. The predicate is
/// `HeaderValue`'s own and it is narrower than "ASCII": a field value may carry
/// horizontal tab, `0x20..=0x7e`, and the obs-text range `0x80..=0xff`, so what
/// it refuses is the CONTROL characters — notably CR and LF, which is what a
/// token read out of a file arrives with. Non-ASCII bytes are accepted here, and
/// naming them as the refused case is a claim this function does not make.
///
/// **Leading and trailing ASCII whitespace is dropped, and that is a repair
/// rather than a liberty.** RFC 6750 spells a bearer token as `b64token`, whose
/// alphabet admits no whitespace, so trimming can destroy no legal token; the
/// commonest way to acquire some is a secret read out of a file or a Kubernetes
/// secret, which arrives with a trailing newline; and HTTP strips the leading
/// and trailing whitespace a header value could legally carry anyway, so this
/// only extends that to the spellings a header value cannot carry.
///
/// **Both callers must agree, which is why there is one function.**
/// [`AuthorizationInterceptor`] puts the value on every RPC, and the driver
/// refuses a configured token this rejects, so a token accepted when it is
/// configured cannot fail *on header legality* when it is sent. That is the
/// only property claimed — a token can be legal here and still rejected further
/// down, since h2 caps the header list size and a very large JWT builds fine
/// and fails at the transport. Two predicates here would let a
/// token pass configuration and then fail every RPC — and on the direct path
/// that failure is fatal to host startup rather than to one connection.
///
/// Emptiness is deliberately NOT decided here: an empty token means "send no
/// header" to the interceptor and "no bearer offered" to the driver, and those
/// are different answers. Each caller checks the returned token itself.
pub fn bearer_header(token: &str) -> Option<(&str, MetadataValue<tonic::metadata::Ascii>)> {
    let trimmed = token.trim_matches(|c: char| c.is_ascii_whitespace());
    // Exact-size, rather than `format!`: the buffer holds a credential and a
    // reallocating build leaves a copy of it in freed heap.
    let mut header = String::with_capacity("Bearer ".len() + trimmed.len());
    header.push_str("Bearer ");
    header.push_str(trimmed);
    MetadataValue::try_from(header.as_str())
        .ok()
        .map(|value| (trimmed, value))
}

impl Interceptor for AuthorizationInterceptor {
    fn call(&mut self, mut request: Request<()>) -> std::result::Result<Request<()>, Status> {
        // Sync interceptor: try_read avoids blocking under refresh contention.
        //
        // A miss emits NO Authorization header, so the RPC comes back
        // UNAUTHENTICATED and `classify` — whose `has_silent_grant` also
        // `try_read`s — reports `NeedsInteractive` and prompts the user. That
        // makes the width of the contended write window a correctness property,
        // not a latency one: it must stay bounded by the in-memory swap in
        // `replace_tokens_inner`. It is bounded precisely because the
        // publication lock is taken BEFORE these guards (see the crate's
        // credential lock order), so an installer waiting on a keyring round
        // trip is not holding the access-token cell while it waits.
        let token = match self.state.inner.access_token.try_read() {
            Some(guard) => guard.clone(),
            None => None,
        };
        // An EMPTY access token is not a bearer, and emitting `Bearer ` for one
        // is worse than emitting nothing: it is a malformed credential the
        // server must reject, where an absent header is a well-formed
        // anonymous request the deployment may serve. Two ways to arrive at
        // one, and they are unrelated: the warm-continue placeholder shape
        // (`oauth_bundle("", Some(refresh))`, which `wait_for_token` also
        // refuses to treat as a token), and a credential REMOVAL, which clears
        // the cell by installing an empty string.
        if let Some(token) = token {
            match bearer_header(&token) {
                // Emptiness is read off the token as it would be SENT, so a cell
                // holding only whitespace is the empty case above rather than a
                // `Bearer` header with nothing after it.
                Some(("", _)) => {}
                Some((_, value)) => {
                    request.metadata_mut().insert("authorization", value);
                }
                // Reachable only from the discovery path, which takes its token
                // from the IDP's response. A configured token that cannot ride
                // in a header is refused by `driver::direct_bearer` when it is
                // accepted, so it never arrives here.
                None => {
                    return Err(Status::internal(
                        "omniverse-storage-service: access token contains characters \
                         invalid in an HTTP header",
                    ));
                }
            }
        }
        Ok(request)
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
}

pub async fn fetch_auth_config(
    client: &reqwest::Client,
    discovery_url: &str,
    deadline: CallDeadline,
) -> Result<AuthConfig> {
    let trimmed = discovery_url.trim_end_matches('/');
    let url = format!("{trimmed}/api/v1/auth-config");
    tracing::debug!(
        target: "ovstorage.omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        "omniverse-storage-service: fetching auth-config",
    );
    let response = crate::setup::send_idempotent("auth-config", deadline, || client.get(&url))
        .await?
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("omniverse-storage-service: auth-config fetch failed for {url}: {err}"),
            )
        })?;
    if response.status.as_u16() == 404 {
        return Err(Error::new(
            ErrorCode::NotConfigured,
            format!(
                "omniverse-storage-service: {url} returned 404 (server publishes no auth-config)"
            ),
        ));
    }
    if !response.status.is_success() {
        return Err(Error::new(
            ErrorCode::Transient,
            format!(
                "omniverse-storage-service: auth-config returned HTTP {} from {url}",
                response.status.as_u16()
            ),
        ));
    }
    let body = response.body.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("omniverse-storage-service: auth-config body read failed: {err}"),
        )
    })?;
    let parsed = serde_json::from_slice::<AuthConfig>(&body).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("omniverse-storage-service: auth-config JSON parse failed: {err}"),
        )
    })?;
    tracing::trace!(
        target: "ovstorage.omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        url = %url,
        auth_config = ?parsed,
        "omniverse-storage-service: /api/v1/auth-config response body",
    );
    Ok(parsed)
}

pub async fn fetch_oidc_config(
    client: &reqwest::Client,
    auth_config: &AuthConfig,
    deadline: CallDeadline,
) -> Result<OidcConfig> {
    let url = auth_config
        .openid_configuration
        .trim_end_matches('/')
        .to_string();
    tracing::debug!(
        target: "ovstorage.omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        "omniverse-storage-service: fetching OIDC discovery",
    );
    let response = crate::setup::send_idempotent("OIDC discovery", deadline, || client.get(&url))
        .await?
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("omniverse-storage-service: OIDC discovery fetch failed for {url}: {err}"),
            )
        })?;
    let response = if response.status.is_success() {
        response
    } else {
        let alt = format!("{url}/.well-known/openid-configuration");
        crate::setup::send_idempotent("OIDC discovery", deadline, || client.get(&alt))
            .await?
            .map_err(|err| {
                Error::new(
                    ErrorCode::Transient,
                    format!(
                        "omniverse-storage-service: OIDC discovery fetch failed for {alt}: {err}"
                    ),
                )
            })?
    };
    if !response.status.is_success() {
        return Err(Error::new(
            ErrorCode::NotConfigured,
            format!(
                "omniverse-storage-service: OIDC discovery returned HTTP {} from {url}",
                response.status.as_u16()
            ),
        ));
    }
    let body = response.body.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("omniverse-storage-service: OIDC discovery body read failed: {err}"),
        )
    })?;
    serde_json::from_slice::<OidcConfig>(&body).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("omniverse-storage-service: OIDC discovery JSON parse failed: {err}"),
        )
    })
}

pub async fn drive_refresh_token_grant(
    client: &reqwest::Client,
    state: &DiscoveryState,
) -> Result<u64> {
    let span = tracing::debug_span!(
        "omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        outcome = tracing::field::Empty,
    );
    async move {
        tracing::debug!(
            target: "ovstorage.omniverse_storage_service.auth",
            plugin = "omniverse-storage-service",
            "omniverse-storage-service: refresh token grant triggered",
        );
        let result = drive_refresh_token_grant_inner(client, state).await;
        match &result {
            Ok(_) => {
                tracing::span::Span::current().record("outcome", "ok");
                tracing::info!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    "omniverse-storage-service: token refreshed",
                );
            }
            Err(err) => {
                tracing::span::Span::current().record("outcome", "err");
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    error.code = ?err.code(),
                    "omniverse-storage-service: refresh token grant failed",
                );
            }
        }
        result
    }
    .instrument(span)
    .await
}

async fn drive_refresh_token_grant_inner(
    client: &reqwest::Client,
    state: &DiscoveryState,
) -> Result<u64> {
    let oidc = state.oidc_config().await.ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            "omniverse-storage-service: refresh requested but OIDC config not loaded",
        )
    })?;
    let auth_config = state.auth_config().await.ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            "omniverse-storage-service: refresh requested but auth-config not loaded",
        )
    })?;
    let refresh_token = state.refresh_token().await.ok_or_else(|| {
        Error::new(
            ErrorCode::AuthRequired,
            "omniverse-storage-service: refresh requested but no refresh_token is stored",
        )
    })?;
    let client_id = auth_config
        .clients
        .get(state.client_name())
        .map(|c| c.client_id.clone())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotConfigured,
                format!(
                    "omniverse-storage-service: auth-config has no client named '{}'",
                    state.client_name()
                ),
            )
        })?;
    let mut form = vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", refresh_token),
        ("client_id", client_id),
    ];
    if let Some(scope) = auth_config
        .clients
        .get(state.client_name())
        .and_then(|c| c.scope.clone())
    {
        form.push(("scope", scope));
    }
    let response = client
        .post(&oidc.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("omniverse-storage-service: token endpoint POST failed: {err}"),
            )
        })?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response.bytes().await.unwrap_or_default();
        let body_str = String::from_utf8_lossy(&body);
        let code = if status.as_u16() == 401
            || (status.as_u16() == 400 && body_str.contains("invalid_grant"))
        {
            ErrorCode::AuthExpired
        } else {
            ErrorCode::Transient
        };
        return Err(Error::new(
            code,
            format!(
                "omniverse-storage-service: token endpoint returned HTTP {}: {}",
                status.as_u16(),
                ovstorage_plugin::provider_error::oauth_error_detail(&body)
            ),
        ));
    }
    let body = response.bytes().await.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("omniverse-storage-service: token endpoint body read failed: {err}"),
        )
    })?;
    let token_response: TokenResponse = serde_json::from_slice(&body).map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("omniverse-storage-service: token endpoint response JSON parse failed: {err}"),
        )
    })?;
    state
        .install_tokens(
            token_response.access_token,
            token_response.refresh_token,
            token_response.expires_in.map(Duration::from_secs),
        )
        .await;
    Ok(state.generation())
}

/// Drive an OAuth2 `client_credentials` grant against the IDP's token
/// endpoint. Used for machine-to-machine identities that authenticate
/// with a `(client_id, client_secret)` pair instead of an interactive
/// user sign-in. On success the response's access token is installed on
/// `state` via `install_tokens`; a refresh token is rarely issued for
/// this grant type (and is not required since the grant can be
/// re-driven from the cached credentials).
pub async fn drive_client_credentials_grant(
    client: &reqwest::Client,
    state: &DiscoveryState,
    client_id: &str,
    client_secret: &str,
) -> Result<u64> {
    let span = tracing::debug_span!(
        "omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        grant = "client_credentials",
        outcome = tracing::field::Empty,
    );
    async move {
        tracing::debug!(
            target: "ovstorage.omniverse_storage_service.auth",
            plugin = "omniverse-storage-service",
            "omniverse-storage-service: client_credentials grant triggered",
        );
        let result =
            drive_client_credentials_grant_inner(client, state, client_id, client_secret).await;
        match &result {
            Ok(_) => {
                tracing::span::Span::current().record("outcome", "ok");
                tracing::info!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    "omniverse-storage-service: client_credentials grant succeeded",
                );
            }
            Err(err) => {
                tracing::span::Span::current().record("outcome", "err");
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.auth",
                    plugin = "omniverse-storage-service",
                    error.code = ?err.code(),
                    "omniverse-storage-service: client_credentials grant failed",
                );
            }
        }
        result
    }
    .instrument(span)
    .await
}

async fn drive_client_credentials_grant_inner(
    client: &reqwest::Client,
    state: &DiscoveryState,
    client_id: &str,
    client_secret: &str,
) -> Result<u64> {
    let oidc = state.oidc_config().await.ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            "omniverse-storage-service: client_credentials grant requested but OIDC config not loaded",
        )
    })?;
    // auth-config is optional for this grant — the caller supplies the
    // client_id/client_secret directly — but if it's loaded and has a
    // scope for the configured client, honour it. This mirrors the
    // refresh-token grant's scope handling so server-side enforcement
    // sees the same scope on both grants.
    let scope = state
        .auth_config()
        .await
        .and_then(|cfg| cfg.clients.get(state.client_name()).cloned())
        .and_then(|client| client.scope);
    let mut form = vec![
        ("grant_type", "client_credentials".to_string()),
        ("client_id", client_id.to_string()),
        ("client_secret", client_secret.to_string()),
    ];
    if let Some(scope) = scope {
        form.push(("scope", scope));
    }
    let response = client
        .post(&oidc.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("omniverse-storage-service: token endpoint POST failed: {err}"),
            )
        })?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response.bytes().await.unwrap_or_default();
        let body_str = String::from_utf8_lossy(&body);
        let code = if status.as_u16() == 401
            || (status.as_u16() == 400 && body_str.contains("invalid_client"))
        {
            ErrorCode::AuthExpired
        } else {
            ErrorCode::Transient
        };
        return Err(Error::new(
            code,
            format!(
                "omniverse-storage-service: token endpoint returned HTTP {}: {}",
                status.as_u16(),
                ovstorage_plugin::provider_error::oauth_error_detail(&body)
            ),
        ));
    }
    let body = response.bytes().await.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("omniverse-storage-service: token endpoint body read failed: {err}"),
        )
    })?;
    let token_response: TokenResponse = serde_json::from_slice(&body).map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("omniverse-storage-service: token endpoint response JSON parse failed: {err}"),
        )
    })?;
    state
        .install_tokens(
            token_response.access_token,
            token_response.refresh_token,
            token_response.expires_in.map(Duration::from_secs),
        )
        .await;
    Ok(state.generation())
}

/// Drive an interactive OIDC login (PKCE on `Browser`, RFC 8628 device flow
/// on `Headless`) using the shared `ovstorage::OAuthFlow` infra. The
/// `AuthEvent` stream is bridged from async (BoxStream) to the sync iterator
/// the SPI expects via a dedicated thread + per-bridge tokio runtime — both
/// flows park waiting on a user action, so collecting first would deadlock
/// the prompt.
/// Persist the interactively-minted pair before forwarding terminal success.
/// An absent or empty refresh token clears the stored pair. The callback receives
/// the access expiry and the identity generation established by this flow's
/// commit, so the writer can fence persistence with a current lease.
/// A persistence failure is reported; the in-memory tokens remain usable and
/// the connection lifecycle retries persistence.
pub type PersistRefresh =
    Arc<dyn Fn(&str, Option<String>, Option<SystemTime>, u64) -> Result<()> + Send + Sync>;

pub async fn drive_interactive_login(
    state: &DiscoveryState,
    connection: Connection,
    capability: InteractiveAuthCapability,
    persist: PersistRefresh,
    liveness: Option<CancellationToken>,
) -> Result<AuthEventStream> {
    drive_interactive_login_with_fence(
        state,
        connection,
        capability,
        persist,
        liveness,
        Arc::new(|| true),
    )
    .await
}

/// The supplied fence runs under publication before any interactive token is
/// installed. It must not acquire token cells or re-enter publication.
pub(crate) async fn drive_interactive_login_with_fence(
    state: &DiscoveryState,
    connection: Connection,
    capability: InteractiveAuthCapability,
    persist: PersistRefresh,
    liveness: Option<CancellationToken>,
    publication_fence: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<AuthEventStream> {
    let span = tracing::info_span!(
        "omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        outcome = tracing::field::Empty,
    );
    let _guard = span.enter();

    if matches!(capability, InteractiveAuthCapability::None) {
        return Err(Error::new(
            ErrorCode::AuthRequired,
            "omniverse-storage-service: host declared no interactive auth capability",
        ));
    }
    let auth_config = state.auth_config().await.ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            "omniverse-storage-service: interactive login requested but auth-config not loaded",
        )
    })?;
    let oidc = state.oidc_config().await.ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            "omniverse-storage-service: interactive login requested but OIDC discovery not loaded",
        )
    })?;
    let client = auth_config
        .clients
        .get(state.client_name())
        .cloned()
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotConfigured,
                format!(
                    "omniverse-storage-service: auth-config has no client named '{}'",
                    state.client_name()
                ),
            )
        })?;
    let endpoints = oidc.oauth_endpoints(client)?;
    tracing::info!(
        target: "ovstorage.omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        "omniverse-storage-service: interactive OAuth flow started",
    );
    let connection_id: ConnectionId = connection.id.clone();
    let backend_id = BackendId(format!("omniverse-storage-service:{}", state.client_name()));
    let flow = match capability {
        InteractiveAuthCapability::Headless => {
            ovstorage::OAuthFlow::device(backend_id).with_connection(connection_id)
        }
        InteractiveAuthCapability::Browser => {
            // Path matches the omniverse-storage-service AAD app's registered redirect URI.
            let redirect_base = url::Url::parse("http://127.0.0.1/openid").map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("omniverse-storage-service: redirect base parse: {err}"),
                )
            })?;
            ovstorage::OAuthFlow::pkce(backend_id, redirect_base).with_connection(connection_id)
        }
        InteractiveAuthCapability::None => unreachable!("checked above"),
    };
    // The flow reads the endpoint it starts at from its own field; checking
    // here reports a document without that endpoint before the flow thread
    // starts.
    let flow = flow.with_endpoints(endpoints);
    flow.validate()?;
    tracing::info!(
        target: "ovstorage.omniverse_storage_service.auth",
        plugin = "omniverse-storage-service",
        "omniverse-storage-service: interactive OAuth flow dispatched to bridge thread",
    );
    // Clone the shared token cell into the flow thread so a successful sign-in
    // installs the freshly-minted access/refresh tokens into the *same*
    // `DiscoveryState` the transport's `AuthorizationInterceptor` reads. Without
    // this the `ConnectionSet` records the credentials on the connection but the
    // live transport keeps sending the pre-login (empty/stale) bearer, so the
    // very next RPC fails UNAUTHENTICATED.
    let install_state = state.clone();
    // Capture the IDENTITY generation at flow start. A slow / abandoned /
    // superseded interactive flow must NOT overwrite a newer identity-changing
    // credential update that landed on the shared cell while the user was
    // signing in (3537944750) — but a routine same-identity refresh grant
    // (`install_tokens` merge) completing mid-sign-in must NOT trip the guard
    // (3539557310): the freshly-minted sign-in tokens still win. The compare
    // itself happens inside `replace_tokens_inner`, under the credential write
    // locks. Its publication fence also rejects host replacements, which can
    // supersede the flow without changing the identity generation.
    let identity_gen_at_start = state.identity_generation();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("ovs-oms-auth".into())
        .spawn(move || {
            ovstorage_plugin::runtime_thread::mark_runtime_thread();
            use futures::StreamExt;
            let runtime = match ovstorage_plugin::runtime_thread::marked_multi_thread_runtime() {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = sender.send(Err(Error::new(
                        ErrorCode::Internal,
                        format!(
                            "omniverse-storage-service: failed to create OAuth flow runtime: {err}"
                        ),
                    )));
                    return;
                }
            };
            runtime.block_on(async move {
                match flow.run().await {
                    Ok(mut stream) => {
                        while let Some(event) = stream.next().await {
                            // On success, land the tokens on the transport cell
                            // AND persist the refresh token durably BEFORE
                            // forwarding the event, so the connection is usable
                            // and the secret is saved the instant `Succeeded` is
                            // observed (3537945622 — persist-before-Succeeded).
                            // A `Succeeded` whose install is NOT committed —
                            // superseded by a newer identity, or the connection
                            // was removed mid-flow — is downgraded to
                            // `Succeeded { credentials: None }` so the generic
                            // adapter's keep-creds branch transitions state
                            // WITHOUT swapping the entry bundle or persisting
                            // the losing tokens (3539558503): entry and keyring
                            // stay consistent with the winning update.
                            let event = match event {
                                Ok(AuthEvent::Succeeded {
                                    connection,
                                    credentials: Some(bundle),
                                }) => {
                                    let mut committed = false;
                                    // The generation this flow's OWN commit
                                    // established; the persist leases on that.
                                    #[allow(unused_assignments)]
                                    let mut committed_generation = 0u64;
                                    // Set when this flow's own commit succeeded but
                                    // another identity landed before its credential
                                    // could be published.
                                    let mut superseded_before_publish = false;
                                    let mut publication_refused = false;
                                    // Liveness fence (3539558624): the token is a
                                    // child of the ConnectionSet entry's lifecycle
                                    // token, cancelled by `remove_connection` — a
                                    // sign-in completing after removal must not
                                    // re-persist the secret removal just deleted.
                                    let live =
                                        liveness.as_ref().is_none_or(|token| !token.is_cancelled());
                                    if live
                                        && let Some(SecretValue::OAuthToken {
                                            token,
                                            refresh,
                                            expires_at,
                                        }) = bundle.fields.get("oauth")
                                        && let Ok(access) = std::str::from_utf8(&token.0)
                                        && !access.is_empty()
                                    {
                                        let refresh = refresh
                                            .as_ref()
                                            .and_then(|r| std::str::from_utf8(&r.0).ok())
                                            .map(str::to_owned);
                                        let expires_in = expires_at.and_then(|at| {
                                            at.duration_since(SystemTime::now()).ok()
                                        });
                                        // 944901: REPLACE (not merge) — interactive
                                        // auth establishes a new identity, clearing
                                        // any cached client-credentials grant and
                                        // overwriting the refresh slot, so a later
                                        // refresh cannot revert the identity.
                                        // 944750/3539557310: committed only if no
                                        // newer IDENTITY-changing update landed,
                                        // compared under the write locks.
                                        let outcome = install_state
                                            .replace_tokens_inner(
                                                access.to_owned(),
                                                refresh.clone(),
                                                expires_in,
                                                Some(identity_gen_at_start),
                                                || {
                                                    publication_refused = !publication_fence();
                                                    !publication_refused
                                                        && liveness.as_ref().is_none_or(|token| {
                                                            !token.is_cancelled()
                                                        })
                                                },
                                            )
                                            .await;
                                        committed = outcome.is_some();
                                        committed_generation = outcome.unwrap_or_default();
                                        if committed {
                                            // 945622: persist synchronously before
                                            // the terminal event is forwarded.
                                            // The in-memory tokens are already
                                            // installed and authoritative for
                                            // this process, so a keyring failure
                                            // is reported and the sign-in still
                                            // succeeds; the set-side persist
                                            // retries, and its failure is the one
                                            // that propagates.
                                            //
                                            // `committed` was true when this flow's
                                            // own commit ran; another may have
                                            // committed since. The persist carries
                                            // this flow's identity lease and answers
                                            // `AuthCancelled` when it has, which is
                                            // also the answer to whether this bundle
                                            // may still be published.
                                            match persist(
                                                access,
                                                refresh.clone(),
                                                *expires_at,
                                                committed_generation,
                                            ) {
                                                Ok(()) => {}
                                                Err(err)
                                                    if err.code() == ErrorCode::AuthCancelled =>
                                                {
                                                    superseded_before_publish = true;
                                                }
                                                Err(err) => {
                                                    tracing::warn!(
                                                        target: "ovstorage.omniverse_storage_service.auth",
                                                        plugin = "omniverse-storage-service",
                                                        error = %err.message(),
                                                        "interactive refresh-token persist failed; \
                                                         durable store not updated (memory \
                                                         authoritative)"
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    if publication_refused {
                                        Err(Error::new(
                                            ErrorCode::AuthCancelled,
                                            "interactive authentication was superseded by a host credential update",
                                        ))
                                    } else if committed && !superseded_before_publish {
                                        Ok(AuthEvent::Succeeded {
                                            connection,
                                            credentials: Some(bundle),
                                        })
                                    } else {
                                        tracing::info!(
                                            target: "ovstorage.omniverse_storage_service.auth",
                                            plugin = "omniverse-storage-service",
                                            "interactive sign-in not committed (superseded or \
                                             connection removed); forwarding Succeeded without \
                                             credentials",
                                        );
                                        Ok(AuthEvent::Succeeded {
                                            connection,
                                            credentials: None,
                                        })
                                    }
                                }
                                other => other,
                            };
                            if sender.send(event).is_err() {
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        let _ = sender.send(Err(err.into_error()));
                    }
                }
            });
        })
        .expect("failed to spawn thread");
    Ok(Box::new(receiver.into_iter()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::connection::credential_lock_order::{
        PublicationLockHolder, RequestPathObservation,
        assert_a_keyring_persist_leaves_the_request_path_intact,
        assert_install_racing_a_credential_update_cannot_deadlock,
    };

    #[tokio::test]
    async fn install_tokens_bumps_generation() {
        let state = DiscoveryState::new("default");
        assert_eq!(state.generation(), 0);
        state
            .install_tokens(
                "at1".into(),
                Some("rt1".into()),
                Some(Duration::from_secs(3600)),
            )
            .await;
        assert_eq!(state.generation(), 1);
        assert_eq!(state.access_token().await.as_deref(), Some("at1"));
        assert_eq!(state.refresh_token().await.as_deref(), Some("rt1"));
        // Refresh preserved when install_tokens doesn't supply one.
        state
            .install_tokens("at2".into(), None, Some(Duration::from_secs(3600)))
            .await;
        assert_eq!(state.generation(), 2);
        assert_eq!(state.refresh_token().await.as_deref(), Some("rt1"));
    }

    #[tokio::test]
    async fn interactive_install_checks_its_fence_before_mutating_tokens() {
        let state = DiscoveryState::new("default");
        state
            .set_client_credentials("client".into(), "secret".into())
            .await;
        state
            .install_tokens("host-access".into(), Some("refresh".into()), None)
            .await;
        let generation = state.generation();
        let identity = state.identity_generation();
        let result = state
            .replace_tokens_inner(
                "interactive-access".into(),
                None,
                Some(Duration::from_secs(3600)),
                Some(identity),
                || {
                    assert!(state.publication_lock().try_lock().is_err());
                    assert!(state.inner.access_token.try_write().is_some());
                    assert!(state.inner.refresh_token.try_write().is_some());
                    assert!(state.inner.expires_at.try_write().is_some());
                    assert!(state.inner.client_credentials.try_write().is_some());
                    false
                },
            )
            .await;
        assert!(result.is_none());
        assert_eq!(state.generation(), generation);
        assert_eq!(state.identity_generation(), identity);
        assert_eq!(state.access_token().await.as_deref(), Some("host-access"));
        assert_eq!(state.refresh_token().await.as_deref(), Some("refresh"));
        assert_eq!(state.access_token_expires_at().await, None);
        assert_eq!(
            state.client_credentials().await,
            Some(("client".into(), "secret".into()))
        );
    }

    #[tokio::test]
    async fn anonymous_commit_clears_all_credentials_under_the_identity_fence() {
        let state = DiscoveryState::new("default");
        let stale_identity = state.identity_generation();
        state
            .set_client_credentials("client".into(), "secret".into())
            .await;
        state
            .install_tokens(
                "access".into(),
                Some("refresh".into()),
                Some(Duration::from_secs(3600)),
            )
            .await;
        let mut committed = false;
        assert_eq!(
            state
                .clear_tokens_if_identity_unchanged(
                    stale_identity,
                    None,
                    || committed = true,
                    |clear| clear(),
                )
                .unwrap(),
            None
        );
        assert!(!committed);
        assert_eq!(state.access_token().await.as_deref(), Some("access"));
        assert!(state.has_silent_grant());

        let identity = state.identity_generation();
        let generation = state.generation();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            state
                .clear_tokens_if_identity_unchanged(
                    identity,
                    Some(&cancel),
                    || committed = true,
                    |clear| clear(),
                )
                .unwrap_err()
                .code(),
            ErrorCode::Cancelled
        );
        assert!(!committed);
        assert_eq!(state.access_token().await.as_deref(), Some("access"));
        assert_eq!(state.identity_generation(), identity);
        assert_eq!(
            state
                .clear_tokens_if_identity_unchanged(
                    identity,
                    None,
                    || committed = true,
                    |clear| clear(),
                )
                .unwrap(),
            Some(identity + 1)
        );
        assert!(committed);
        assert_eq!(state.generation(), generation + 1);
        assert_eq!(state.access_token().await, None);
        assert_eq!(state.refresh_token().await, None);
        assert_eq!(state.access_token_expires_at().await, None);
        assert_eq!(state.client_credentials().await, None);
        assert!(!state.has_silent_grant());
    }

    #[tokio::test]
    async fn anonymous_commit_nests_token_locks_inside_the_set_callback() {
        let state = DiscoveryState::new("default");
        state
            .install_tokens("access".into(), Some("refresh".into()), None)
            .await;
        let identity = state.identity_generation();
        let check_set_callback_locks = || {
            assert!(
                state.publication_lock().try_lock().is_err(),
                "publication precedes the set callback and spans its commit"
            );
            assert!(state.inner.access_token.try_write().is_some());
            assert!(state.inner.refresh_token.try_write().is_some());
            assert!(state.inner.expires_at.try_write().is_some());
            assert!(state.inner.client_credentials.try_write().is_some());
            assert!(
                state.inner.identity_fence.try_lock().is_ok(),
                "the set callback must not run under the driver's identity fence"
            );
        };
        let mut owned = false;
        assert_eq!(
            state
                .clear_tokens_if_identity_unchanged(
                    identity,
                    None,
                    || {
                        assert!(state.publication_lock().try_lock().is_err());
                        assert!(state.inner.access_token.try_read().is_none());
                        assert!(state.inner.refresh_token.try_read().is_none());
                        assert!(state.inner.expires_at.try_read().is_none());
                        assert!(state.inner.client_credentials.try_read().is_none());
                        assert!(state.inner.identity_fence.try_lock().is_err());
                        owned = true;
                    },
                    |clear| {
                        // These probes fail immediately if any driver token or
                        // identity lock moves outside the set's guarded publish.
                        check_set_callback_locks();
                        let committed = clear()?;
                        check_set_callback_locks();
                        Ok(committed)
                    },
                )
                .unwrap(),
            Some(identity + 1)
        );
        assert!(owned);
        assert!(state.publication_lock().try_lock().is_ok());
        assert_eq!(state.access_token().await, None);
        assert_eq!(state.refresh_token().await, None);
    }

    #[tokio::test]
    async fn anonymous_commit_keeps_credentials_when_the_set_fence_refuses() {
        let state = DiscoveryState::new("default");
        state
            .set_client_credentials("client".into(), "secret".into())
            .await;
        state
            .install_tokens(
                "access".into(),
                Some("refresh".into()),
                Some(Duration::from_secs(3600)),
            )
            .await;
        let identity = state.identity_generation();
        let generation = state.generation();
        let expires = state.access_token_expires_at().await;
        let mut committed = false;
        assert_eq!(
            state
                .clear_tokens_if_identity_unchanged(
                    identity,
                    None,
                    || committed = true,
                    |_| {
                        assert!(state.publication_lock().try_lock().is_err());
                        assert!(state.inner.identity_fence.try_lock().is_ok());
                        assert!(state.inner.access_token.try_write().is_some());
                        Ok(None)
                    },
                )
                .unwrap(),
            None
        );
        assert!(!committed);
        assert_eq!(state.identity_generation(), identity);
        assert_eq!(state.generation(), generation);
        assert_eq!(state.access_token().await.as_deref(), Some("access"));
        assert_eq!(state.refresh_token().await.as_deref(), Some("refresh"));
        assert_eq!(state.access_token_expires_at().await, expires);
        assert_eq!(
            state.client_credentials().await,
            Some(("client".into(), "secret".into()))
        );
    }

    /// The identity a supplied bearer is installed under moves unless the
    /// bundle carries the live bearer itself; a bearer this state minted from
    /// its own grant keeps the identity.
    #[tokio::test]
    async fn a_supplied_bearer_moves_the_identity_and_a_granted_one_does_not() {
        let state = DiscoveryState::new("test");
        let supply = |bearer: &str| {
            state
                .install_tokens_with_guarded_commit_if_identity_unchanged(
                    bearer.into(),
                    None,
                    None,
                    None,
                    state.identity_generation(),
                    None,
                    false,
                    BearerSource::Supplied,
                    || {},
                    |publish| publish(),
                )
                .unwrap()
                .expect("the merge commits");
        };
        supply("host-a");
        let (_, a) = state.bearer_with_identity();
        supply("host-a");
        assert_eq!(state.bearer_with_identity().1, a, "the same bearer again");
        supply("host-b");
        let (bearer, b) = state.bearer_with_identity();
        assert_eq!(bearer.as_deref(), Some("host-b"));
        assert_ne!(b, a);
        assert_eq!(b.principal, a.principal);
        assert!(
            state
                .install_tokens_if_identity_unchanged(
                    "refreshed".into(),
                    None,
                    None,
                    state.identity_generation()
                )
                .await
        );
        assert_eq!(state.bearer_with_identity().1, b, "a granted bearer");
        state.replace_tokens("signed-in".into(), None, None).await;
        assert_ne!(state.bearer_with_identity().1, b);
    }

    /// A grant mints its bearer under the origin of the credential it ran
    /// from. A bundle's client pair is a credential of its own, so the first
    /// bearer minted from it is not the bundle's bearer's identity; later
    /// bearers from the same pair share one identity. A refresh token kept
    /// from an earlier bundle mints under that bundle's origin, not the newer
    /// bearer's.
    #[tokio::test]
    async fn a_grant_mints_under_the_origin_of_the_credential_it_ran_from() {
        let state = DiscoveryState::new("test");
        let supply = |bearer: &str, refresh: Option<&str>, pair: Option<(&str, &str)>| {
            state
                .install_tokens_with_guarded_commit_if_identity_unchanged(
                    bearer.into(),
                    refresh.map(str::to_owned),
                    None,
                    pair.map(|(id, secret)| (id.to_owned(), secret.to_owned())),
                    state.identity_generation(),
                    None,
                    false,
                    BearerSource::Supplied,
                    || {},
                    |publish| publish(),
                )
                .unwrap()
                .expect("the merge commits");
        };
        let mint = |bearer: &str, origin: u64| {
            assert!(
                state.install_minted_tokens_with_commit_if_identity_unchanged(
                    bearer.into(),
                    None,
                    None,
                    None,
                    state.identity_generation(),
                    origin,
                    || {},
                )
            );
        };

        // A user's bearer and a service account's pair in one bundle.
        supply("user", None, Some(("svc", "secret")));
        let (_, user) = state.bearer_with_identity();
        let origin = state.grant_origin_for_pair("svc", "secret");
        mint("svc-1", origin);
        let (_, svc) = state.bearer_with_identity();
        assert_ne!(svc, user, "the pair's bearer is not the user's identity");
        mint("svc-2", state.grant_origin_for_pair("svc", "secret"));
        assert_eq!(state.bearer_with_identity().1, svc, "the same pair again");
        assert_ne!(
            state.grant_origin_for_pair("svc", "rotated-secret"),
            svc.supplied,
            "a rotated secret is a credential of its own"
        );

        // A refresh token from one bundle, then a newer bearer without one.
        let state = DiscoveryState::new("test");
        let supply = |bearer: &str, refresh: Option<&str>| {
            state
                .install_tokens_with_guarded_commit_if_identity_unchanged(
                    bearer.into(),
                    refresh.map(str::to_owned),
                    None,
                    None,
                    state.identity_generation(),
                    None,
                    false,
                    BearerSource::Supplied,
                    || {},
                    |publish| publish(),
                )
                .unwrap()
                .expect("the merge commits");
        };
        supply("first", Some("first-refresh"));
        let (_, first) = state.bearer_with_identity();
        supply("second", None);
        let (_, second) = state.bearer_with_identity();
        assert_ne!(second, first);
        let origin = state.grant_origin_for_refresh("first-refresh");
        assert_eq!(
            origin, first.supplied,
            "the refresh token is the first bundle's"
        );
        assert_ne!(origin, second.supplied);
        assert_ne!(
            state.grant_origin_for_refresh("unseen-refresh"),
            second.supplied,
            "a refresh token this state never held has an origin of its own"
        );
    }

    /// A bearer minted from the client pair it arrives with shares that
    /// pair's origin, so the pair's later grants keep its identity. A rotated
    /// secret is a new origin for the pair and its bearer alike.
    #[tokio::test]
    async fn a_bearer_minted_from_its_bundles_pair_shares_the_pairs_identity() {
        let state = DiscoveryState::new("test");
        let install = |bearer: &str, secret: &str| {
            state
                .install_tokens_with_guarded_commit_if_identity_unchanged(
                    bearer.into(),
                    None,
                    None,
                    Some(("svc".to_owned(), secret.to_owned())),
                    state.identity_generation(),
                    None,
                    false,
                    BearerSource::PairGrant,
                    || {},
                    |publish| publish(),
                )
                .unwrap()
                .expect("the merge commits");
        };
        install("machine-1", "secret");
        let (_, first) = state.bearer_with_identity();
        assert_eq!(
            state.grant_origin_for_pair("svc", "secret"),
            first.supplied,
            "the pair took its bearer's origin"
        );
        install("machine-2", "secret");
        assert_eq!(state.bearer_with_identity().1, first, "the same pair again");
        install("machine-3", "rotated-secret");
        let (_, rotated) = state.bearer_with_identity();
        assert_ne!(rotated, first, "a rotated secret is a new credential");
        assert_eq!(
            state.grant_origin_for_pair("svc", "rotated-secret"),
            rotated.supplied
        );
    }

    #[tokio::test]
    async fn bearer_with_principal_moves_only_when_the_principal_may_change() {
        let state = DiscoveryState::new("default");
        let m2m = |access: &str, client_id: &str| {
            let state = state.clone();
            let (access, client_id) = (access.to_owned(), client_id.to_owned());
            async move {
                let identity = state.identity_generation();
                assert!(
                    state
                        .install_tokens_and_client_credentials_if_identity_unchanged(
                            access,
                            None,
                            None,
                            client_id,
                            "secret".into(),
                            identity,
                        )
                        .await
                );
            }
        };
        assert_eq!(state.bearer_with_principal(), (None, 0));
        state.install_tokens("at1".into(), None, None).await;
        assert_eq!(state.bearer_with_principal(), (Some("at1".into()), 0));
        // A credential change moves the principal but leaves the old bearer,
        // which keeps the label of the principal it was issued to.
        state
            .set_client_credentials("svc-id".into(), "svc-secret".into())
            .await;
        assert_eq!(state.bearer_with_principal(), (Some("at1".into()), 0));
        assert!(
            state
                .install_tokens_if_identity_unchanged("at2".into(), None, None, 1)
                .await
        );
        assert_eq!(state.bearer_with_principal(), (Some("at2".into()), 1));
        state.replace_tokens("at3".into(), None, None).await;
        assert_eq!(state.bearer_with_principal(), (Some("at3".into()), 2));
        m2m("at4", "client-a").await;
        assert_eq!(state.bearer_with_principal(), (Some("at4".into()), 3));
        // The same client refreshing keeps its principal; another client does not.
        m2m("at5", "client-a").await;
        assert_eq!(state.bearer_with_principal(), (Some("at5".into()), 3));
        m2m("at6", "client-b").await;
        assert_eq!(state.bearer_with_principal(), (Some("at6".into()), 4));
        assert!(
            !state
                .install_tokens_if_identity_unchanged("stale".into(), None, None, 0)
                .await
        );
        assert_eq!(state.bearer_with_principal(), (Some("at6".into()), 4));
    }

    #[tokio::test]
    async fn generation_changed_wakes_on_every_bearer_install() {
        let state = DiscoveryState::new("default");
        let within = |seen| {
            let state = state.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(5), state.generation_changed(seen))
                    .await
                    .expect("an install wakes the waiter")
            }
        };
        // An install that lands before the wait starts is still seen.
        state.install_tokens("at1".into(), None, None).await;
        assert_eq!(within(0).await, 1);

        let waiter = tokio::spawn(within(1));
        tokio::task::yield_now().await;
        assert!(
            state
                .install_tokens_if_identity_unchanged("at2".into(), None, None, 0)
                .await
        );
        assert_eq!(waiter.await.unwrap(), 2);

        let waiter = tokio::spawn(within(2));
        tokio::task::yield_now().await;
        assert!(
            state
                .install_tokens_and_client_credentials_if_identity_unchanged(
                    "at3".into(),
                    None,
                    None,
                    "id".into(),
                    "secret".into(),
                    0,
                )
                .await
        );
        assert_eq!(waiter.await.unwrap(), 3);

        let waiter = tokio::spawn(within(3));
        tokio::task::yield_now().await;
        state.replace_tokens("at4".into(), None, None).await;
        assert_eq!(waiter.await.unwrap(), 4);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), state.generation_changed(4))
                .await
                .is_err(),
            "no install, no wake"
        );
    }

    #[tokio::test]
    async fn token_needs_refresh_handles_unset_and_skew() {
        let state = DiscoveryState::new("default");
        assert!(state.token_needs_refresh().await);
        state
            .install_tokens("at".into(), None, Some(Duration::from_secs(3600)))
            .await;
        assert!(!state.token_needs_refresh().await);
        state
            .install_tokens("at".into(), None, Some(Duration::from_secs(30)))
            .await;
        assert!(state.token_needs_refresh().await);
    }

    #[tokio::test]
    async fn interceptor_injects_bearer_when_token_present() {
        let state = DiscoveryState::new("default");
        state.install_tokens("token123".into(), None, None).await;
        let mut interceptor = AuthorizationInterceptor::new(state);
        let request: Request<()> = Request::new(());
        let intercepted = interceptor.call(request).unwrap();
        let auth = intercepted.metadata().get("authorization").unwrap();
        assert_eq!(auth.to_str().unwrap(), "Bearer token123");
    }

    #[tokio::test]
    async fn interceptor_passes_through_when_no_token() {
        let state = DiscoveryState::new("default");
        let mut interceptor = AuthorizationInterceptor::new(state);
        let request: Request<()> = Request::new(());
        let intercepted = interceptor.call(request).unwrap();
        assert!(intercepted.metadata().get("authorization").is_none());
    }

    /// An empty access token is a cell that holds no bearer, not a bearer whose
    /// value is empty. `Bearer ` is a malformed credential the server must
    /// reject, where no header at all is a well-formed anonymous request.
    ///
    /// Two live sources of an empty cell, arrived at independently: the
    /// warm-continue placeholder bundle, and a credential removal — which
    /// clears the cell by installing an empty string, and would otherwise leave
    /// a connection that reports anonymous sending a broken header on every
    /// request.
    ///
    /// Mutation control, run: dropping the `.filter(|t| !t.is_empty())` from the
    /// interceptor reddens this test and
    /// `direct_endpoint::a_host_can_remove_a_direct_connections_bearer`, and
    /// nothing else.
    #[tokio::test]
    async fn interceptor_sends_no_header_for_an_empty_token() {
        let state = DiscoveryState::new("default");
        state.install_tokens(String::new(), None, None).await;
        assert_eq!(
            state.access_token().await,
            Some(String::new()),
            "the cell must actually hold an empty token, or this proves nothing",
        );
        let mut interceptor = AuthorizationInterceptor::new(state);
        let intercepted = interceptor.call(Request::new(())).unwrap();
        assert!(
            intercepted.metadata().get("authorization").is_none(),
            "an empty token must produce no header at all, not `Bearer `",
        );
    }

    #[tokio::test]
    async fn set_and_read_client_credentials_round_trips() {
        let state = DiscoveryState::new("default");
        assert!(state.client_credentials().await.is_none());
        state
            .set_client_credentials("svc-id".into(), "svc-secret".into())
            .await;
        assert_eq!(
            state.client_credentials().await,
            Some(("svc-id".into(), "svc-secret".into()))
        );
    }

    #[tokio::test]
    async fn set_client_credentials_holds_pair_lock_through_identity_bump() {
        let state = DiscoveryState::new("default");
        let stale_identity_gen = state.identity_generation();
        let observed = state.clone();

        state
            .set_client_credentials_inner("new-id".into(), "new-secret".into(), move || {
                assert_eq!(
                    observed.identity_generation(),
                    stale_identity_gen + 1,
                    "the hook runs after the new identity generation is visible",
                );
                assert!(
                    observed.inner.client_credentials.try_read().is_none(),
                    "the credential pair must remain locked when the identity bump becomes visible",
                );
            })
            .await;

        let committed = state
            .replace_tokens_if_identity_unchanged(
                "stale-interactive".into(),
                Some("stale-refresh".into()),
                None,
                stale_identity_gen,
            )
            .await;
        assert!(
            committed.is_none(),
            "the stale interactive commit must be fenced out"
        );
        assert_eq!(
            state.client_credentials().await,
            Some(("new-id".into(), "new-secret".into())),
            "the explicit credential update must remain installed",
        );
    }

    /// Stand up a single-shot token endpoint that captures the form body
    /// and replies with a canned `TokenResponse`. Asserts the body shape
    /// produced by `drive_client_credentials_grant` matches RFC 6749 §4.4
    /// (`grant_type=client_credentials&client_id=…&client_secret=…`) and
    /// that the access token lands in the state.
    #[tokio::test]
    async fn client_credentials_grant_form_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            // Read headers, then continue reading until we have a full
            // body matching Content-Length.
            let mut content_length: Option<usize> = None;
            let mut header_end: Option<usize> = None;
            while total < buf.len() {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                if header_end.is_none()
                    && let Some(idx) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(idx + 4);
                    let header_str = String::from_utf8_lossy(&buf[..idx]).to_string();
                    for line in header_str.lines() {
                        if let Some(value) = line
                            .strip_prefix("Content-Length:")
                            .or_else(|| line.strip_prefix("content-length:"))
                        {
                            content_length = value.trim().parse().ok();
                        }
                    }
                }
                if let (Some(hend), Some(cl)) = (header_end, content_length)
                    && total >= hend + cl
                {
                    break;
                }
            }
            let header_end = header_end.unwrap_or(total);
            let body = String::from_utf8_lossy(&buf[header_end..total]).to_string();
            let _ = body_tx.send(body);
            let response_body =
                r#"{"access_token":"cc-access","token_type":"Bearer","expires_in":300}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        });

        let state = DiscoveryState::new("default");
        state
            .install_oidc_config(OidcConfig {
                issuer: "http://test".into(),
                token_endpoint: token_endpoint.clone(),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let http = reqwest::Client::new();
        let generation =
            drive_client_credentials_grant(&http, &state, "svc-client", "svc-secret-shhh")
                .await
                .expect("grant succeeds");
        assert_eq!(generation, 1, "install_tokens must bump generation to 1");
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("cc-access"),
            "access token must be installed",
        );

        let body = body_rx.await.expect("server captured form body");
        // Parse the URL-encoded form body so we don't depend on field order.
        let pairs: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(
            pairs.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert_eq!(
            pairs.get("client_id").map(String::as_str),
            Some("svc-client")
        );
        assert_eq!(
            pairs.get("client_secret").map(String::as_str),
            Some("svc-secret-shhh"),
        );
        // No auth-config installed → no scope field on the wire.
        assert!(
            !pairs.contains_key("scope"),
            "scope absent when no auth-config"
        );
    }

    /// When auth-config carries a `scope` for the configured client, the
    /// grant must include it on the wire so server-side enforcement matches
    /// the refresh-token grant path.
    #[tokio::test]
    async fn client_credentials_grant_includes_scope_when_configured() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            let mut content_length: Option<usize> = None;
            let mut header_end: Option<usize> = None;
            while total < buf.len() {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                if header_end.is_none()
                    && let Some(idx) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(idx + 4);
                    let header_str = String::from_utf8_lossy(&buf[..idx]).to_string();
                    for line in header_str.lines() {
                        if let Some(value) = line
                            .strip_prefix("Content-Length:")
                            .or_else(|| line.strip_prefix("content-length:"))
                        {
                            content_length = value.trim().parse().ok();
                        }
                    }
                }
                if let (Some(hend), Some(cl)) = (header_end, content_length)
                    && total >= hend + cl
                {
                    break;
                }
            }
            let header_end = header_end.unwrap_or(total);
            let body = String::from_utf8_lossy(&buf[header_end..total]).to_string();
            let _ = body_tx.send(body);
            let response_body = r#"{"access_token":"cc-2","expires_in":300}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        });

        let state = DiscoveryState::new("default");
        let mut clients = std::collections::BTreeMap::new();
        clients.insert(
            "default".to_string(),
            AuthClientConfig {
                client_id: "ignored-default-client".into(),
                scope: Some("storage.read storage.write".into()),
            },
        );
        state
            .install_auth_config(AuthConfig {
                openid_configuration: "http://test".into(),
                clients,
            })
            .await;
        state
            .install_oidc_config(OidcConfig {
                issuer: "http://test".into(),
                token_endpoint: token_endpoint.clone(),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let http = reqwest::Client::new();
        drive_client_credentials_grant(&http, &state, "svc-id", "svc-secret")
            .await
            .expect("grant succeeds");
        let body = body_rx.await.expect("captured");
        let pairs: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(
            pairs.get("scope").map(String::as_str),
            Some("storage.read storage.write"),
        );
    }

    fn oidc_with(auth: Option<&str>, device: Option<&str>) -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".into(),
            token_endpoint: "https://idp.example/token".into(),
            authorization_endpoint: auth.map(str::to_string),
            device_authorization_endpoint: device.map(str::to_string),
            end_session_endpoint: None,
        }
    }

    fn client() -> AuthClientConfig {
        AuthClientConfig {
            client_id: "client-1".into(),
            scope: Some("openid".into()),
        }
    }

    /// Each OpenID endpoint lands in its own `OAuthEndpoints` field, and an
    /// endpoint the document does not name stays absent.
    #[test]
    fn oauth_endpoints_copies_each_endpoint_from_its_own_field() {
        let both = oidc_with(
            Some("https://idp.example/authorize"),
            Some("https://idp.example/device"),
        )
        .oauth_endpoints(client())
        .unwrap();
        assert_eq!(
            both.authorization_endpoint.unwrap().as_str(),
            "https://idp.example/authorize"
        );
        assert_eq!(
            both.device_authorization_endpoint.unwrap().as_str(),
            "https://idp.example/device"
        );
        assert_eq!(both.token_endpoint.as_str(), "https://idp.example/token");
        assert_eq!(both.client_id, "client-1");

        let browser_only = oidc_with(Some("https://idp.example/authorize"), None)
            .oauth_endpoints(client())
            .unwrap();
        assert!(browser_only.authorization_endpoint.is_some());
        assert!(browser_only.device_authorization_endpoint.is_none());

        let device_only = oidc_with(None, Some("https://idp.example/device"))
            .oauth_endpoints(client())
            .unwrap();
        assert!(device_only.authorization_endpoint.is_none());
        assert!(device_only.device_authorization_endpoint.is_some());
    }

    #[test]
    fn oauth_endpoints_names_a_malformed_endpoint() {
        let error = oidc_with(Some("https://idp.example/authorize"), Some("not a url"))
            .oauth_endpoints(client())
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error
                .message()
                .contains("malformed device_authorization_endpoint"),
            "{}",
            error.message()
        );
    }

    async fn login_state(base: &str, auth: Option<&str>, device: Option<&str>) -> DiscoveryState {
        let state = DiscoveryState::new("default");
        state
            .install_auth_config(AuthConfig {
                openid_configuration: format!("{base}/oidc"),
                clients: std::collections::BTreeMap::from([("default".to_string(), client())]),
            })
            .await;
        let mut oidc = oidc_with(auth, device);
        oidc.token_endpoint = format!("{base}/token");
        state.install_oidc_config(oidc).await;
        state
    }

    fn login_connection() -> Connection {
        Connection {
            id: ConnectionId("c1".into()),
            backend_kind: crate::config::KIND.into(),
            display_name: "oms".into(),
            source: ovstorage_plugin::ConnectionSource::Runtime { persisted: false },
            capabilities: ovstorage_plugin::Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ovstorage_plugin::ConnectionAuthState::AwaitingAuth {
                reason: ovstorage_plugin::AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: ovstorage_plugin::UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    fn discard_persist() -> PersistRefresh {
        Arc::new(|_: &str, _: Option<String>, _: Option<SystemTime>, _: u64| Ok(()))
    }

    /// The device flow posts its device-authorization request to the
    /// document's `device_authorization_endpoint`; the `authorization_endpoint`
    /// rejects device requests, as an IdP's browser endpoint does, and is
    /// never contacted.
    #[tokio::test]
    async fn device_login_posts_to_the_device_authorization_endpoint() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let base = server.uri();
        Mock::given(path("/authorize"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"error": "invalid_request"})),
            )
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/device_authorization"))
            .and(body_string_contains("client_id=client-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "dc",
                "user_code": "UC",
                "verification_uri": format!("{base}/verify"),
                "expires_in": 60,
                "interval": 1,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("device_code=dc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-access",
                "token_type": "Bearer",
                "expires_in": 3600,
            })))
            .mount(&server)
            .await;
        let state = login_state(
            &base,
            Some(&format!("{base}/authorize")),
            Some(&format!("{base}/device_authorization")),
        )
        .await;
        let stream = drive_interactive_login(
            &state,
            login_connection(),
            InteractiveAuthCapability::Headless,
            discard_persist(),
            None,
        )
        .await
        .expect("the device flow starts");
        let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
            .await
            .unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Ok(AuthEvent::DeviceCode { .. }))),
            "{events:?}"
        );
        assert!(
            matches!(events.last(), Some(Ok(AuthEvent::Succeeded { .. }))),
            "{events:?}"
        );
    }

    /// The browser flow opens the document's `authorization_endpoint`, not its
    /// `device_authorization_endpoint`.
    #[tokio::test]
    async fn browser_login_opens_the_authorization_endpoint() {
        let state = login_state(
            "https://idp.invalid",
            Some("https://idp.invalid/authorize"),
            Some("https://idp.invalid/device_authorization"),
        )
        .await;
        let mut stream = drive_interactive_login(
            &state,
            login_connection(),
            InteractiveAuthCapability::Browser,
            discard_persist(),
            None,
        )
        .await
        .expect("the PKCE flow starts");
        let (first, stream) = tokio::task::spawn_blocking(move || (stream.next(), stream))
            .await
            .unwrap();
        let url = match first {
            Some(Ok(AuthEvent::OpenBrowser { url, .. })) => url,
            other => panic!("the first event is the browser prompt: {other:?}"),
        };
        assert!(
            url.starts_with("https://idp.invalid/authorize?"),
            "the browser opens the authorization endpoint: {url}"
        );
        // Deny the authorisation so the flow thread ends without contacting
        // the unroutable token endpoint.
        let redirect = url::Url::parse(&url)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == "redirect_uri")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let redirect = url::Url::parse(&redirect).unwrap();
        let _ = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{redirect}?error=access_denied"))
            .send()
            .await;
        let rest = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
            .await
            .unwrap();
        assert!(
            matches!(rest.last(), Some(Ok(AuthEvent::Failed { .. }))),
            "{rest:?}"
        );
    }

    /// A flow whose endpoint the document does not name fails before it
    /// starts, naming the field, and never substitutes the other endpoint.
    #[tokio::test]
    async fn login_without_the_flow_endpoint_is_not_configured() {
        for (capability, auth, device, field) in [
            (
                InteractiveAuthCapability::Headless,
                Some("https://idp.invalid/authorize"),
                None,
                "device_authorization_endpoint",
            ),
            (
                InteractiveAuthCapability::Browser,
                None,
                Some("https://idp.invalid/device_authorization"),
                "authorization_endpoint",
            ),
        ] {
            let state = login_state("https://idp.invalid", auth, device).await;
            let Err(error) = drive_interactive_login(
                &state,
                login_connection(),
                capability,
                discard_persist(),
                None,
            )
            .await
            else {
                panic!("a flow without its {field} must not start");
            };
            assert_eq!(error.code(), ErrorCode::NotConfigured);
            assert!(
                error
                    .message()
                    .contains(&format!("no {field} is configured")),
                "{}",
                error.message()
            );
        }
    }

    /// This crate's `DiscoveryState` is one of the two shapes the shared
    /// lock-order harnesses hold: an `Arc`-backed handle over a
    /// `std::sync::Mutex<()>` publication lock. That is the entire vocabulary
    /// those harnesses need, which is why they can live in `ovstorage-plugin`
    /// instead of once per driver crate.
    impl PublicationLockHolder for DiscoveryState {
        fn publication_lock(&self) -> &std::sync::Mutex<()> {
            DiscoveryState::publication_lock(self)
        }
    }

    /// A fresh state per round, with the identity generation an install fences
    /// on.
    fn state_and_fence() -> (DiscoveryState, u64) {
        let state = DiscoveryState::new("default");
        let expected_identity_gen = state.identity_generation();
        (state, expected_identity_gen)
    }

    /// The racing writer in every lock-order round: the site that takes the
    /// `client_credentials` guard on its own.
    async fn racing_client_credentials_update(state: DiscoveryState) {
        state
            .set_client_credentials("svc-id".into(), "svc-secret".into())
            .await;
    }

    /// One install site per test, all four against the same racing
    /// client-credentials update. The cycle, the deadline and the diagnosis
    /// come from the shared harness; only the site differs.
    #[test]
    fn client_credentials_update_racing_a_fenced_install_cannot_deadlock() {
        assert_install_racing_a_credential_update_cannot_deadlock(
            "replace_tokens_if_identity_unchanged",
            state_and_fence,
            |state, expected_identity_gen| async move {
                let _ = state
                    .replace_tokens_if_identity_unchanged(
                        "at".into(),
                        Some("rt".into()),
                        None,
                        expected_identity_gen,
                    )
                    .await;
            },
            racing_client_credentials_update,
        );
    }

    /// The same cycle on the driver's `activate` primitive — the site the
    /// interactive-supersession race above does NOT reach, and the one that
    /// runs on every bring-up and every background refresh. A hoist applied
    /// only to the replace/update sites leaves this one wedging the connection
    /// on a routine refresh, which no interactive flow need be anywhere near.
    #[test]
    fn client_credentials_update_racing_the_activate_primitive_cannot_deadlock() {
        assert_install_racing_a_credential_update_cannot_deadlock(
            "install_tokens_if_identity_unchanged",
            state_and_fence,
            |state, expected_identity_gen| async move {
                let _ = state
                    .install_tokens_if_identity_unchanged(
                        "at".into(),
                        Some("rt".into()),
                        None,
                        expected_identity_gen,
                    )
                    .await;
            },
            racing_client_credentials_update,
        );
    }

    /// The M2M bring-up `activate`, which assigns the `client_credentials` slot
    /// the racing writer also assigns.
    #[test]
    fn client_credentials_update_racing_the_m2m_activate_primitive_cannot_deadlock() {
        assert_install_racing_a_credential_update_cannot_deadlock(
            "install_tokens_and_client_credentials_if_identity_unchanged",
            state_and_fence,
            |state, expected_identity_gen| async move {
                let _ = state
                    .install_tokens_and_client_credentials_if_identity_unchanged(
                        "at".into(),
                        Some("rt".into()),
                        None,
                        "m2m-id".into(),
                        "m2m-secret".into(),
                        expected_identity_gen,
                    )
                    .await;
            },
            racing_client_credentials_update,
        );
    }

    /// The unfenced merge install, which the factory's seeding path takes.
    #[test]
    fn client_credentials_update_racing_the_unfenced_install_cannot_deadlock() {
        assert_install_racing_a_credential_update_cannot_deadlock(
            "install_tokens",
            state_and_fence,
            |state, _expected_identity_gen| async move {
                state
                    .install_tokens("at".into(), Some("rt".into()), None)
                    .await;
            },
            racing_client_credentials_update,
        );
    }

    /// The request path must survive a secret-store round trip untouched — the
    /// symptom, and the mutant that reproduces it, are stated on
    /// [`assert_a_keyring_persist_leaves_the_request_path_intact`]. Supplied
    /// here: this crate's interceptor and silent-grant reads.
    #[test]
    fn a_keyring_persist_in_flight_leaves_the_bearer_and_the_silent_grant_intact() {
        let state = DiscoveryState::new("default");
        futures::executor::block_on(state.install_tokens(
            "live-token".into(),
            Some("live-refresh".into()),
            Some(Duration::from_secs(3600)),
        ));

        assert_a_keyring_persist_leaves_the_request_path_intact(
            &state,
            "Bearer live-token",
            || {
                let mut interceptor = AuthorizationInterceptor::new(state.clone());
                let intercepted = interceptor
                    .call(Request::new(()))
                    .expect("interceptor must not fail");
                RequestPathObservation {
                    bearer: intercepted
                        .metadata()
                        .get("authorization")
                        .map(|value| value.to_str().expect("header is ASCII").to_owned()),
                    has_silent_grant: state.has_silent_grant(),
                }
            },
            |state| async move {
                state
                    .replace_tokens("new-token".into(), Some("new-refresh".into()), None)
                    .await;
            },
        );

        assert_eq!(
            futures::executor::block_on(state.access_token()).as_deref(),
            Some("new-token"),
        );
    }

    /// A token-endpoint rejection must not carry the IDP's response body into
    /// the error message.
    ///
    /// The body of an OAuth error carries `error_description`, and on a
    /// `client_credentials` grant that field echoes the rejected client secret
    /// back to the caller. Every sink the error reaches — a log line, a trace
    /// span, a client of this host — then holds it.
    ///
    /// The load-bearing assertion is the absence of `SECRET`: deleting the
    /// `oauth_error_detail` call and interpolating the body reddens it. The
    /// `invalid_client` assertion pins the other half — the code token still
    /// reaches the operator — and the `AuthExpired` assertion pins that the
    /// body is still *read* for classification, which is a separate decision
    /// from what is reported.
    #[tokio::test]
    async fn a_token_endpoint_rejection_reports_a_code_and_never_the_body() {
        const SECRET: &str = "s3cr3t-client-assertion-value";
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/token"))
            .respond_with(wiremock::ResponseTemplate::new(400).set_body_raw(
                format!(
                    r#"{{"error":"invalid_client","error_description":"Invalid client secret provided: {SECRET}"}}"#
                ),
                "application/json",
            ))
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        state
            .install_oidc_config(OidcConfig {
                issuer: server.uri(),
                token_endpoint: format!("{}/token", server.uri()),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let error =
            drive_client_credentials_grant(&reqwest::Client::new(), &state, "client-1", SECRET)
                .await
                .expect_err("a 400 from the token endpoint must fail the grant");
        let message = error.to_string();
        assert!(
            !message.contains(SECRET),
            "the rejected secret reached the error message: {message}"
        );
        assert!(
            message.contains("invalid_client"),
            "the provider error code must survive: {message}"
        );
        assert_eq!(error.code(), ErrorCode::AuthExpired);
    }

    /// A body carrying no usable `error` field is reported as a length, never
    /// as text — the same discipline the object path applies. Without it, a
    /// provider that answers an OAuth failure with an HTML error page would put
    /// that page into the message.
    #[tokio::test]
    async fn a_token_endpoint_body_with_no_code_is_reported_as_a_length() {
        const MARKER: &str = "Bearer eyJhbGciOiJSUzI1NiJ9.leaked";
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/token"))
            .respond_with(
                wiremock::ResponseTemplate::new(500)
                    .set_body_raw(format!("<html><body>{MARKER}</body></html>"), "text/html"),
            )
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        state
            .install_oidc_config(OidcConfig {
                issuer: server.uri(),
                token_endpoint: format!("{}/token", server.uri()),
                authorization_endpoint: None,
                device_authorization_endpoint: None,
                end_session_endpoint: None,
            })
            .await;
        let error =
            drive_client_credentials_grant(&reqwest::Client::new(), &state, "client-1", "unused")
                .await
                .expect_err("a 500 from the token endpoint must fail the grant");
        let message = error.to_string();
        assert!(
            !message.contains(MARKER),
            "an unparseable body reached the error message: {message}"
        );
        assert!(
            message.contains("byte body suppressed"),
            "the body length must be reported instead: {message}"
        );
    }
}
