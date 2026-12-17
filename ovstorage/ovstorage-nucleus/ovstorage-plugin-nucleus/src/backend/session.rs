// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-connection Nucleus session state (RFC-0066).
//!
//! The connection lifecycle belongs to
//! the generic `ConnectionSet<NucleusDriver>` and one v2 connection
//! owns exactly one [`NucleusShared`]. This module provides the live session cell and the
//! handshake install/teardown/refresh machinery the driver verbs call.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nucleus_client::LftClient;
use ovstorage_plugin::{
    AuthEventStream, CancellationToken, Error, ErrorCode, Result, SecretBundle, SecretBytes,
    SecretValue,
};

use crate::config::NucleusConfig;
use crate::handshake::{HandshakeOutput, NucleusSession, refresh_session, try_warm_continue};
use crate::ops::NucleusOps;
use tracing::debug;

use super::ancestors::{CREATED_DIRS_CAP, CreatedDirectories};
use super::convert::poisoned_state;

/// Live per-connection session cell shared (via `Arc`) between the
/// [`super::spi::NucleusBackend`] serving the data path and the
/// `NucleusDriver` that establishes / refreshes the session.
pub(crate) struct NucleusShared {
    pub config: NucleusConfig,
    pub credentials: Mutex<SecretBundle>,
    /// Serializes a durable credential write against an identity-changing
    /// install. See the crate's credential lock order.
    pub publication: std::sync::Mutex<()>,
    pub ops: Mutex<Option<Arc<dyn NucleusOps>>>,
    pub lft_client: Mutex<Option<Arc<LftClient>>>,
    /// Directories this connection has already created, consulted before every
    /// `PathAtBranch`-typed create. Directories are facts about the server, not
    /// the identity, so installs and teardowns leave it alone. Leaf lock: held
    /// only inside a block, never across an await, never inside another cell
    /// lock, and outside the credential lock order.
    pub created_dirs: Mutex<CreatedDirectories>,
    /// Bumped on every successful refresh; lets concurrent retriers observe
    /// that another task already re-established the session.
    pub cred_epoch: AtomicU64,
    /// Bumped on IDENTITY installs — an explicit credential replacement or
    /// interactive success — and on session teardown. A teardown bump prevents
    /// an in-flight grant for the removed identity from resurrecting it.
    /// A same-identity background refresh ([`InstallKind::Refresh`]) swaps the
    /// transport state but deliberately does NOT advance it. A failed
    /// rotation's teardown fences on this counter: a same-identity refresh
    /// landing between the observation and the clear must NOT make the clear
    /// decline (the old identity still has to be torn down), whereas a genuine
    /// credential winner installed since must be preserved.
    pub identity_gen: AtomicU64,
    pub session: Mutex<Option<NucleusSession>>,
    /// Single-flight gate guarding load-check + refresh + epoch-bump.
    /// `tokio::sync::Mutex` because the inner network call awaits.
    pub refresh_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub refresh_override: Mutex<Option<RefreshOverride>>,
    /// Test seam marking the generation-compare point inside
    /// [`install_refreshed_session`], invoked while the session lock is held.
    ///
    /// It must stay immediately before that compare: the test asserts the lock
    /// is held when it runs, which is how "the generation compare shares
    /// the install's lock" is checked.
    #[cfg(test)]
    pub observation_gate: Mutex<Option<ObservationGate>>,
    /// Test seam replacing the SOWS+ConnLib handshake in the driver's
    /// `verify`/`interactive` paths, so connection-lifecycle tests can drive
    /// the real `ConnectionSet` admission gate against a `MockTransport`.
    #[cfg(any(test, feature = "_test_support"))]
    pub handshake_override: Mutex<Option<HandshakeOverride>>,
    #[cfg(test)]
    pub interactive_stream_override: Mutex<Option<InteractiveStreamOverride>>,
    /// Test seam for the refresh-token handshake that builds a first session.
    #[cfg(test)]
    pub warm_continue_override: Mutex<Option<WarmContinueOverride>>,
    #[cfg(test)]
    warm_continue_request: Mutex<Option<WarmContinueRequest>>,
    /// Test seam at the existing-session refresh branch, after sign-in classification.
    #[cfg(test)]
    pub session_refresh_override: Mutex<Option<SessionRefreshOverride>>,
}

/// The identity fence is the session lock, which an IDENTITY install holds
/// across its session write and generation bump. See the crate's credential
/// lock order for what may run inside it.
impl ovstorage_plugin::oauth_secret_store::IdentityEpoch for NucleusShared {
    fn with_identity_fence(
        &self,
        f: &mut dyn FnMut(
            ovstorage_plugin::oauth_secret_store::EpochView<'_>,
        ) -> ovstorage_plugin::oauth_secret_store::LeaseVerdict,
    ) -> ovstorage_plugin::oauth_secret_store::LeaseVerdict {
        let Ok(fence) = self.session.lock() else {
            return ovstorage_plugin::oauth_secret_store::LeaseVerdict::Superseded;
        };
        // Read off the live session rather than from a field installs have to
        // remember to update. The session IS the credential this connection is
        // serving on, so a rotation advances the proof by construction — a
        // mirrored field would still name the token live at the last identity
        // change, and every persist after a background refresh would be refused
        // as superseded.
        let published = fence
            .as_ref()
            .and_then(|session| session.refresh_token.as_deref())
            .map(ovstorage_plugin::oauth_secret_store::fingerprint);
        f(ovstorage_plugin::oauth_secret_store::EpochView {
            generation: self.identity_gen.load(Ordering::Acquire),
            published_credential: published.as_deref(),
        })
    }
}

impl NucleusShared {
    pub(crate) fn new(config: NucleusConfig, credentials: SecretBundle) -> Arc<Self> {
        Arc::new(Self {
            config,
            credentials: Mutex::new(credentials),
            publication: std::sync::Mutex::new(()),
            ops: Mutex::new(None),
            lft_client: Mutex::new(None),
            created_dirs: Mutex::new(CreatedDirectories::with_capacity(CREATED_DIRS_CAP)),
            cred_epoch: AtomicU64::new(0),
            identity_gen: AtomicU64::new(0),
            session: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            observation_gate: Mutex::new(None),
            #[cfg(test)]
            refresh_override: Mutex::new(TEST_REFRESH_OVERRIDE.with(|slot| slot.borrow().clone())),
            #[cfg(any(test, feature = "_test_support"))]
            handshake_override: Mutex::new(
                TEST_HANDSHAKE_OVERRIDE.with(|slot| slot.borrow().clone()),
            ),
            #[cfg(test)]
            interactive_stream_override: Mutex::new(None),
            #[cfg(test)]
            warm_continue_override: Mutex::new(None),
            #[cfg(test)]
            warm_continue_request: Mutex::new(
                TEST_WARM_CONTINUE_REQUEST.with(|slot| slot.borrow_mut().take()),
            ),
            #[cfg(test)]
            session_refresh_override: Mutex::new(None),
        })
    }

    /// Whether a session is currently installed (the data path is live).
    pub(crate) fn has_session(&self) -> bool {
        self.ops.lock().is_ok_and(|slot| slot.is_some())
    }

    pub(crate) async fn warm_continue(&self, refresh: String) -> Result<HandshakeOutput> {
        #[cfg(test)]
        {
            let request = self.warm_continue_request.lock().unwrap().take();
            if let Some(request) = request {
                let (respond, reply) = tokio::sync::oneshot::channel();
                assert!(request.send((refresh, respond)).is_ok());
                return Ok(reply.await.expect("warm-continue server reply"));
            }
        }
        #[cfg(test)]
        if let Some(callback) = self
            .warm_continue_override
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            return callback(&refresh);
        }
        try_warm_continue(&self.config, refresh).await
    }

    async fn refresh_session(
        &self,
        bundle: &SecretBundle,
        prior: &NucleusSession,
    ) -> Result<HandshakeOutput> {
        #[cfg(test)]
        if let Some(callback) = self
            .session_refresh_override
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            return callback(bundle, prior);
        }
        refresh_session(&self.config, bundle, prior).await
    }
}

#[cfg(test)]
pub(crate) type RefreshOverride = std::sync::Arc<
    dyn Fn() -> Result<(Arc<dyn NucleusOps>, Option<Arc<LftClient>>, NucleusSession)> + Send + Sync,
>;

#[cfg(test)]
pub(crate) type ObservationGate = std::sync::Arc<dyn Fn(&NucleusShared) + Send + Sync>;

#[cfg(any(test, feature = "_test_support"))]
pub(crate) type HandshakeOverride =
    std::sync::Arc<dyn Fn() -> Result<HandshakeOutput> + Send + Sync>;

#[cfg(test)]
pub(crate) type InteractiveStreamOverride = fn(Option<CancellationToken>) -> AuthEventStream;

#[cfg(test)]
pub(crate) type WarmContinueOverride =
    std::sync::Arc<dyn Fn(&str) -> Result<HandshakeOutput> + Send + Sync>;

#[cfg(test)]
type WarmContinueRequest =
    tokio::sync::oneshot::Sender<(String, tokio::sync::oneshot::Sender<HandshakeOutput>)>;

#[cfg(test)]
pub(crate) type SessionRefreshOverride =
    Arc<dyn Fn(&SecretBundle, &NucleusSession) -> Result<HandshakeOutput> + Send + Sync>;

#[cfg(any(test, feature = "_test_support"))]
thread_local! {
    /// Ambient handshake seam for tests that cannot reach the per-cell
    /// override because the cell is constructed INSIDE the code under test
    /// (the layer's `instantiate_connection`/`probe`). Copied into each new
    /// [`NucleusShared`] at construction; thread-local so parallel tests
    /// cannot bleed overrides into each other (a `#[tokio::test]` body and
    /// the layer construction it drives run on one thread).
    pub(crate) static TEST_HANDSHAKE_OVERRIDE: std::cell::RefCell<Option<HandshakeOverride>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Ambient refresh seam, same pattern as [`TEST_HANDSHAKE_OVERRIDE`]:
    /// copied into each new [`NucleusShared`] so layer-level tests (which
    /// never see the cell) can drive the `with_recovery` →
    /// `NucleusDriver::refresh` → [`refresh_under_epoch`] loop without a
    /// live server.
    pub(crate) static TEST_REFRESH_OVERRIDE: std::cell::RefCell<Option<RefreshOverride>> =
        const { std::cell::RefCell::new(None) };

    /// The next session sends its warm-continue request to the test and
    /// awaits the server's rotated credential.
    pub(crate) static TEST_WARM_CONTINUE_REQUEST: std::cell::RefCell<Option<WarmContinueRequest>> =
        const { std::cell::RefCell::new(None) };
}

/// Whether an install replaces the identity (and so must be respected by a
/// failed rotation's teardown) or merely refreshes the same identity's
/// transport state. See [`NucleusShared::identity_gen`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum InstallKind {
    /// Explicit credential replacement or interactive success advances
    /// `identity_gen`.
    Identity,
    /// Same-identity background token refresh — swaps transport state, does
    /// NOT advance `identity_gen`.
    Refresh,
}

/// Carry the current session tokens alongside the replayable credential shape.
/// The generic connection lifecycle persists only the OAuth refresh slot; the
/// original access-token, api-token, or username/password fields remain
/// available to the corresponding refresh or replacement path.
pub(crate) fn credentials_with_session(
    base: &SecretBundle,
    session: &NucleusSession,
) -> SecretBundle {
    let mut effective = base.clone();
    effective.fields.insert(
        "oauth".into(),
        SecretValue::OAuthToken {
            token: SecretBytes(session.access_token.as_bytes().to_vec()),
            refresh: session
                .refresh_token
                .as_ref()
                .map(|token| SecretBytes(token.as_bytes().to_vec())),
            expires_at: None,
        },
    );
    effective
}

pub(crate) enum RefreshToken<'a> {
    Absent,
    Clear,
    Present(&'a str),
}

pub(crate) fn refresh_token(bundle: &SecretBundle) -> Result<RefreshToken<'_>> {
    let Some(SecretValue::OAuthToken { refresh, .. }) = bundle.fields.get("oauth") else {
        return Ok(RefreshToken::Absent);
    };
    let Some(refresh) = refresh else {
        return Ok(RefreshToken::Clear);
    };
    let token = std::str::from_utf8(&refresh.0).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus refresh token must be valid UTF-8",
        )
    })?;
    Ok(if token.is_empty() {
        RefreshToken::Clear
    } else {
        RefreshToken::Present(token)
    })
}

/// Atomically publish a complete live session, optionally fenced on the
/// identity generation captured by `ConnectionSet` at grant start.
///
/// Returns `false` when the expected generation is stale. In that case none of
/// the live transport, session, credential, epoch, or generation cells change.
#[must_use]
pub(crate) fn install_handshake_output(
    shared: &NucleusShared,
    ops: Arc<dyn NucleusOps>,
    lft: Option<Arc<LftClient>>,
    session: NucleusSession,
    credentials: SecretBundle,
    kind: InstallKind,
    expected_gen: Option<u64>,
) -> bool {
    install_session_if_current(
        shared,
        HandshakeOutput { ops, lft, session },
        credentials,
        kind,
        expected_gen,
        None,
    )
}

/// A fallback interactive install checks its flow token and expected generation
/// under the session lock, which also orders a retry's generation snapshot.
#[must_use]
pub(crate) fn install_session_if_current(
    shared: &NucleusShared,
    output: HandshakeOutput,
    credentials: SecretBundle,
    kind: InstallKind,
    expected_gen: Option<u64>,
    cancel: Option<&CancellationToken>,
) -> bool {
    let HandshakeOutput { ops, lft, session } = output;
    debug!(plugin = "nucleus", server = %shared.config.server, lft_configured = lft.is_some(), install_kind = ?kind, "installing nucleus handshake output");
    // Install the transport state (ops/lft), session, effective credentials,
    // and generation bump as ONE critical section under the session lock — the same lock the
    // gen-gated clear ([`clear_session_state_if_identity_unchanged`]) holds for
    // its compare-and-clear. That mutual exclusion is what makes the clear see
    // either the whole install or none of it: it cannot slip between an
    // ops/lft store and the session store+bump and leave `session=Some` with
    // `ops=None`. Lock order session→ops→lft matches the clear, so the nested
    // acquisition cannot deadlock (no path takes ops/lft/credentials before
    // session while holding one of those locks).
    // Publication lock before the identity fence, per the crate's credential
    // lock order: a durable write and an identity-changing install must not
    // interleave.
    let _publishing = shared
        .publication
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(mut session_slot) = shared.session.lock() {
        if cancel.is_some_and(CancellationToken::is_cancelled)
            || expected_gen
                .is_some_and(|expected| shared.identity_gen.load(Ordering::Acquire) != expected)
        {
            return false;
        }
        if let Ok(mut slot) = shared.ops.lock() {
            *slot = Some(ops);
        }
        if let Ok(mut slot) = shared.lft_client.lock() {
            *slot = lft;
        }
        // Installing the session is what publishes the credential this
        // connection now serves on: the identity fence reads the refresh token
        // straight off the live session, so a REFRESH install advances the
        // supersession proof without a separate field to keep in step.
        *session_slot = Some(session);
        if let Ok(mut slot) = shared.credentials.lock() {
            *slot = credentials;
        }
        if kind == InstallKind::Identity {
            shared
                .identity_gen
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        return true;
    }
    false
}

/// Clear the session only if no newer IDENTITY landed since `observed_gen` was
/// read — the failure-path clear, for callers
/// running outside the credential lifecycle's serialization (a failed
/// rotation's clear must not erase a concurrently installed credential winner).
/// Returns whether the clear ran. A successful clear advances `identity_gen`:
/// teardown is itself an identity-changing live-cell write, and the bump fences
/// an already-running refresh of the removed identity out of a later install.
///
/// Fences on `identity_gen`, NOT a bump-on-every-install counter: a
/// same-identity background refresh that lands between the observation and this
/// call leaves `identity_gen` untouched, so the clear still PROCEEDS and tears
/// the old identity's (freshly refreshed) session down — the invariant Finding
/// K5-r3 flagged. Only an identity-changing install or teardown advances the
/// counter and makes a stale clear decline.
///
/// The whole compare-and-clear holds the `session` lock — the same lock
/// [`install_handshake_output`] performs its atomic store+bump under — so an
/// install and this guard are mutually exclusive: the clear observes either a
/// completed install (and, for an identity install, the bumped generation) or a
/// not-yet-started one, never a torn middle. `ops`/`lft_client` are nested
/// inside deliberately: no other path holds those locks while acquiring
/// `session`, so the nesting cannot deadlock, and clearing them under the same
/// guard means a concurrent install cannot slip fresh transport state in
/// between.
/// Teardown bumps `identity_gen`, so it is an identity-changing write and takes
/// the publication lock like every other one — see the crate's credential lock
/// order.
pub(crate) fn clear_session_state_if_identity_unchanged(
    shared: &NucleusShared,
    observed_gen: u64,
) -> bool {
    clear_session_if_current(shared, observed_gen, None)
}

/// A cancelled fallback flow leaves its generation available to a retry.
/// The connection set fences dispatch on the previous credentials when parking it.
pub(crate) fn clear_session_if_current(
    shared: &NucleusShared,
    observed_gen: u64,
    cancel: Option<&CancellationToken>,
) -> bool {
    let _publishing = shared
        .publication
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut session_slot) = shared.session.lock() else {
        return false;
    };
    if cancel.is_some_and(CancellationToken::is_cancelled)
        || shared.identity_gen.load(Ordering::Acquire) != observed_gen
    {
        return false;
    }
    *session_slot = None;
    if let Ok(mut slot) = shared.ops.lock() {
        *slot = None;
    }
    if let Ok(mut slot) = shared.lft_client.lock() {
        *slot = None;
    }
    shared.identity_gen.fetch_add(1, Ordering::AcqRel);
    true
}

/// Single-flight session refresh: re-check the epoch under `refresh_lock` so
/// concurrent retriers that observed the same stale epoch collapse onto one
/// network round-trip, then bump `cred_epoch` only on success. This is the
/// engine behind `NucleusDriver::refresh` (the data-path recovery loop
/// and the `ConnectionSet` background scheduler both land here).
pub(crate) async fn refresh_under_epoch(
    shared: &Arc<NucleusShared>,
    current_credentials: &SecretBundle,
    observed_epoch: u64,
    expected_gen: u64,
) -> Result<Option<SecretBundle>> {
    let _guard = shared.refresh_lock.lock().await;
    if shared.identity_gen.load(Ordering::Acquire) != expected_gen {
        return Ok(None);
    }
    let current = shared.cred_epoch.load(Ordering::Acquire);
    if current > observed_epoch {
        debug!(plugin = "nucleus", server = %shared.config.server, "nucleus token refresh: another task already refreshed");
        return Ok(shared.credentials.lock().ok().map(|guard| guard.clone()));
    }
    debug!(plugin = "nucleus", server = %shared.config.server, "nucleus token refresh: refreshing session");

    let (bundle, new_sign_in) = merge_current_oauth(shared, current_credentials)?;

    #[cfg(test)]
    if let Some(callback) = shared
        .refresh_override
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    {
        let (ops, lft, new_session) = callback()?;
        return install_refreshed_session(shared, &bundle, ops, lft, new_session, expected_gen);
    }

    let prior = if new_sign_in {
        // A peer's new identity needs its own handshake. The previous
        // session's transport and replayable credentials belong to its owner.
        None
    } else {
        shared.session.lock().map_err(poisoned_state)?.clone()
    };
    let HandshakeOutput { ops, lft, session } = match prior {
        Some(mut prior) => {
            if let RefreshToken::Present(refresh) = refresh_token(current_credentials)? {
                prior.refresh_token = Some(refresh.to_string());
            }
            shared.refresh_session(&bundle, &prior).await?
        }
        None => {
            // A peer's sign-in can recover a failed initial handshake. The
            // stored refresh token is sufficient to rediscover the endpoints
            // and build the first session, or replace another sign-in's session.
            let RefreshToken::Present(refresh) = refresh_token(current_credentials)? else {
                return Err(Error::new(
                    ErrorCode::AuthRequired,
                    "Nucleus refresh requires a session or a stored refresh token",
                ));
            };
            shared.warm_continue(refresh.to_owned()).await?
        }
    };

    install_refreshed_session(shared, &bundle, ops, lft, session, expected_gen)
}

/// Install a refreshed session only while the captured identity generation is current.
fn install_refreshed_session(
    shared: &Arc<NucleusShared>,
    base: &SecretBundle,
    ops: Arc<dyn NucleusOps>,
    lft: Option<Arc<LftClient>>,
    session: NucleusSession,
    expected_gen: u64,
) -> Result<Option<SecretBundle>> {
    // Observe supersession under the session lock used by identity installs.
    // The final install rechecks the generation under that same lock.
    {
        let _fence = shared.session.lock().map_err(poisoned_state)?;
        #[cfg(test)]
        {
            let gate = shared
                .observation_gate
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            if let Some(gate) = gate {
                gate(shared);
            }
        }
        if shared.identity_gen.load(Ordering::Acquire) != expected_gen {
            return Ok(None);
        }
    }
    let effective = credentials_with_session(base, &session);
    if !install_handshake_output(
        shared,
        ops,
        lft,
        session,
        effective.clone(),
        InstallKind::Refresh,
        Some(expected_gen),
    ) {
        return Ok(None);
    }
    shared.cred_epoch.fetch_add(1, Ordering::AcqRel);
    Ok(Some(effective))
}

/// Keep replayable explicit credentials from the live cell while replacing
/// its OAuth slot with the secret store head `ConnectionSet` loaded under the
/// cross-process lock. This prevents replaying an in-memory predecessor after
/// a sibling process rotated the token. A new sign-in replaces the whole
/// credential base so the previous account cannot remain a fallback.
fn merge_current_oauth(
    shared: &NucleusShared,
    current: &SecretBundle,
) -> Result<(SecretBundle, bool)> {
    let mut base = shared.credentials.lock().map_err(poisoned_state)?.clone();
    let new_sign_in = ovstorage_plugin::oauth_secret_store::sign_in_generation_of(current)
        .is_some_and(|generation| {
            Some(generation) != ovstorage_plugin::oauth_secret_store::sign_in_generation_of(&base)
        });
    if new_sign_in {
        return Ok((current.clone(), true));
    }
    if let Some(oauth) = current.fields.get("oauth") {
        base.fields.insert("oauth".into(), oauth.clone());
        if let Some(sign_in) = current.fields.get("oauth_sign_in_generation") {
            base.fields
                .insert("oauth_sign_in_generation".into(), sign_in.clone());
        } else {
            base.fields.remove("oauth_sign_in_generation");
        }
    }
    Ok((base, false))
}

/// Spawn a worker thread that runs the URL+nonce-poll handshake and pushes
/// `AuthEvent`s into a sync channel as they're produced. The returned
/// iterator drains the receiver — `Iterator::next()` blocks until the next
/// event arrives, so the host sees the `OpenBrowser { url, ... }` event the
/// moment `start_interactive` resolves, instead of after the minutes-long
/// sign-in poll.
///
/// One OS thread per concurrent interactive sign-in is acceptable: bounded
/// by user traffic, not code paths. The thread owns its own current-thread
/// tokio runtime so blocking on `Iterator::next` cannot deadlock the host's
/// runtime.
pub(crate) fn spawn_interactive_auth_stream(
    shared: Arc<NucleusShared>,
    connection: ovstorage_plugin::Connection,
    cancel: Option<CancellationToken>,
    expected_gen: u64,
) -> AuthEventStream {
    #[cfg(test)]
    if let Some(stream) = shared.interactive_stream_override.lock().unwrap().take() {
        return stream(cancel);
    }
    let (tx, rx) = std::sync::mpsc::channel::<Result<ovstorage_plugin::AuthEvent>>();
    // Kept outside the closure so a FAILED spawn (thread exhaustion) can
    // still surface an error event instead of panicking into the FFI
    // unwind wall.
    let tx_for_spawn_failure = tx.clone();
    let pump = std::thread::Builder::new()
        .name("ovs-nuc-auth".into())
        .spawn(move || {
            ovstorage_plugin::runtime_thread::mark_runtime_thread();
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = tx.send(Err(Error::new(
                        ErrorCode::Internal,
                        format!("nucleus auth pump: failed to build runtime: {err}"),
                    )));
                    return;
                }
            };
            runtime.block_on(async move {
                let fallback_cancel = cancel.as_ref().filter(|_| shared.config.signed_in_fallback);
                // The test handshake seam applies here too so lifecycle tests
                // can drive an interactive success without a live server.
                #[cfg(test)]
                if let Some(callback) = shared
                    .handshake_override
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone())
                {
                    match callback() {
                        Ok(output) => {
                            install_and_emit_interactive_success(
                                &shared,
                                &tx,
                                connection,
                                output,
                                expected_gen,
                                fallback_cancel,
                            );
                        }
                        Err(error) => {
                            clear_session_if_current(&shared, expected_gen, fallback_cancel);
                            let _ = tx.send(Ok(ovstorage_plugin::AuthEvent::Failed { error }));
                        }
                    }
                    return;
                }
                let output = crate::handshake::establish_interactive_auth(
                    &shared.config,
                    connection,
                    cancel.clone(),
                    tx.clone(),
                )
                .await;
                // Install BEFORE forwarding the terminal `Succeeded` (the
                // helper withholds it): a host that reacts to `Succeeded` —
                // the `ConnectionSet` adapter's `on_authenticated` — must
                // find the session already live, or a completed sign-in
                // would re-handshake an interactive-marker bundle, fail,
                // and park an already-successful connection.
                if let Some((output, connection)) = output {
                    install_and_emit_interactive_success(
                        &shared,
                        &tx,
                        connection,
                        output,
                        expected_gen,
                        fallback_cancel,
                    );
                } else {
                    clear_session_if_current(&shared, expected_gen, fallback_cancel);
                }
            });
        })
        .map_err(|err| {
            let _ = tx_for_spawn_failure.send(Err(Error::new(
                ErrorCode::Internal,
                format!("nucleus auth pump: failed to spawn thread: {err}"),
            )));
        })
        .ok();
    Box::new(InteractiveAuthIter { rx, _pump: pump })
}

fn install_and_emit_interactive_success(
    shared: &NucleusShared,
    tx: &std::sync::mpsc::Sender<Result<ovstorage_plugin::AuthEvent>>,
    connection: ovstorage_plugin::Connection,
    output: HandshakeOutput,
    expected_gen: u64,
    cancel: Option<&CancellationToken>,
) {
    let base = shared
        .credentials
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let effective = credentials_with_session(&base, &output.session);
    let event = if install_session_if_current(
        shared,
        output,
        effective.clone(),
        InstallKind::Identity,
        Some(expected_gen),
        cancel,
    ) {
        ovstorage_plugin::AuthEvent::Succeeded {
            connection: Box::new(connection),
            credentials: Some(effective),
        }
    } else if cancel.is_some_and(CancellationToken::is_cancelled) {
        ovstorage_plugin::AuthEvent::Cancelled
    } else {
        ovstorage_plugin::AuthEvent::Failed {
            error: Error::new(
                ErrorCode::AuthCancelled,
                "Nucleus interactive authentication was superseded",
            ),
        }
    };
    let _ = tx.send(Ok(event));
}

struct InteractiveAuthIter {
    rx: std::sync::mpsc::Receiver<Result<ovstorage_plugin::AuthEvent>>,
    /// Joined on drop so the worker thread is reaped if the host stops
    /// pulling early (e.g. host cancels sign-in mid-poll). `None` when the
    /// spawn itself failed (the stream then carries only the failure event).
    _pump: Option<std::thread::JoinHandle<()>>,
}

impl Iterator for InteractiveAuthIter {
    type Item = Result<ovstorage_plugin::AuthEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        self.rx.recv().ok()
    }
}
