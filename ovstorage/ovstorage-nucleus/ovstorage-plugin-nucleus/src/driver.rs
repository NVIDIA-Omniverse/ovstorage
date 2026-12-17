// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `ConnectionAuthDriver` for Nucleus sessions (RFC-0066).
//!
//! Nucleus is the SESSION-FULL shape the driver trait's `on_authenticated`
//! hook was designed for: proving a credential and *serving the data path*
//! are two different things. An `api_token`, `username`+`password`, or the
//! `interactive_auth` marker is exchanged through a SOWS discovery + OmniAuth
//! handshake; a caller-supplied `access_token` skips that credential exchange,
//! using SOWS only to discover the `Connection` endpoint before handing the
//! token to ConnLib `authorize_token` unchanged. Either way the result is a
//! live session (`RuntimeOps` ConnLib socket + optional `LftClient` +
//! `NucleusSession` tokens) installed on the connection's [`NucleusShared`]
//! cell. The verbs map onto that split:
//!
//! - `obtain` runs the credential-appropriate handshake on driver-private
//!   staging. A persisted OAuth bundle drives warm continuation; api-token /
//!   username+password drive replayable grants; the `interactive_auth` marker
//!   and an empty bundle are `AwaitingInteractive` (Nucleus has no anonymous
//!   data path). The effective bundle carries the rotated refresh token to the
//!   generic lifecycle for persistence.
//! - `verify` confirms the staged handshake completed Nucleus's ConnLib
//!   `authorize_token` proof without touching the live cell.
//! - `activate` promotes the staged session through the set-captured identity
//!   generation fence. `on_authenticated` only verifies that the session-full
//!   invariant now holds.
//! - `refresh` drives the single-flight `refresh_under_epoch` engine
//!   (refresh-token grant when the session carries one, else api-token
//!   re-auth; caller-supplied access tokens return `AuthExpired` for explicit
//!   replacement), with its live install fenced on the same generation.
//! - `interactive` drives the real handshake per credential shape, with the
//!   URL+nonce-poll SSO flow gated on the host's interactive capability. It
//!   installs before terminal success and returns the effective bundle so the
//!   set owns persistence.
//!
//! Refresh-token grants rotate one-time tokens and warm continuation consumes a
//! single-use persisted secret. The `ConnectionSet` serializes and persists
//! these grants under the stable request identity.

use std::sync::Arc;

use crate::address::NUCLEUS_KIND;
use crate::auth::{
    CredentialShape, classify_credentials, has_secret_field, synthesize_auth_events,
};
use crate::backend::session::{
    InstallKind, NucleusShared, RefreshToken, clear_session_if_current, credentials_with_session,
    install_handshake_output, install_session_if_current, refresh_token, refresh_under_epoch,
    spawn_interactive_auth_stream,
};
use crate::config::NucleusConfig;
use crate::handshake::{
    HandshakeOutput, establish_access_token, establish_api_token, establish_username_password,
};
use async_trait::async_trait;
use ovstorage_plugin::connection::{
    ConnectionAuthDriver, Expect, GrantPolicy, Obtained, PersistOutcome, Refreshed,
    StoredCredentials, WriteKind,
};
use ovstorage_plugin::{
    AuthEvent, AuthEventStream, AuthReason, CancellationToken, Connection, ConnectionId, Error,
    ErrorCode, InteractiveAuthCapability, Result, SecretBundle, SecretBytes, SecretValue,
    oauth_secret_store, race_cancel,
};

const SIGN_IN_GENERATION_FIELD: &str = "oauth_sign_in_generation";

/// The credential fields the handshake consumes, the `interactive_auth`
/// marker, and the durable sign-in metadata. Anything else in a bundle
/// is a caller mistake `obtain` refuses — sibling parity with s3/azure/gcs/
/// opendal, so a typo'd field cannot be silently dropped into a handshake
/// that then fails opaquely (or worse, succeeds as the wrong shape).
const ALLOWED_CREDENTIAL_FIELDS: &[&str] = &[
    "username",
    "password",
    "access_token",
    "api_token",
    "interactive_auth",
    "oauth",
    SIGN_IN_GENERATION_FIELD,
];

const KEYRING_BACKEND_KIND: &str = NUCLEUS_KIND;

/// Persistence assigns sign-in metadata after the handshake. Every credential
/// field must still match before that metadata can accompany its staged session.
fn same_credentials(left: &SecretBundle, right: &SecretBundle) -> bool {
    left.fields.iter().all(|(name, value)| {
        name == SIGN_IN_GENERATION_FIELD || right.fields.get(name) == Some(value)
    }) && right.fields.iter().all(|(name, value)| {
        name == SIGN_IN_GENERATION_FIELD || left.fields.get(name) == Some(value)
    })
}

pub(crate) struct NucleusDriver {
    config: NucleusConfig,
    /// The live session cell shared with the connection's `NucleusBackend`.
    shared: Arc<NucleusShared>,
    /// `obtain`'s proven handshake output, promoted onto the live cell by the
    /// fenced `activate` commit — driver-private staging, so a probe (which
    /// never commits) cannot leak a session onto the live cell.
    staged: tokio::sync::Mutex<Option<(SecretBundle, HandshakeOutput)>>,
}

impl NucleusDriver {
    pub(crate) fn new(shared: Arc<NucleusShared>) -> Self {
        Self {
            config: shared.config.clone(),
            shared,
            staged: tokio::sync::Mutex::new(None),
        }
    }

    /// Run the credential-appropriate handshake. `Missing` / `InteractiveAuth`
    /// shapes never reach this (obtain reports `AwaitingInteractive`), but the
    /// arm stays honest for a direct call.
    async fn handshake_for_bundle(&self, bundle: &SecretBundle) -> Result<HandshakeOutput> {
        #[cfg(any(test, feature = "_test_support"))]
        if let Some(callback) = self
            .shared
            .handshake_override
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
        {
            return callback();
        }
        match classify_credentials(bundle) {
            CredentialShape::AccessToken => establish_access_token(&self.config, bundle).await,
            CredentialShape::ApiToken => establish_api_token(&self.config, bundle).await,
            CredentialShape::UsernameAndPassword => {
                establish_username_password(&self.config, bundle).await
            }
            CredentialShape::InteractiveAuth
            | CredentialShape::Partial
            | CredentialShape::Missing => Err(Error::new(
                ErrorCode::AuthRequired,
                "Nucleus authentication requires `access_token`, `api_token`, or `username`+`password`, \
                 or an interactive sign-in",
            )),
        }
    }

    /// Stage a verified handshake for fenced activation.
    async fn stage_output(
        &self,
        base: &SecretBundle,
        output: HandshakeOutput,
    ) -> Result<SecretBundle> {
        let effective = credentials_with_session(base, &output.session);
        *self.staged.lock().await = Some((effective.clone(), output));
        Ok(effective)
    }

    async fn activate_staged(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
        kind: InstallKind,
    ) -> Result<bool> {
        let Some((staged_credentials, HandshakeOutput { ops, lft, session })) =
            self.staged.lock().await.take()
        else {
            return Err(Error::new(
                ErrorCode::Internal,
                "Nucleus activation has no staged, verified session",
            ));
        };
        if !same_credentials(&staged_credentials, credentials) {
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "Nucleus staged session belongs to another credential",
            ));
        }
        Ok(install_handshake_output(
            &self.shared,
            ops,
            lft,
            session,
            staged_credentials,
            kind,
            Some(expected_gen),
        ))
    }
}

#[async_trait]
impl ConnectionAuthDriver for NucleusDriver {
    fn backend_kind(&self) -> &str {
        NUCLEUS_KIND
    }

    fn stable_id(&self) -> Option<ConnectionId> {
        Some(self.config.stable_id.clone())
    }

    async fn obtain(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<CancellationToken>,
    ) -> Result<Obtained> {
        if let Some(unknown) = creds
            .fields
            .keys()
            .find(|key| !ALLOWED_CREDENTIAL_FIELDS.contains(&key.as_str()))
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "unknown credential field '{unknown}' for Nucleus \
                     (expected: {})",
                    ALLOWED_CREDENTIAL_FIELDS.join(", ")
                ),
            ));
        }
        // Shape checks use the SAME presence semantics as
        // `classify_credentials` (an empty value is absent), so a broken
        // pair cannot slip past `contains_key` and reclassify as `Missing`.
        let has_token = has_secret_field(creds, "api_token");
        let has_access_token = has_secret_field(creds, "access_token");
        let has_user = has_secret_field(creds, "username");
        let has_pass = has_secret_field(creds, "password");
        let has_interactive = has_secret_field(creds, "interactive_auth");
        let refresh = match refresh_token(creds)? {
            RefreshToken::Present(token) => Some(token.to_string()),
            RefreshToken::Absent | RefreshToken::Clear => None,
        };
        // A bundle carrying BOTH an api_token and username/password material
        // is ambiguous: precedence would silently drop the pair — the
        // "succeeds as the wrong shape" hazard the field allowlist exists
        // to prevent.
        if has_token && (has_user || has_pass) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "ambiguous Nucleus credential bundle: supply either `api_token` or \
                 `username`+`password`, not both",
            ));
        }
        // A caller-supplied access token is replayable and non-renewable (its
        // refresh behaviour is "none": the caller re-supplies on expiry). It
        // must therefore stand alone — pairing it with an OmniAuth shape OR
        // with an `oauth` refresh slot is contradictory, and refusing it here
        // keeps the warm-continue precedence block below (which keys only on
        // `api_token` / `username`+`password`) from ever facing an
        // `access_token` bundle it would misroute onto the refresh token.
        if has_access_token
            && (has_token || has_user || has_pass || has_interactive || refresh.is_some())
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "ambiguous Nucleus credential bundle: supply only `access_token` \
                 for a caller-supplied access token (it carries no refresh token)",
            ));
        }
        // Half a username/password pair can never drive the OmniAuth
        // handshake; refuse it up front rather than let verify fail opaquely.
        if has_user != has_pass {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "Nucleus username/password authentication requires both `username` and `password`",
            ));
        }
        // A persisted one-time refresh token is authoritative for warm
        // continuation. A probe must not consume it; a real grant rotates it
        // on private staging and hands the successor to `ConnectionSet` for
        // persistence before activation.
        if let Some(refresh) = refresh {
            if policy == GrantPolicy::NonConsumingOnly && !(has_token || (has_user && has_pass)) {
                return Ok(Obtained::WouldConsume);
            }
            if policy == GrantPolicy::AllowConsuming {
                if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "Nucleus warm continuation cancelled",
                    ));
                }
                // Once the warm grant starts it may consume a one-time refresh
                // token. Let it finish so the successor always reaches the
                // ConnectionSet persistence transaction.
                let output = self.shared.warm_continue(refresh).await?;
                let effective = self.stage_output(creds, output).await?;
                return Ok(Obtained::Bearer {
                    credentials: effective,
                    expires_at: None,
                });
            }
        }

        Ok(match classify_credentials(creds) {
            CredentialShape::AccessToken
            | CredentialShape::ApiToken
            | CredentialShape::UsernameAndPassword => {
                let output = race_cancel(cancel.as_ref(), self.handshake_for_bundle(creds)).await?;
                let effective = self.stage_output(creds, output).await?;
                Obtained::Bearer {
                    credentials: effective,
                    expires_at: None,
                }
            }
            // No anonymous arm: every nucleus op needs a session, so a bare /
            // interactive-marker bundle parks awaiting sign-in rather than
            // reporting a healthy `Anonymous` connection that cannot serve.
            CredentialShape::InteractiveAuth | CredentialShape::Missing => {
                Obtained::AwaitingInteractive {
                    reason: AuthReason::NeverAuthenticated,
                }
            }
            // A malformed bundle (empty-valued field the half-pair guards
            // above didn't already catch) must not park as interactive and
            // silently change the caller's explicit authentication intent.
            CredentialShape::Partial => {
                return Err(Error::new(
                    ErrorCode::AuthRequired,
                    "incomplete Nucleus credential bundle: supply a non-empty `access_token`, \
                     a non-empty `api_token`, or both `username`+`password`, or omit credentials \
                     for interactive sign-in",
                ));
            }
        })
    }

    async fn verify(
        &self,
        _credentials: &SecretBundle,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // `obtain` completed the Nucleus handshake on private staging. That
        // handshake's ConnLib `authorize_token` is the backend acceptance
        // proof; keep the staged output intact for the fenced activation.
        if self.staged.lock().await.is_some() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::Internal,
                "Nucleus verification has no staged handshake",
            ))
        }
    }

    async fn activate(&self, credentials: &SecretBundle, expected_gen: u64) -> Result<bool> {
        self.activate_staged(credentials, expected_gen, InstallKind::Refresh)
            .await
    }

    async fn activate_replacing(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
    ) -> Result<bool> {
        self.activate_staged(credentials, expected_gen, InstallKind::Identity)
            .await
    }

    fn identity_gen(&self) -> u64 {
        self.shared
            .identity_gen
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Answered from the credential the live identity published: a bundle
    /// carrying a different refresh token belongs to a flow the live cell has
    /// moved past, and committing it would regress the connection onto a token
    /// the provider's rotation has already consumed.
    fn credentials_are_current(&self, credentials: &SecretBundle) -> bool {
        oauth_secret_store::bundle_carries_published_credential(self.shared.as_ref(), credentials)
    }

    async fn on_authenticated(
        &self,
        _connection: &Connection,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        // Grant commits install their staged session in `activate`; the
        // interactive pump installs before emitting terminal success. This hook
        // therefore verifies the session-full invariant without another grant.
        if self.shared.has_session() {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::Internal,
            "Nucleus authenticated transition has no installed session",
        ))
    }

    async fn refresh(
        &self,
        current: &SecretBundle,
        cancel: Option<CancellationToken>,
        expected_gen: u64,
    ) -> Result<Refreshed> {
        // A CAS winner may replace an obtain candidate before activation.
        // Its refresh builds the winning session; the discarded candidate's
        // staged transport must never be available to a later activation.
        {
            let mut staged = self.staged.lock().await;
            let _publishing = self
                .shared
                .publication
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.identity_gen() == expected_gen {
                staged.take();
            }
        }
        // Single-flight under the shared cell's epoch: concurrent retriers
        // that observed the same stale session collapse onto one round-trip.
        // `refresh_session` prefers the (rotating, one-time) refresh-token
        // grant and falls back to api-token re-auth. Caller-supplied access
        // tokens return AuthExpired so the caller can provide a replacement.
        // The fresh session + rotated refresh token land on the live cell only
        // when the identity generation captured by the set still matches. The
        // returned effective bundle carries that rotated token to the set-owned
        // persistence hook.
        let observed = self
            .shared
            .cred_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let refreshed = race_cancel(
            cancel.as_ref(),
            refresh_under_epoch(&self.shared, current, observed, expected_gen),
        )
        .await?;
        let credentials = match refreshed {
            Some(credentials) => credentials,
            None => self
                .shared
                .credentials
                .lock()
                .map_err(|_| Error::new(ErrorCode::Internal, "Nucleus credential state poisoned"))?
                .clone(),
        };
        Ok(Refreshed {
            credentials,
            expires_at: None,
        })
    }

    async fn interactive(
        &self,
        connection: Connection,
        capability: InteractiveAuthCapability,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        let (expected_gen, bundle) = {
            // A fallback retry can start as soon as cancellation publishes Updated.
            // Take its snapshot under the same lock as the preceding pump's
            // cancellation check and identity change.
            let _session = self.shared.config.signed_in_fallback.then(|| {
                self.shared
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
            });
            let generation = self.identity_gen();
            let bundle = self
                .shared
                .credentials
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            (generation, bundle)
        };
        let fallback_cancel = cancel
            .as_ref()
            .filter(|_| self.shared.config.signed_in_fallback);
        let shape = classify_credentials(&bundle);
        match shape {
            // Both headless-safe: the api-token exchange and the synchronous
            // `Credentials.auth` need no browser, so they run under every
            // capability mode (including `None`).
            CredentialShape::AccessToken
            | CredentialShape::ApiToken
            | CredentialShape::UsernameAndPassword => {
                let mut events = vec![Ok(AuthEvent::Progress {
                    message: match shape {
                        CredentialShape::AccessToken => {
                            "Authorizing with Nucleus using the supplied access token".into()
                        }
                        CredentialShape::ApiToken => {
                            "Authenticating with Nucleus via SOWS discovery + ConnLib".into()
                        }
                        _ => "Authenticating with Nucleus via SOWS Credentials.auth".into(),
                    },
                })];
                match race_cancel(cancel.as_ref(), self.handshake_for_bundle(&bundle)).await {
                    Ok(output) => {
                        let effective = credentials_with_session(&bundle, &output.session);
                        if !install_session_if_current(
                            &self.shared,
                            output,
                            effective.clone(),
                            InstallKind::Identity,
                            Some(expected_gen),
                            fallback_cancel,
                        ) {
                            events.push(Ok(AuthEvent::Failed {
                                error: Error::new(
                                    ErrorCode::AuthCancelled,
                                    "Nucleus interactive authentication was superseded",
                                ),
                            }));
                        } else {
                            events.push(Ok(AuthEvent::Succeeded {
                                connection: Box::new(connection),
                                credentials: Some(effective),
                            }));
                        }
                    }
                    Err(error) => {
                        // A failed re-authentication tears the old session down.
                        // For a cancelled fallback attempt the set fences dispatch
                        // and the retry can use the current generation.
                        clear_session_if_current(&self.shared, expected_gen, fallback_cancel);
                        events.push(Ok(AuthEvent::Failed { error }));
                    }
                }
                Ok(Box::new(events.into_iter()))
            }
            CredentialShape::InteractiveAuth => {
                if matches!(capability, InteractiveAuthCapability::None) {
                    return Err(Error::new(
                        ErrorCode::AuthRequired,
                        "Interactive sign-in is disabled in this session, so the \
                         URL-based Nucleus sign-in flow is unavailable. Enable browser \
                         or headless interactive auth, or set credentials in TOML.",
                    ));
                }
                Ok(spawn_interactive_auth_stream(
                    self.shared.clone(),
                    connection,
                    cancel,
                    expected_gen,
                ))
            }
            CredentialShape::Missing if !matches!(capability, InteractiveAuthCapability::None) => {
                Ok(spawn_interactive_auth_stream(
                    self.shared.clone(),
                    connection,
                    cancel,
                    expected_gen,
                ))
            }
            // A malformed bundle never launches SSO (that would sign in as an
            // identity it can't validate); surface the honest `AuthRequired`.
            // Reached only if `obtain` was bypassed — belt-and-suspenders with
            // its own `Partial` refusal.
            CredentialShape::Partial => Ok(Box::new(
                synthesize_auth_events(connection, Some(&bundle)).into_iter(),
            )),
            CredentialShape::Missing => {
                // No credentials and no interactive capability: nothing can
                // drive a handshake — surface the honest `AuthRequired`
                // failure event (never a synthesized `Succeeded`).
                Ok(Box::new(
                    synthesize_auth_events(connection, Some(&bundle)).into_iter(),
                ))
            }
        }
    }

    async fn persist_stored_credentials(
        &self,
        credentials: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
        expected_identity_gen: u64,
    ) -> Result<PersistOutcome> {
        let token = match refresh_token(credentials)? {
            RefreshToken::Present(token) => token,
            RefreshToken::Clear | RefreshToken::Absent => {
                return Ok(PersistOutcome::NotPersistable);
            }
        };
        // Staging precedes publication everywhere, including refresh. Await it
        // before taking the synchronous fence used by identity installation.
        let mut staged = self.staged.lock().await;
        let _publishing = self
            .shared
            .publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.identity_gen() != expected_identity_gen {
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "this credential was superseded by a newer sign-in for the same \
                 connection before it could be stored",
            ));
        }
        // Nucleus needs a handshake to rebuild its live transport, so only the
        // refresh lineage is durable. ConnectionSet holds the host refresh lock.
        let pair = oauth_secret_store::StoredPair {
            refresh_token: token.to_owned(),
            access_token: String::new(),
            access_expires_at: None,
            refresh_expires_at: None,
            generation: 0,
            sign_in_generation: 0,
        };
        // Read the authoritative preserved marker before writing. A failed
        // read then cannot leave a successful durable write untagged locally.
        let preserved_sign_in =
            if kind == WriteKind::Rotation && matches!(expected, Expect::Generation(_)) {
                oauth_secret_store::read_pair(
                    NUCLEUS_KIND,
                    KEYRING_BACKEND_KIND,
                    &self.config.stable_id,
                )?
                .map(|pair| pair.sign_in_generation)
            } else {
                None
            };
        let write_pair = match kind {
            WriteKind::SignIn => oauth_secret_store::write_sign_in_if_unchanged,
            WriteKind::Rotation => oauth_secret_store::write_pair_if_unchanged,
        };
        let outcome = match write_pair(
            NUCLEUS_KIND,
            KEYRING_BACKEND_KIND,
            &self.config.stable_id,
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
        };
        if let PersistOutcome::Written { generation } | PersistOutcome::Unchanged { generation } =
            &outcome
        {
            let marker = SecretValue::Bytes(SecretBytes(
                preserved_sign_in
                    .unwrap_or(*generation)
                    .to_string()
                    .into_bytes(),
            ));
            if let Some((candidate, _)) = staged.as_mut()
                && same_credentials(candidate, credentials)
            {
                candidate
                    .fields
                    .insert(SIGN_IN_GENERATION_FIELD.into(), marker.clone());
            }
            // Refresh and interactive success may already have installed this
            // candidate. Never attach its marker to a different live bundle.
            if let Ok(mut live) = self.shared.credentials.lock()
                && same_credentials(&live, credentials)
            {
                live.fields.insert(SIGN_IN_GENERATION_FIELD.into(), marker);
            }
        }
        // Retire the server-hostname orphan best-effort under the caller's lock.
        let _ = oauth_secret_store::delete_pair(
            NUCLEUS_KIND,
            KEYRING_BACKEND_KIND,
            &ConnectionId(self.config.server.clone()),
        );
        Ok(outcome)
    }

    async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
        Ok(oauth_secret_store::read_pair(
            NUCLEUS_KIND,
            KEYRING_BACKEND_KIND,
            &self.config.stable_id,
        )?
        .map(|pair| StoredCredentials {
            credentials: pair.to_bundle(),
            generation: pair.generation,
        }))
    }

    async fn delete_credentials(&self) -> Result<()> {
        oauth_secret_store::delete_pair(
            NUCLEUS_KIND,
            KEYRING_BACKEND_KIND,
            &self.config.stable_id,
        )?;
        let _ = oauth_secret_store::delete_pair(
            NUCLEUS_KIND,
            KEYRING_BACKEND_KIND,
            &ConnectionId(self.config.server.clone()),
        );
        Ok(())
    }

    async fn purge_credentials(&self) -> Result<()> {
        self.delete_credentials().await?;
        if let Ok(mut credentials) = self.shared.credentials.lock() {
            credentials.fields.remove("oauth");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex, OnceLock, TryLockError};
    use std::time::{Duration, Instant};

    use ovstorage_plugin::connection::{
        ConnectionAuthDriver as _, Expect, PersistOutcome, WriteKind,
    };
    use ovstorage_plugin::ffi;
    use ovstorage_plugin::oauth_secret_store::{StoredPair, oauth_bundle};
    use ovstorage_plugin::{
        ConfigValue, ConnectionId, ConnectionRequest, ErrorCode, SecretBundle, SecretBytes,
    };

    use super::{KEYRING_BACKEND_KIND, NUCLEUS_KIND, NucleusDriver};
    use crate::backend::session::{NucleusShared, RefreshToken, refresh_token};
    use crate::config::NucleusConfig;

    type Key = (String, String, String);
    type RefreshLocks = HashMap<(String, String), Arc<Mutex<()>>>;

    pub(crate) struct StubHost {
        secrets: Mutex<HashMap<Key, SecretBytes>>,
        refresh_locks: Mutex<RefreshLocks>,
        fail_next_try_lock: Mutex<HashSet<String>>,
    }

    impl StubHost {
        pub(crate) fn fail_next_try_lock(&self, stable: &ConnectionId) {
            self.fail_next_try_lock
                .lock()
                .unwrap()
                .insert(stable.0.clone());
        }

        /// The keyring, poisoned or not. A test that fails while holding this
        /// guard poisons the lock, and the callbacks below are `extern "C"`,
        /// which cannot unwind: a panic there aborts the whole test binary and
        /// takes the failing assertion's message with it. Recovering the map
        /// keeps one failing test reported as one failing test.
        fn secrets(&self) -> std::sync::MutexGuard<'_, HashMap<Key, SecretBytes>> {
            self.secrets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    static HOST: OnceLock<&'static StubHost> = OnceLock::new();

    pub(crate) fn registered_host() -> &'static StubHost {
        HOST.get_or_init(|| {
            let host = Box::leak(Box::new(StubHost {
                secrets: Mutex::new(HashMap::new()),
                refresh_locks: Mutex::new(HashMap::new()),
                fail_next_try_lock: Mutex::default(),
            }));
            let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
                struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
                host_state: std::ptr::from_ref(host) as *mut core::ffi::c_void,
                secret_get,
                secret_put,
                secret_delete,
                auth_refresh_lock_with_refresh,
                host_kind: ffi::HostKindV1::Library as u32,
                log,
                metrics: std::ptr::null(),
                counter: None,
                tracer: std::ptr::null(),
                auth_refresh_lock_try_with_refresh: Some(auth_refresh_lock_try_with_refresh),
                token_rotated: None,
            }));
            // SAFETY: both the callback table and its state are leaked for the
            // lifetime of this test process.
            unsafe { ovstorage_plugin::marshal::register_host(callbacks) };
            host
        })
    }

    /// Prepare a test connection's config so its keyring behavior does not
    /// depend on which tests ran before it.
    ///
    /// The stub host is process-wide and cannot be unregistered, so every
    /// test connection runs with it registered, and a persistence id unique to
    /// the call gives the connection a keyring entry of its own: one test's
    /// stored pair is never adopted by another. A config that names its own
    /// persistence id keeps it.
    pub(crate) fn isolate_test_connection(config: &mut HashMap<String, ConfigValue>) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        registered_host();
        config.entry("persistence_id".into()).or_insert_with(|| {
            ConfigValue::String(format!(
                "test-connection-{}",
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ))
        });
    }

    unsafe fn key_from_ffi(key: *const ffi::SecretKey) -> Key {
        unsafe {
            let key = &*key;
            let read = |value: &ffi::Str| {
                std::str::from_utf8(std::slice::from_raw_parts(
                    value.ptr as *const u8,
                    value.len,
                ))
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

    unsafe extern "C" fn secret_get(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        out_value: *mut ffi::Optional<ffi::SecretBytes>,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*(state as *const StubHost);
            let key = key_from_ffi(key);
            let value = host.secrets().get(&key).cloned();
            std::ptr::write(
                out_value,
                value.map_or_else(ffi::Optional::none, |secret| {
                    ffi::Optional::some(ovstorage_plugin::marshal::descriptor::secret_bytes_to_ffi(
                        secret,
                    ))
                }),
            );
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_put(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        value: *const ffi::SecretBytes,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*(state as *const StubHost);
            let bytes = std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
            host.secrets().insert(key_from_ffi(key), SecretBytes(bytes));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_delete(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*(state as *const StubHost);
            host.secrets().remove(&key_from_ffi(key));
            std::ptr::null_mut()
        }
    }

    unsafe fn refresh_lock_from_ffi(
        state: *mut core::ffi::c_void,
        backend_kind: *const ffi::Str,
        connection_id: *const ffi::ConnectionId,
    ) -> Arc<Mutex<()>> {
        unsafe {
            let host = &*(state as *const StubHost);
            let key = (
                ovstorage_plugin::marshal::primitive::str_borrow(&*backend_kind)
                    .unwrap()
                    .to_owned(),
                ovstorage_plugin::marshal::primitive::str_borrow(&(*connection_id).id)
                    .unwrap()
                    .to_owned(),
            );
            Arc::clone(
                host.refresh_locks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(key)
                    .or_default(),
            )
        }
    }

    fn poisoned_refresh_lock_error() -> *mut ffi::Error {
        ffi::abi_alloc::abi_box(ovstorage_plugin::marshal::error::to_ffi(
            &ovstorage_plugin::Error::new(ErrorCode::Internal, "test refresh lock poisoned"),
        ))
    }

    unsafe extern "C" fn auth_refresh_lock_with_refresh(
        state: *mut core::ffi::c_void,
        backend_kind: *const ffi::Str,
        connection_id: *const ffi::ConnectionId,
        _freshness_window_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        let lock = unsafe { refresh_lock_from_ffi(state, backend_kind, connection_id) };
        let Ok(_guard) = lock.lock() else {
            return poisoned_refresh_lock_error();
        };
        unsafe { refresh_fn(refresh_state) }
    }

    unsafe extern "C" fn auth_refresh_lock_try_with_refresh(
        state: *mut core::ffi::c_void,
        backend_kind: *const ffi::Str,
        connection_id: *const ffi::ConnectionId,
        _freshness_window_ms: u64,
        lock_timeout_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
        out_acquired: *mut bool,
    ) -> *mut ffi::Error {
        unsafe { *out_acquired = false };
        let host = unsafe { &*state.cast::<StubHost>() };
        let stable =
            unsafe { ovstorage_plugin::marshal::primitive::str_borrow(&(*connection_id).id) }
                .unwrap();
        if host.fail_next_try_lock.lock().unwrap().remove(stable) {
            return ffi::abi_alloc::abi_box(ovstorage_plugin::marshal::error::to_ffi(
                &ovstorage_plugin::Error::new(
                    ErrorCode::CredentialUnavailable,
                    "test store lock unavailable",
                ),
            ));
        }
        let lock = unsafe { refresh_lock_from_ffi(state, backend_kind, connection_id) };
        let timeout = Duration::from_millis(lock_timeout_ms);
        let started = Instant::now();
        let _guard = loop {
            match lock.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::WouldBlock) => {
                    let remaining = timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return std::ptr::null_mut();
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(1)));
                }
                Err(TryLockError::Poisoned(_)) => return poisoned_refresh_lock_error(),
            }
        };
        unsafe { *out_acquired = true };
        unsafe { refresh_fn(refresh_state) }
    }

    unsafe extern "C" fn log(
        _state: *mut core::ffi::c_void,
        _level: u8,
        _target: *const ffi::Str,
        _message: *const ffi::Str,
    ) {
    }

    const SHARED_SERVER: &str = "same.example";

    /// A driver whose connection also carries a durable account discriminator,
    /// the setting that keeps two same-server connections apart.
    fn driver_with_persistence_id(display_name: &str, persistence_id: &str) -> NucleusDriver {
        driver_with_persistence_id_on(SHARED_SERVER, display_name, persistence_id)
    }

    fn driver_with_persistence_id_on(
        server: &str,
        display_name: &str,
        persistence_id: &str,
    ) -> NucleusDriver {
        let request = ConnectionRequest {
            backend_kind: NUCLEUS_KIND.into(),
            config: HashMap::from([
                ("server".into(), ConfigValue::String(server.into())),
                (
                    "persistence_id".into(),
                    ConfigValue::String(persistence_id.into()),
                ),
            ]),
            credentials: SecretBundle::default(),
            persist: true,
            display_name: Some(display_name.into()),
        };
        let config = NucleusConfig::from_request(&request).unwrap();
        NucleusDriver::new(NucleusShared::new(config, request.credentials))
    }

    fn key(connection_id: &ConnectionId) -> Key {
        (
            KEYRING_BACKEND_KIND.into(),
            connection_id.0.clone(),
            "oauth_pair".into(),
        )
    }

    /// A live session carrying `refresh`, as a handshake produces.
    fn live_session(principal: &str, refresh: Option<&str>) -> crate::handshake::NucleusSession {
        crate::handshake::NucleusSession {
            access_token: format!("{principal}-access"),
            refresh_token: refresh.map(str::to_owned),
            tokens_url: "https://same.example/tokens".into(),
            principal: principal.into(),
        }
    }

    fn mock_ops() -> std::sync::Arc<dyn crate::ops::NucleusOps> {
        std::sync::Arc::new(crate::ops::RuntimeOps::new(
            crate::test_support::MockTransportHandle::new(std::sync::Arc::new(
                crate::test_support::MockTransport::new(),
            )),
        ))
    }

    fn publish_identity(driver: &NucleusDriver, principal: &str, refresh: Option<&str>) {
        let session = live_session(principal, refresh);
        let credentials =
            crate::backend::session::credentials_with_session(&SecretBundle::default(), &session);
        assert!(crate::backend::session::install_handshake_output(
            &driver.shared,
            mock_ops(),
            None,
            session,
            credentials,
            crate::backend::session::InstallKind::Identity,
            None,
        ));
    }

    fn stored_pair(driver: &NucleusDriver) -> StoredPair {
        StoredPair::decode(&registered_host().secrets()[&key(&driver.config.stable_id)].0)
            .expect("a complete pair is stored under the stable id")
    }

    fn test_connection(id: &str) -> ovstorage_plugin::Connection {
        ovstorage_plugin::Connection {
            id: ConnectionId(id.into()),
            backend_kind: NUCLEUS_KIND.into(),
            display_name: id.into(),
            source: ovstorage_plugin::ConnectionSource::Static {
                layer: ovstorage_plugin::ConfigLayer::Programmatic,
            },
            capabilities: crate::backend::spi::native_capabilities(),
            current_addresses: Vec::new(),
            auth_state: ovstorage_plugin::ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: ovstorage_plugin::UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    #[tokio::test]
    async fn a_local_sign_in_recovers_through_its_session_and_keeps_explicit_credentials() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ovstorage_plugin::connection::ConnectionSet;
        use ovstorage_plugin::{ConnectionAuthState, Error, oauth_secret_store};

        registered_host();
        for (scope, fields, peer_rotation) in [
            (
                "local-api-token",
                vec![("api_token", "alice-api-token")],
                false,
            ),
            (
                "local-api-token-rotated",
                vec![("api_token", "alice-api-token")],
                true,
            ),
            (
                "local-password",
                vec![("username", "alice"), ("password", "alice-password")],
                false,
            ),
            (
                "local-password-rotated",
                vec![("username", "alice"), ("password", "alice-password")],
                true,
            ),
        ] {
            let driver = Arc::new(driver_with_persistence_id(scope, scope));
            let explicit = SecretBundle {
                fields: fields
                    .into_iter()
                    .map(|(name, value)| {
                        (
                            name.into(),
                            ovstorage_plugin::SecretValue::Bytes(SecretBytes(
                                value.as_bytes().to_vec(),
                            )),
                        )
                    })
                    .collect(),
            };
            *driver.shared.handshake_override.lock().unwrap() = Some(Arc::new(|| {
                Ok(crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("alice", Some("initial-refresh")),
                })
            }));
            let warm_calls = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&warm_calls);
            *driver.shared.warm_continue_override.lock().unwrap() = Some(Arc::new(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
                Err(Error::new(
                    ErrorCode::Transient,
                    "warm discovery unavailable",
                ))
            }));
            let refresh_calls = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&refresh_calls);
            let expected_explicit = explicit.clone();
            // This seam is inside the existing-session branch, after sign-in
            // classification, so taking warm continuation cannot satisfy it.
            *driver.shared.session_refresh_override.lock().unwrap() =
                Some(Arc::new(move |bundle, prior| {
                    let call = observed.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(prior.tokens_url, "https://same.example/tokens");
                    assert_eq!(prior.principal, "alice");
                    let expected_refresh = if call == 0 {
                        if peer_rotation {
                            "peer-rotation"
                        } else {
                            "initial-refresh"
                        }
                        .to_owned()
                    } else {
                        format!("refreshed-{}", call - 1)
                    };
                    assert_eq!(
                        prior.refresh_token.as_deref(),
                        Some(expected_refresh.as_str())
                    );
                    for (name, value) in &expected_explicit.fields {
                        assert_eq!(bundle.fields.get(name), Some(value));
                    }
                    Ok(crate::handshake::HandshakeOutput {
                        ops: mock_ops(),
                        lft: None,
                        session: live_session("alice", Some(&format!("refreshed-{call}"))),
                    })
                }));
            let set = Arc::new(ConnectionSet::new(Default::default()));
            let connection = test_connection(scope);
            let id = connection.id.clone();
            assert!(matches!(
                set.add_connection(connection, Arc::clone(&driver), explicit.clone(), None)
                    .await
                    .unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            let sign_in = stored_pair(&driver).sign_in_generation;
            assert_eq!(
                oauth_secret_store::sign_in_generation_of(
                    &driver.shared.credentials.lock().unwrap()
                ),
                Some(sign_in),
                "activation must carry the marker assigned after the handshake"
            );
            if peer_rotation {
                // A same-sign-in rotation before the first 401 must not make
                // differing refresh tokens look like another account's sign-in.
                let peer = driver_with_persistence_id(scope, scope);
                peer.persist_stored_credentials(
                    &oauth_bundle("", Some("peer-rotation"), None),
                    Expect::Generation(stored_pair(&driver).generation),
                    WriteKind::Rotation,
                    peer.identity_gen(),
                )
                .await
                .unwrap();
                assert_eq!(stored_pair(&driver).sign_in_generation, sign_in);
            }
            for expected_calls in 1..=2 {
                let operations = AtomicUsize::new(0);
                set.with_recovery(&id, || {
                    let rejected = operations.fetch_add(1, Ordering::SeqCst) == 0;
                    async move {
                        if rejected {
                            Err(Error::new(ErrorCode::AuthExpired, "401"))
                        } else {
                            Ok(())
                        }
                    }
                })
                .await
                .unwrap();
                assert_eq!(operations.load(Ordering::SeqCst), 2);
                assert_eq!(refresh_calls.load(Ordering::SeqCst), expected_calls);
                assert_eq!(warm_calls.load(Ordering::SeqCst), 0);
                for credentials in [
                    set.credentials(&id).unwrap(),
                    driver.shared.credentials.lock().unwrap().clone(),
                ] {
                    for (name, value) in &explicit.fields {
                        assert_eq!(credentials.fields.get(name), Some(value));
                    }
                    assert_eq!(
                        oauth_secret_store::sign_in_generation_of(&credentials),
                        Some(sign_in)
                    );
                }
                assert_eq!(stored_pair(&driver).sign_in_generation, sign_in);
                assert!(matches!(
                    set.auth_state(&id),
                    Some(ConnectionAuthState::Authenticated { .. })
                ));
                assert_eq!(set.persist_debt(&id), Some(false));
            }
        }
    }

    #[tokio::test]
    async fn an_observer_adopts_a_peer_sign_in_but_not_each_refresh_rotation() {
        assert_observer_adopts_peer_identity(false).await;
    }

    #[tokio::test]
    async fn an_observer_adopts_a_peer_replacement_but_not_each_refresh_rotation() {
        assert_observer_adopts_peer_identity(true).await;
    }

    async fn assert_observer_adopts_peer_identity(explicit_replacement: bool) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use ovstorage_plugin::ConnectionAuthState;
        use ovstorage_plugin::connection::{ConnectionSet, ConnectionSetConfig};

        registered_host();
        let scope = if explicit_replacement {
            "observed-replacement"
        } else {
            "observed-sign-in"
        };
        let driver = Arc::new(driver_with_persistence_id(scope, scope));
        let peer = Arc::new(driver_with_persistence_id(scope, scope));
        assert_eq!(driver.stable_id(), peer.stable_id());
        *driver.shared.handshake_override.lock().unwrap() = Some(Arc::new(|| {
            Ok(crate::handshake::HandshakeOutput {
                ops: mock_ops(),
                lft: None,
                session: live_session("alice", Some("alice-successor")),
            })
        }));
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
            min_refresh_delay: Duration::from_millis(10),
            refresh_freshness_window: Duration::ZERO,
            ..Default::default()
        }));
        let connection = test_connection("observing-alice");
        let id = connection.id.clone();
        let alice_credentials = SecretBundle {
            fields: HashMap::from([(
                "api_token".into(),
                ovstorage_plugin::SecretValue::Bytes(SecretBytes(b"alice-api-token".to_vec())),
            )]),
        };
        assert!(matches!(
            set.add_connection(connection, Arc::clone(&driver), alice_credentials, None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated {
                expires_at: None,
                ..
            }
        ));
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "alice"
        );
        let alice_sign_in = stored_pair(&driver).sign_in_generation;
        let refreshes = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&refreshes);
        *driver.shared.warm_continue_override.lock().unwrap() = Some(Arc::new(move |refresh| {
            assert_eq!(refresh, "bob-rt");
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(crate::handshake::HandshakeOutput {
                ops: mock_ops(),
                lft: None,
                session: live_session("bob", Some("bob-successor")),
            })
        }));

        let peer_refreshes = Arc::new(AtomicUsize::new(0));
        let peer_observer = if explicit_replacement {
            // A conditional credential replacement must publish a distinct
            // sign-in while the peer's existing session remains observable.
            *peer.shared.warm_continue_override.lock().unwrap() = Some(Arc::new(|refresh| {
                assert_eq!(refresh, "alice-successor");
                Ok(crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("alice", Some("alice-peer-successor")),
                })
            }));
            let observed = Arc::clone(&peer_refreshes);
            *peer.shared.refresh_override.lock().unwrap() = Some(Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
                Err(ovstorage_plugin::Error::new(
                    ErrorCode::Transient,
                    "unexpected refresh of the sign-in initiator's session",
                ))
            }));
            let peer_set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
                min_refresh_delay: Duration::from_millis(10),
                refresh_freshness_window: Duration::ZERO,
                ..Default::default()
            }));
            let peer_connection = test_connection("peer-bob");
            let peer_id = peer_connection.id.clone();
            assert!(matches!(
                peer_set
                    .add_connection(
                        peer_connection,
                        Arc::clone(&peer),
                        SecretBundle::default(),
                        None
                    )
                    .await
                    .unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            *peer.shared.handshake_override.lock().unwrap() = Some(Arc::new(|| {
                Ok(crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("bob", Some("bob-rt")),
                })
            }));
            let bob_credentials = SecretBundle {
                fields: HashMap::from([(
                    "api_token".into(),
                    ovstorage_plugin::SecretValue::Bytes(SecretBytes(b"bob-api-token".to_vec())),
                )]),
            };
            assert!(matches!(
                peer_set
                    .update_credentials(&peer_id, bob_credentials, None)
                    .await
                    .unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            let peer_ops = peer.shared.ops.lock().unwrap().clone().unwrap();
            Some((peer_set, peer_id, peer_ops))
        } else {
            // Interactive sign-in writes unconditionally after it establishes
            // Bob. Its new sign-in must replace a still-working Alice session.
            peer.persist_stored_credentials(
                &oauth_bundle("", Some("bob-rt"), None),
                Expect::Any,
                WriteKind::SignIn,
                peer.identity_gen(),
            )
            .await
            .unwrap();
            None
        };
        let bob_sign_in = stored_pair(&driver).sign_in_generation;
        assert!(bob_sign_in > alice_sign_in);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !set.credentials(&id).is_some_and(|credentials| {
                matches!(
                    refresh_token(&credentials),
                    Ok(RefreshToken::Present("bob-successor"))
                )
            }) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a working observer must establish the peer sign-in's session");
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "bob"
        );
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);
        assert!(
            !driver
                .shared
                .credentials
                .lock()
                .unwrap()
                .fields
                .contains_key("api_token"),
            "Alice's API token must not survive as Bob's fallback"
        );
        assert!(
            !set.credentials(&id)
                .unwrap()
                .fields
                .contains_key("api_token")
        );
        assert_eq!(stored_pair(&driver).refresh_token, "bob-successor");
        assert_eq!(stored_pair(&driver).sign_in_generation, bob_sign_in);

        // A peer's ordinary rotations change the durable revision while
        // retaining the sign-in. Import them without replacing Bob's session.
        for refresh in [
            "bob-successor",
            "bob-peer-rotation-1",
            "bob-peer-rotation-2",
        ] {
            if refresh != "bob-successor" {
                let generation = stored_pair(&driver).generation;
                peer.persist_stored_credentials(
                    &oauth_bundle("", Some(refresh), None),
                    Expect::Generation(generation),
                    WriteKind::Rotation,
                    peer.identity_gen(),
                )
                .await
                .unwrap();
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while !set.credentials(&id).is_some_and(|credentials| {
                    matches!(refresh_token(&credentials), Ok(RefreshToken::Present(token)) if token == refresh)
                }) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("a working observer must import the peer's refresh rotation");
            if let Some((peer_set, peer_id, peer_ops)) = &peer_observer {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !peer_set.credentials(peer_id).is_some_and(|credentials| {
                        matches!(refresh_token(&credentials), Ok(RefreshToken::Present(token)) if token == refresh)
                    }) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the sign-in initiator must observe each rotation too");
                assert_eq!(peer_refreshes.load(Ordering::SeqCst), 0);
                assert!(matches!(
                    peer_set.auth_state(peer_id),
                    Some(ConnectionAuthState::Authenticated { .. })
                ));
                let session = peer.shared.session.lock().unwrap();
                let session = session.as_ref().unwrap();
                assert_eq!(session.principal, "bob");
                assert_eq!(session.access_token, "bob-access");
                assert_eq!(session.refresh_token.as_deref(), Some("bob-rt"));
                assert!(Arc::ptr_eq(
                    peer_ops,
                    peer.shared.ops.lock().unwrap().as_ref().unwrap()
                ));
            }
            assert_eq!(refreshes.load(Ordering::SeqCst), 1);
            assert_eq!(stored_pair(&driver).sign_in_generation, bob_sign_in);
            assert_eq!(
                driver
                    .shared
                    .session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .principal,
                "bob"
            );
        }
        assert_eq!(set.persist_debt(&id), Some(false));
    }

    #[tokio::test]
    async fn refused_tokens_discovery_preserves_the_stored_fallback_sign_in() {
        use crate::fallback::NucleusFallback;
        use crate::test_support::{CannedResponse, MockTransport, MockTransportHandle, RawFrame};
        use futures::FutureExt as _;
        use ovstorage_plugin::ConnectionAuthState;
        use ovstorage_plugin::connection::ConnectionSet;
        use serde_json::json;

        registered_host();
        let request = NucleusFallback::connection_request("refused-tokens-discovery.invalid");
        let mut config = NucleusConfig::from_request(&request).unwrap();
        config.signed_in_fallback = true;
        let shared = NucleusShared::new(config.clone(), request.credentials);
        let driver = Arc::new(NucleusDriver::new(Arc::clone(&shared)));
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("stored-refresh"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let original = stored_pair(&driver);
        let discovery = Arc::new(MockTransport::new());
        discovery.enqueue(CannedResponse {
            interface: "DiscoverySearch".into(),
            method: "find".into(),
            frames: vec![RawFrame::from_json(&json!({
                "found": true,
                "transport": {
                    "name": "websocket",
                    "params": json!({ "url": "wss://metadata.google.internal/tokens" }).to_string(),
                    "meta": {}
                }
            }))],
        });
        let transport = Arc::clone(&discovery);
        *shared.warm_continue_override.lock().unwrap() = Some(Arc::new(move |refresh| {
            crate::handshake::warm_continue_from_discovery(
                &config,
                MockTransportHandle::new(Arc::clone(&transport)),
                refresh.to_owned(),
            )
            .now_or_never()
            .expect("mock discovery reply is ready")
        }));
        let set = Arc::new(ConnectionSet::new(Default::default()));
        let state = set
            .add_connection(
                test_connection("refused-tokens-discovery"),
                Arc::clone(&driver),
                SecretBundle::default(),
                None,
            )
            .await
            .unwrap();
        let ConnectionAuthState::AwaitingAuth {
            last_attempt: Some(attempt),
            ..
        } = state
        else {
            panic!("warm continuation must report the discovery refusal");
        };
        assert_eq!(attempt.error.unwrap().code(), ErrorCode::PreconditionFailed);
        assert_eq!(discovery.requests().len(), 1);
        assert!(!shared.has_session());
        assert_eq!(stored_pair(&driver), original);
    }

    #[tokio::test]
    async fn peer_sign_in_rebuilds_a_session_after_failed_warm_continuation() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use ovstorage_plugin::ConnectionAuthState;
        use ovstorage_plugin::connection::{ConnectionSet, ConnectionSetConfig};

        registered_host();
        let driver = Arc::new(driver_with_persistence_id("failed-warm", "failed-warm"));
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("initial-rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        *driver.shared.warm_continue_override.lock().unwrap() = Some(Arc::new(move |token| {
            let call = observed.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                assert_eq!(token, "initial-rt");
                return Err(ovstorage_plugin::Error::new(
                    ErrorCode::Transient,
                    "temporary handshake failure",
                ));
            }
            assert_eq!(token, "peer-rt");
            Ok(crate::handshake::HandshakeOutput {
                ops: mock_ops(),
                lft: None,
                session: live_session("peer", Some("peer-successor")),
            })
        }));
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
            min_refresh_delay: Duration::from_millis(10),
            refresh_freshness_window: Duration::ZERO,
            ..Default::default()
        }));
        let connection = test_connection("failed-warm");
        let id = connection.id.clone();
        assert!(matches!(
            set.add_connection(
                connection,
                Arc::clone(&driver),
                SecretBundle::default(),
                None
            )
            .await
            .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert!(!driver.shared.has_session());
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("peer-rt"), None),
                Expect::Any,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(
                set.auth_state(&id),
                Some(ConnectionAuthState::Authenticated { .. })
            ) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a peer sign-in must build the missing session");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "peer"
        );
        assert_eq!(stored_pair(&driver).refresh_token, "peer-successor");
        assert!(matches!(
            refresh_token(&set.credentials(&id).unwrap()).unwrap(),
            RefreshToken::Present("peer-successor")
        ));
        assert_eq!(set.persist_debt(&id), Some(false));
    }

    #[tokio::test]
    async fn a_cas_winner_builds_its_session_instead_of_activating_the_losing_candidate() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ovstorage_plugin::ConnectionAuthState;
        use ovstorage_plugin::connection::ConnectionSet;

        registered_host();
        let driver = Arc::new(driver_with_persistence_id("cas-session", "cas-session"));
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("bob-rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let alice_calls = Arc::new(AtomicUsize::new(0));
        let observed_alice = Arc::clone(&alice_calls);
        *driver.shared.handshake_override.lock().unwrap() = Some(Arc::new(move || {
            observed_alice.fetch_add(1, Ordering::SeqCst);
            Ok(crate::handshake::HandshakeOutput {
                ops: mock_ops(),
                lft: None,
                session: live_session("alice", Some("alice-rt")),
            })
        }));
        let bob_calls = Arc::new(AtomicUsize::new(0));
        let observed_bob = Arc::clone(&bob_calls);
        *driver.shared.warm_continue_override.lock().unwrap() = Some(Arc::new(move |token| {
            assert_eq!(token, "bob-rt");
            observed_bob.fetch_add(1, Ordering::SeqCst);
            Ok(crate::handshake::HandshakeOutput {
                ops: mock_ops(),
                lft: None,
                session: live_session("bob", Some("bob-successor")),
            })
        }));
        let set = Arc::new(ConnectionSet::new(Default::default()));
        let connection = test_connection("cas-session");
        let id = connection.id.clone();
        let supplied = SecretBundle {
            fields: HashMap::from([(
                "api_token".into(),
                ovstorage_plugin::SecretValue::Bytes(SecretBytes(b"alice-api-token".to_vec())),
            )]),
        };
        assert!(matches!(
            set.add_connection(connection, Arc::clone(&driver), supplied, None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(alice_calls.load(Ordering::SeqCst), 1);
        assert_eq!(bob_calls.load(Ordering::SeqCst), 1);
        assert!(driver.staged.lock().await.is_none());
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "bob"
        );
        assert_eq!(stored_pair(&driver).refresh_token, "bob-successor");
        assert!(matches!(
            refresh_token(&set.credentials(&id).unwrap()).unwrap(),
            RefreshToken::Present("bob-successor")
        ));
        assert_eq!(set.persist_debt(&id), Some(false));
    }

    #[tokio::test]
    async fn activation_rejects_a_staged_session_for_another_credential() {
        let driver = driver_with_persistence_id("mismatched-stage", "mismatched-stage");
        driver
            .stage_output(
                &SecretBundle::default(),
                crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("alice", Some("alice-rt")),
                },
            )
            .await
            .unwrap();
        let error = driver
            .activate(
                &oauth_bundle("", Some("bob-rt"), None),
                driver.identity_gen(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthCancelled);
        assert!(!driver.shared.has_session());
        assert!(driver.staged.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_superseded_refresh_preserves_the_new_identity_staging() {
        let driver = driver_with_persistence_id("staged-winner", "staged-winner");
        publish_identity(&driver, "alice", Some("alice-rt"));
        let stale_generation = driver.identity_gen();
        publish_identity(&driver, "bob", Some("bob-rt"));
        let credentials = driver
            .stage_output(
                &SecretBundle::default(),
                crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("bob", Some("bob-successor")),
                },
            )
            .await
            .unwrap();
        driver
            .refresh(
                &oauth_bundle("", Some("alice-rt"), None),
                None,
                stale_generation,
            )
            .await
            .unwrap();
        assert!(
            driver
                .activate(&credentials, driver.identity_gen())
                .await
                .unwrap()
        );
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .refresh_token
                .as_deref(),
            Some("bob-successor")
        );
    }

    #[tokio::test]
    async fn persistence_ids_separate_connections_sharing_a_display_name() {
        registered_host();
        let alice = driver_with_persistence_id("Storage", "alice-work");
        let bob = driver_with_persistence_id("Storage", "bob-work");
        assert_ne!(alice.config.stable_id, bob.config.stable_id);
        for (driver, token) in [(&alice, "alice-rt"), (&bob, "bob-rt")] {
            driver
                .persist_stored_credentials(
                    &oauth_bundle("", Some(token), None),
                    Expect::Absent,
                    WriteKind::SignIn,
                    driver.identity_gen(),
                )
                .await
                .unwrap();
        }
        alice.purge_credentials().await.unwrap();
        assert!(alice.load_stored_credentials().await.unwrap().is_none());
        assert_eq!(stored_pair(&bob).refresh_token, "bob-rt");
    }

    #[tokio::test]
    async fn a_rotation_advances_the_stored_pair() {
        registered_host();
        let driver = driver_with_persistence_id("rotation", "rotation-scope");
        publish_identity(&driver, "alice", Some("rt-0"));
        assert!(matches!(
            driver
                .persist_stored_credentials(
                    &oauth_bundle("access-0", Some("rt-0"), Some(std::time::SystemTime::now())),
                    Expect::Absent,
                    WriteKind::SignIn,
                    driver.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        let pair = stored_pair(&driver);
        assert_eq!(pair.refresh_token, "rt-0");
        assert!(pair.access_token.is_empty());
        assert!(pair.access_expires_at.is_none());
        assert!(pair.refresh_expires_at.is_none());
        assert_eq!(pair.sign_in_generation, 1);

        let generation = driver.identity_gen();
        *driver.shared.refresh_override.lock().unwrap() = Some(std::sync::Arc::new(|| {
            Ok((mock_ops(), None, live_session("alice", Some("rt-1"))))
        }));
        let refreshed = driver
            .refresh(&pair.to_bundle(), None, generation)
            .await
            .unwrap();
        assert_eq!(driver.identity_gen(), generation);
        assert!(matches!(
            driver
                .persist_stored_credentials(
                    &refreshed.credentials,
                    Expect::Generation(1),
                    WriteKind::Rotation,
                    driver.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        assert_eq!(stored_pair(&driver).refresh_token, "rt-1");
        assert_eq!(
            stored_pair(&driver).sign_in_generation,
            pair.sign_in_generation
        );
        assert!(matches!(
            driver
                .persist_stored_credentials(
                    &refreshed.credentials,
                    Expect::Generation(2),
                    WriteKind::Rotation,
                    driver.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::Unchanged { generation: 2 }
        ));
    }

    #[tokio::test]
    async fn a_same_key_sign_in_replaces_the_pair_and_stale_writes_conflict() {
        registered_host();
        let alice = driver_with_persistence_id("same-key", "same-key");
        let bob = driver_with_persistence_id("same-key", "same-key");
        assert_eq!(alice.config.stable_id, bob.config.stable_id);
        publish_identity(&alice, "alice", Some("alice-rt"));
        let alice_bundle = oauth_bundle("", Some("alice-rt"), None);
        alice
            .persist_stored_credentials(
                &alice_bundle,
                Expect::Absent,
                WriteKind::SignIn,
                alice.identity_gen(),
            )
            .await
            .unwrap();
        publish_identity(&bob, "bob", Some("bob-rt"));
        assert!(matches!(
            bob.persist_stored_credentials(
                &oauth_bundle("", Some("bob-rt"), None),
                Expect::Any,
                WriteKind::SignIn,
                bob.identity_gen()
            )
            .await
            .unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        for expected in [Expect::Absent, Expect::Generation(1)] {
            let PersistOutcome::Conflict {
                stored: Some(stored),
            } = alice
                .persist_stored_credentials(
                    &alice_bundle,
                    expected,
                    WriteKind::Rotation,
                    alice.identity_gen(),
                )
                .await
                .unwrap()
            else {
                panic!("a stale writer must adopt the current pair")
            };
            assert_eq!(stored.generation, 2);
            assert!(matches!(
                refresh_token(&stored.credentials).unwrap(),
                RefreshToken::Present("bob-rt")
            ));
        }
        assert_eq!(stored_pair(&alice).refresh_token, "bob-rt");
        bob.delete_credentials().await.unwrap();
        assert!(matches!(
            alice
                .persist_stored_credentials(
                    &alice_bundle,
                    Expect::Generation(2),
                    WriteKind::Rotation,
                    alice.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::Conflict { stored: None }
        ));
    }

    #[tokio::test]
    async fn a_queued_flow_cannot_persist_after_a_newer_sign_in_won() {
        registered_host();
        let driver = driver_with_persistence_id("queued-flow", "queued-flow");
        publish_identity(&driver, "alice", Some("alice-rt"));
        let alice_generation = driver.identity_gen();
        publish_identity(&driver, "bob", Some("bob-rt"));
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("bob-rt"), None),
                Expect::Any,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        let error = driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("alice-rt"), None),
                Expect::Any,
                WriteKind::SignIn,
                alice_generation,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ovstorage_plugin::ErrorCode::AuthCancelled);
        assert_eq!(stored_pair(&driver).refresh_token, "bob-rt");
    }

    #[tokio::test]
    async fn a_warm_load_returns_a_refresh_only_pair_without_changing_the_live_session() {
        registered_host();
        let driver = driver_with_persistence_id("warm", "warm");
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("stored-rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        publish_identity(&driver, "bob", Some("live-rt"));
        let generation = driver.identity_gen();
        let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(loaded.generation, 1);
        let Some(ovstorage_plugin::SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        }) = loaded.credentials.fields.get("oauth")
        else {
            panic!("warm continuation carries OAuth credentials")
        };
        assert!(token.0.is_empty());
        assert_eq!(refresh.as_ref().unwrap().0, b"stored-rt");
        assert!(expires_at.is_none());
        assert_eq!(driver.identity_gen(), generation);
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .refresh_token
                .as_deref(),
            Some("live-rt")
        );
        assert!(matches!(
            driver
                .obtain(
                    &loaded.credentials,
                    ovstorage_plugin::connection::GrantPolicy::NonConsumingOnly,
                    None
                )
                .await
                .unwrap(),
            ovstorage_plugin::connection::Obtained::WouldConsume
        ));

        // The adopted empty-access pair requires a handshake; refresh installs
        // its result even when the stored lineage belongs to another principal.
        *driver.shared.refresh_override.lock().unwrap() = Some(std::sync::Arc::new(|| {
            Ok((mock_ops(), None, live_session("alice", Some("rotated-rt"))))
        }));
        let refreshed = driver
            .refresh(&loaded.credentials, None, generation)
            .await
            .unwrap();
        assert!(matches!(
            refresh_token(&refreshed.credentials).unwrap(),
            RefreshToken::Present("rotated-rt")
        ));
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "alice"
        );
    }

    #[tokio::test]
    async fn staged_replacement_persists_before_activation_and_fences_supersession() {
        registered_host();
        let driver = driver_with_persistence_id("staged-persist", "staged-persist");
        publish_identity(&driver, "alice", Some("alice-rt"));
        let generation = driver.identity_gen();
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("alice-rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                generation,
            )
            .await
            .unwrap();
        let credentials = driver
            .stage_output(
                &SecretBundle::default(),
                crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("bob", Some("bob-rt")),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "alice"
        );
        assert!(matches!(
            driver
                .persist_stored_credentials(
                    &credentials,
                    Expect::Generation(1),
                    WriteKind::SignIn,
                    generation
                )
                .await
                .unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));
        assert_eq!(stored_pair(&driver).refresh_token, "bob-rt");
        assert_eq!(stored_pair(&driver).sign_in_generation, 2);
        assert!(
            driver
                .activate_replacing(&credentials, generation)
                .await
                .unwrap()
        );
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "bob"
        );
        assert_eq!(
            driver
                .persist_stored_credentials(
                    &oauth_bundle("", Some("alice-rt"), None),
                    Expect::Generation(2),
                    WriteKind::Rotation,
                    generation,
                )
                .await
                .unwrap_err()
                .code(),
            ErrorCode::AuthCancelled
        );
        assert_eq!(stored_pair(&driver).refresh_token, "bob-rt");
    }

    #[tokio::test]
    async fn staging_accepts_a_different_principal() {
        let driver = driver_with_persistence_id("stage", "stage");
        publish_identity(&driver, "alice", Some("alice-rt"));
        let generation = driver.identity_gen();
        let credentials = driver
            .stage_output(
                &SecretBundle::default(),
                crate::handshake::HandshakeOutput {
                    ops: mock_ops(),
                    lft: None,
                    session: live_session("bob", Some("bob-rt")),
                },
            )
            .await
            .unwrap();
        assert!(
            driver
                .activate_staged(
                    &credentials,
                    generation,
                    crate::backend::session::InstallKind::Identity
                )
                .await
                .unwrap()
        );
        assert_eq!(
            driver
                .shared
                .session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .principal,
            "bob"
        );
    }

    #[tokio::test]
    async fn missing_refresh_tokens_do_not_delete_the_pair() {
        registered_host();
        let driver = driver_with_persistence_id("no-refresh", "no-refresh");
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        for credentials in [
            SecretBundle::default(),
            oauth_bundle("access", None, None),
            oauth_bundle("access", Some(""), None),
        ] {
            assert!(matches!(
                driver
                    .persist_stored_credentials(
                        &credentials,
                        Expect::Any,
                        WriteKind::SignIn,
                        driver.identity_gen()
                    )
                    .await
                    .unwrap(),
                PersistOutcome::NotPersistable
            ));
            assert_eq!(stored_pair(&driver).refresh_token, "rt");
        }
    }

    #[tokio::test]
    async fn legacy_fields_are_ignored_and_durable_deletion_clears_all_fields() {
        let host = registered_host();
        let driver = driver_with_persistence_id_on("orphan.example", "orphan", "orphan");
        let stable = driver.config.stable_id.clone();
        let legacy = ConnectionId(driver.config.server.clone());
        let field_key = |id: &ConnectionId, field: &str| {
            (KEYRING_BACKEND_KIND.into(), id.0.clone(), field.into())
        };
        for id in [&stable, &legacy] {
            for field in ["refresh_token", "identity_binding"] {
                host.secrets()
                    .insert(field_key(id, field), SecretBytes(b"legacy".to_vec()));
            }
        }
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        host.secrets()
            .insert(key(&legacy), SecretBytes(b"orphan-pair".to_vec()));
        driver
            .persist_stored_credentials(
                &oauth_bundle("", Some("rt"), None),
                Expect::Absent,
                WriteKind::SignIn,
                driver.identity_gen(),
            )
            .await
            .unwrap();
        for field in ["oauth_pair", "refresh_token", "identity_binding"] {
            assert!(!host.secrets().contains_key(&field_key(&legacy, field)));
            host.secrets()
                .insert(field_key(&legacy, field), SecretBytes(b"orphan".to_vec()));
        }
        publish_identity(&driver, "alice", Some("rt"));
        driver.purge_credentials().await.unwrap();
        for id in [&stable, &legacy] {
            for field in ["oauth_pair", "refresh_token", "identity_binding"] {
                assert!(!host.secrets().contains_key(&field_key(id, field)));
            }
        }
        assert!(
            !driver
                .shared
                .credentials
                .lock()
                .unwrap()
                .fields
                .contains_key("oauth")
        );
    }

    /// A caller-supplied `access_token` is replayable and non-renewable, so it
    /// must never share a bundle with an `oauth` refresh slot. Without the
    /// up-front refusal the warm-continue precedence block (which keys only on
    /// `api_token` / `username`+`password`) would treat such a bundle as
    /// refresh-token-only: `WouldConsume` under `NonConsumingOnly` and a
    /// warm-continue on the stale refresh token under `AllowConsuming`, never
    /// using the caller's access token. Both policies must instead refuse it.
    #[tokio::test]
    async fn access_token_beside_a_refresh_slot_is_refused_under_both_policies() {
        use ovstorage_plugin::{ErrorCode, SecretValue, connection::GrantPolicy};

        let driver = driver_with_persistence_id("access-token-plus-refresh", "atp-refresh");
        for policy in [GrantPolicy::NonConsumingOnly, GrantPolicy::AllowConsuming] {
            let mut creds = SecretBundle::default();
            creds.fields.insert(
                "access_token".into(),
                SecretValue::Bytes(SecretBytes(b"already-issued-token".to_vec())),
            );
            creds.fields.insert(
                "oauth".into(),
                SecretValue::OAuthToken {
                    token: SecretBytes(Vec::new()),
                    refresh: Some(SecretBytes(b"stale-refresh".to_vec())),
                    expires_at: None,
                },
            );
            let error = driver
                .obtain(&creds, policy, None)
                .await
                .expect_err("access_token beside a refresh slot must be rejected");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert!(
                error.message().contains("access_token"),
                "message names the offending shape: {}",
                error.message()
            );
        }
    }
}
