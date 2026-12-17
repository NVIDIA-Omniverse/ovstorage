// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! [`ConnectionSet`]: the generic, backend-agnostic connection-lifecycle
//! machinery a connection-owning backend layer embeds (RFC-0066 §2041-2065).
//! It owns the [`ConnectionAuthState`] machine and its
//! transitions, single-flight bring-up coalescing + failure cooldown,
//! per-connection credential state, one background-refresh task per
//! auth-bearing connection, the data-path invalidate-and-retry-once recovery
//! loop, secret persistence + cross-process refresh coalescing (through
//! `crate::marshal` host callbacks), and `ConnectionChange` emission. The
//! per-backend [`ConnectionAuthDriver`] supplies only the protocol verbs.
//!
//! ## Rotation-safety serialization
//!
//! Refresh-token grants on a rotating IdP must be serialized, or two concurrent
//! grants on one refresh token trip IdP reuse-detection and revoke the whole
//! token family. A successful cross-process lock attempt covers the reload,
//! grant, and persistence transaction:
//! - `coalesced_refresh` (the data-path / background grant) holds BOTH the
//!   per-`ConnectionId` in-process `bringup_lock` (via its callers) AND the
//!   stable-id-keyed cross-process `auth_refresh_lock`, and always reloads the
//!   keyring's persisted head under the lock so it observes a peer's completed
//!   rotation before granting.
//! - `add_connection` / `bring_up` / `update_credentials` drive `validate`
//!   through `validate_under_lock`, which holds the SAME stable-keyed
//!   cross-process lock (ZERO freshness window). A warm-continue / rotation seed
//!   refresh grant the driver drives inside `validate` — which reloads the
//!   keyring head and persists the successor under the lock — is therefore
//!   coalesced with `coalesced_refresh` and with peer processes / same-host
//!   sibling connections (distinct `ConnectionId`s, one stable id). `bring_up`
//!   reloads the persisted head under that lock so a re-validation never grants
//!   a stale in-memory token.
//!
//! The cross-process lock requires a registered host and stable id. A
//! multi-thread runtime drives the async grant with `block_in_place`; a
//! current-thread runtime retains the lock on a blocking worker while the
//! runtime drives the grant. After a timed-out attempt, a still-valid credential
//! remains usable without a reload, grant, or persistence. Expired or missing
//! access uses at most two acquisition attempts, including freshness skips,
//! then reports retryable refresh-lock contention. The acquisition windows
//! total at most 60 seconds. Initial validation parks with a retriable error,
//! and explicit updates return it. A completed interactive sign-in commits its
//! fresh credential in memory and defers persistence until coordination succeeds.
//! Hosts without the bounded callback use their legacy serialized callback,
//! whose acquisition has no time bound. Hostless embeddings and
//! connections without a stable id reload the secret store head in-process
//! without cross-process coalescing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use ovstorage_layer::ordered::{Emit, Ordered};
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use super::driver::{
    ConnectionAuthDriver, GrantPolicy, Obtained, PersistOutcome, ProbeOutcome, Refreshed,
    StoredCredentials, WriteKind,
};
use crate::marshal::{REFRESH_LOCK_ATTEMPTS, REFRESH_LOCK_TIMEOUT};
use crate::oauth_secret_store::{Expect, StoredPair, sign_in_generation_of};

/// The durable generation this connection has observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoredLineage {
    Never,
    Held(u64),
    /// The missing-store predicate: this connection held a generation and then
    /// read `Ok(None)`. A first read of an empty store remains `Never`.
    Lost,
}

#[derive(Debug)]
enum StoreView {
    NoLineage,
    Unchanged(StoredCredentials),
    Changed(StoredCredentials),
    Gone,
    ReadFailed(Error),
}

fn classify_store(read: Result<Option<StoredCredentials>>, stored: &StoredLineage) -> StoreView {
    match read {
        Err(error) => StoreView::ReadFailed(error),
        Ok(Some(pair)) if *stored == StoredLineage::Held(pair.generation) => {
            StoreView::Unchanged(pair)
        }
        Ok(Some(pair)) => StoreView::Changed(pair),
        Ok(None) if *stored == StoredLineage::Never => StoreView::NoLineage,
        Ok(None) => StoreView::Gone,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefreshIntent {
    /// Access needs replacement, including reactive backend rejection.
    Required,
    /// Observe the durable lineage without granting from memory while parked;
    /// keep working access when only its refresh token rotated.
    Observe,
    /// Resolve a CAS winner, even if it matches the recorded generation or a
    /// losing candidate left persistence debt. Always read the store first.
    Adopt,
}

#[derive(Debug)]
enum WakeOutcome {
    /// The boolean records whether persistence was handled by the wake routine,
    /// including exhausted writes that leave debt. Callers must not repeat it.
    Refreshed(Refreshed, bool),
    Adopted(StoredCredentials),
    /// A peer displaced a pending sign-in. Adoption owns the generation that
    /// quarantined the losing credential, not the wake's input generation.
    Superseded(StoredCredentials, u64),
    KeepServing(KeepReason),
    Failed(Error),
}

#[derive(Debug)]
enum KeepReason {
    /// No refresh transaction ran; retain the pre-attempt state.
    LockUnavailable,
    /// A parked connection still holds this generation; only a new pair can
    /// resume it without repeating the failed grant.
    Unchanged,
    Gone,
    ReadFailed(Error),
}

/// Whether a store operation must acquire the cross-process refresh lock.
#[derive(Clone, Copy)]
pub(crate) enum StoreLock {
    Acquire,
    Held,
}

fn expectation(stored: &StoredLineage) -> Expect {
    match stored {
        StoredLineage::Held(generation) => Expect::Generation(*generation),
        StoredLineage::Never | StoredLineage::Lost => Expect::Absent,
    }
}

struct PersistResult {
    /// `None` means the bounded write attempts failed and left persistence debt.
    outcome: Option<PersistOutcome>,
    /// A superseding peer is adopted against the quarantine's new generation.
    superseded_cred_gen: Option<u64>,
}

enum GrantOutcome {
    /// No transaction ran. Fresh validation and updates surface this cause;
    /// stored revalidation retains only a still-valid credential.
    Retained(Error),
    Obtained(Obtained),
    /// A fresh identity does not participate in durable OAuth storage. Retire
    /// the prior stored lineage only after verification and activation succeed.
    FreshNonPersistable(Obtained),
    /// A peer's durable pair won the conditional write. Adopt it after releasing
    /// the store lock, without verifying or activating the discarded grant.
    Adopted(StoredCredentials),
    /// A pending interactive sign-in was quarantined before peer adoption.
    Superseded(StoredCredentials, u64),
    /// The locked reread found a previously observed pair deleted by a peer.
    StoredGone,
}

/// Which durable-credential verb a purge issues. All retire the same
/// stable-id-keyed secret and so share one chokepoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DurablePurge {
    /// Retire the secret with the connection (removal / orphan cleanup).
    Delete,
    /// Retire a superseded durable identity, preserving the live credential and
    /// surfacing deletion failures so its owner can retry.
    Retire,
    /// Retire the durable head while the connection stays registered.
    Purge,
}

/// Whether a grant's input credentials are the caller's own (`Fresh`) or come
/// from durable storage (the secret store). Decided by CALL SITE, not by sniffing the
/// bundle shape: a stored-lineage input reloads the persisted head under the
/// cross-process lock before granting, so a stale in-memory predecessor left by
/// a prior rotation is never replayed into IdP reuse-detection.
/// `Fresh` also identifies the grant as caller-supplied to the driver.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lineage {
    /// The caller supplied these credentials to be used as-is (operator paste /
    /// rotation push / user-typed): do NOT reload the secret store head.
    Fresh,
    /// Warm-continue / bring-up / recovery: reload the persisted head under the
    /// lock so the grant consumes the latest rotation lineage.
    Stored,
}

/// The result of a locked obtain grant, plus the supersession fences captured at
/// grant start. Both cover the whole obtain→verify→activate window: `activate`
/// (identity_gen) and the set-side commit (cred_gen) discard rather than regress
/// the live cell / entry if a concurrent interactive success or refresh won.
struct GrantCommit {
    outcome: GrantOutcome,
    expected_identity_gen: u64,
    expected_cred_gen: u64,
    /// Lineage of the input credentials (decided by call site): a `Fresh`
    /// explicit update commits onto the live cell with REPLACE semantics
    /// (`activate_replacing`), a stored-lineage warm-continue / bring-up with MERGE
    /// semantics (`activate`).
    lineage: Lineage,
}
use crate::{
    AccessToken, AuthAttempt, AuthEvent, AuthEventStream, AuthReason, CancellationToken,
    Connection, ConnectionAuthState, ConnectionChange, ConnectionId, ConnectionSnapshot,
    ConnectionUpdateStream, Error, ErrorCode, InteractiveAuthCapability, Result, SecretBundle,
    SecretValue,
};

/// Tunables for a [`ConnectionSet`]. Defaults match the RFC: `refresh_skew` is
/// 60 s, `bringup_cooldown` is 10 s, and `max_auth_attempts` is 5 before
/// `AuthFailed`.
#[derive(Clone, Debug)]
pub struct ConnectionSetConfig {
    /// Wake the background refresh at `expires_at - refresh_skew`.
    pub refresh_skew: Duration,
    /// After a failed silent bring-up, reject re-attempts for this window
    /// (unless `force`d).
    pub bringup_cooldown: Duration,
    /// Consecutive failed auth attempts before a connection latches
    /// `AuthFailed` (recoverable only via `update_credentials`).
    pub max_auth_attempts: u32,
    /// Bounded `AuthAttempt` history kept per connection.
    pub max_attempt_history: usize,
    /// Freshness window handed to the host's cross-process refresh lock: a
    /// refresh is skipped if another process refreshed within this window.
    pub refresh_freshness_window: Duration,
    /// Lower bound on the background-refresh wakeup delay. A very short token
    /// TTL (or an already-past `expires_at`) would otherwise schedule a refresh
    /// at ~0, busy-looping the IdP; the delay is floored here so the refresh
    /// rate stays bounded (the data-path recovery covers the gap for
    /// tokens whose TTL is shorter than this floor).
    pub min_refresh_delay: Duration,
}

impl Default for ConnectionSetConfig {
    fn default() -> Self {
        Self {
            refresh_skew: Duration::from_secs(60),
            bringup_cooldown: Duration::from_secs(10),
            max_auth_attempts: 5,
            max_attempt_history: 8,
            refresh_freshness_window: Duration::from_secs(60),
            min_refresh_delay: MIN_REFRESH_DELAY,
        }
    }
}

/// A credential bundle as the set holds it in [`EntryState`].
///
/// [`HeldCredentials::admit`] is the only constructor, and it removes the
/// expiry from a credential its driver cannot renew
/// ([`ConnectionAuthDriver::can_renew`]). Every reader of held state (the
/// background refresh, the token read with its proactive refresh, the
/// acquisition fallback, token snapshots) therefore finds no expiry to act on
/// for such a credential: there is no raw value left to consult. A renewable
/// credential is held unchanged.
#[derive(Clone, Debug, Default, PartialEq)]
struct HeldCredentials(SecretBundle);

impl HeldCredentials {
    fn admit<D: ConnectionAuthDriver>(driver: &D, mut bundle: SecretBundle) -> Self {
        if !driver.can_renew(&bundle) {
            for value in bundle.fields.values_mut() {
                if let SecretValue::OAuthToken { expires_at, .. } = value {
                    *expires_at = None;
                }
            }
        }
        Self(bundle)
    }

    fn into_bundle(self) -> SecretBundle {
        self.0
    }

    /// Change the held bundle in place, then admit the result again, so an
    /// edit cannot reintroduce an expiry the driver's rule removes.
    fn update<D: ConnectionAuthDriver>(
        &mut self,
        driver: &D,
        edit: impl FnOnce(&mut SecretBundle),
    ) {
        let mut bundle = std::mem::take(&mut self.0);
        edit(&mut bundle);
        *self = Self::admit(driver, bundle);
    }
}

impl PartialEq<SecretBundle> for HeldCredentials {
    fn eq(&self, other: &SecretBundle) -> bool {
        self.0 == *other
    }
}

impl PartialEq<HeldCredentials> for SecretBundle {
    fn eq(&self, other: &HeldCredentials) -> bool {
        *self == other.0
    }
}

impl std::ops::Deref for HeldCredentials {
    type Target = SecretBundle;

    fn deref(&self) -> &SecretBundle {
        &self.0
    }
}

/// The mutable per-connection state `ConnectionSet` owns.
struct EntryState {
    /// The connection view (its `auth_state` is authoritative here); addresses
    /// / capabilities are set by the owning layer via [`ConnectionSet::set_addresses`].
    connection: Connection,
    /// Current in-memory credentials the backend transport reads. Held as
    /// [`HeldCredentials`], so an unrenewable credential's expiry never
    /// reaches this state.
    credentials: HeldCredentials,
    /// The cached seed came from a preliminary store read, before a coordinated
    /// transaction could establish its durable generation. A missing locked
    /// reread must not grant this seed; replacing the credential retires it.
    pending_stored_seed: bool,
    /// Bounded history of auth attempts (most recent last).
    history: Vec<AuthAttempt>,
    /// Monotonic backoff start if the latest recorded attempt was a
    /// caller-managed interactive failure.
    interactive_failure_at: Option<Instant>,
    /// Consecutive failed auth attempts (→ `AuthFailed` at the threshold).
    attempts: u32,
    /// Bumped on every credential swap. Lets the data-path recovery
    /// single-flight detect that a concurrent op/task already refreshed and
    /// skip a redundant grant (avoids racing refresh-token rotation).
    cred_gen: u64,
    stored: StoredLineage,
    /// The sign-in followed by the live bearer/session. Rotations preserve this
    /// marker; a new sign-in requires adoption even while access still works.
    sign_in_generation: Option<u64>,
    /// A new sign-in still needs its own durable marker.
    pending_sign_in: bool,
    /// Explicit interactive credentials may replace their predecessor lineage,
    /// including its rotations, but must preserve a newer peer sign-in.
    pending_interactive_sign_in: Option<InteractivePredecessor>,
    /// A contended access-only sign-in owns cleanup of the prior durable identity.
    /// The predecessor lineage and both local generations fence this intent
    /// until coordination succeeds.
    pending_access_only_cleanup: Option<AccessOnlyCleanup>,
    /// A peer superseded the interactive identity. New requests wait for a
    /// fenced credential commit instead of using the losing live token cell.
    interactive_superseded: bool,
    /// An interactive credential commit failed or the caller cancelled sign-in.
    /// Fence dispatch on this credential generation until a replacement commits.
    failed_interactive_commit_gen: Option<u64>,
    /// Persist-debt (Brian's design §6): set when a rotation successor was
    /// committed to `credentials` in memory but the durable secret persist
    /// FAILED (all retries) — the secret store is stranded on the pre-rotation
    /// predecessor while memory holds the strictly-newer successor. While set,
    /// a stored-lineage grant must NOT reload the stale keyring head: memory is
    /// authoritative, so it grants the in-memory successor instead (replaying a
    /// consumed predecessor would trip IdP reuse-detection and revoke the token
    /// family). A later successful persist retires the debt and normal
    /// head-reload resumes. Never causes the successor to be discarded.
    persist_debt: bool,
    /// Whether `ConnectionChange::Added` has been emitted for this connection.
    /// `add_connection_deferred` leaves this `false`; the owning layer
    /// installs its route, then `announce_connection` sets it and emits `Added`.
    /// While `false`, `Updated`/`Removed` emissions are suppressed so a
    /// subscriber never sees an event for a connection it has not yet seen
    /// `Added` for — and, crucially, a subscriber reacting to `Added` by
    /// removing the connection cannot win a race against route installation.
    announced: bool,
    /// An `Authenticated` commit whose `on_authenticated` hook has not ended.
    /// See [`EntryState::view`].
    establishing: Option<Establishing>,
    /// Numbers each [`EntryState::commit_authenticated_state`], so only the
    /// establishment that placed a hold can end it, and only the one whose
    /// commit is current can park it.
    establishments: u64,
    /// The commit that set the current auth state, when an `Authenticated`
    /// commit did; `None` after any other write. A hook's failure parks only
    /// its own commit ([`EstablishingScope::owns_commit`]).
    committed_by: Option<u64>,
}

/// The auth state a connection showed before an `Authenticated` commit, kept
/// for its outward view until that commit's session hook ends.
#[derive(Clone)]
struct Establishing {
    /// The establishment that placed the hold; see [`EstablishingScope`].
    token: u64,
    shown: ConnectionAuthState,
}

impl EntryState {
    /// The connection as every observer outside the set sees it: in a
    /// snapshot, in an emitted change, and in a row an operation returns.
    ///
    /// An `Authenticated` commit is shown only once its `on_authenticated`
    /// hook has ended. Until then the view keeps the auth state from before
    /// the commit, so no observer sees `Authenticated` while the hook is
    /// still establishing the session and installing the connection's
    /// addresses: a snapshot and the change stream agree, and an
    /// `Authenticated` connection with no addresses has finished discovering
    /// them.
    ///
    /// **Invariant:** from an `Authenticated` commit until the hook of the
    /// last such commit has ended, the view shows what it showed before the
    /// first of them; the hold ends under the same state guard as whatever
    /// ends it (the hook's success, the park its failure commits, or the
    /// establishment being abandoned), so no observer sees the commit early.
    /// A commit made while an earlier one is still held inherits its hold
    /// ([`Self::commit_authenticated_state`]), and every other change of the
    /// auth state ends the hold ([`Self::set_auth_state`]), so a park or a
    /// refusal shows at once.
    fn view(&self) -> Connection {
        let mut connection = self.connection.clone();
        if let Some(establishing) = &self.establishing
            && matches!(
                self.connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            )
        {
            connection.auth_state = establishing.shown.clone();
        }
        connection
    }

    /// Commit `Authenticated` for the current `cred_gen` (already advanced by
    /// the caller, when it advances it) under the driver's `identity_gen`,
    /// and record it as `scope`'s commit.
    ///
    /// While `scope` is live, the outward view stays at what it showed (the
    /// state before the first commit still held, when one is) until the
    /// scope ends the hold. A scope already abandoned places no hold of its
    /// own, since nothing would end it: its commit shows at once, unless
    /// another establishment's hold is in place, which stays until that
    /// establishment ends it. Returns the commit the hook owns.
    fn commit_authenticated_state(
        &mut self,
        auth_state: ConnectionAuthState,
        identity_gen: u64,
        scope: &EstablishingCell,
    ) -> AuthenticatedCommit {
        let commit = AuthenticatedCommit {
            cred_gen: self.cred_gen,
            identity_gen,
        };
        let shown = self.view().auth_state;
        self.establishments = self.establishments.wrapping_add(1);
        let token = self.establishments;
        self.committed_by = Some(token);
        let mut cell = scope.lock();
        cell.commit = Some(token);
        if cell.live {
            self.establishing = Some(Establishing { token, shown });
            cell.token = Some(token);
        }
        self.connection.auth_state = auth_state;
        commit
    }

    /// Set an auth state that is not an `Authenticated` commit: a park, a
    /// refusal, an anonymous state or a promotion with no session to
    /// establish. It shows at once, ending any hold.
    fn set_auth_state(&mut self, auth_state: ConnectionAuthState) {
        self.establishing = None;
        self.committed_by = None;
        self.connection.auth_state = auth_state;
    }

    /// End the hold placed under `token`, unless a later commit holds the
    /// view. `true` when it changed the view.
    fn end_establishing(&mut self, token: u64) -> bool {
        if self
            .establishing
            .as_ref()
            .is_none_or(|establishing| establishing.token != token)
        {
            return false;
        }
        let before = self.view().auth_state;
        self.establishing = None;
        before != self.connection.auth_state
    }

    fn auth_state_with_interactive_failure(&self) -> (ConnectionAuthState, Option<Instant>) {
        let failure = match self.connection.auth_state {
            ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(_),
                ..
            } => self.interactive_failure_at,
            _ => None,
        };
        (self.connection.auth_state.clone(), failure)
    }

    /// Durable lineage and pending writes require coordinated store access.
    fn has_durable_state(&self) -> bool {
        self.stored != StoredLineage::Never
            || self.persist_debt
            || self.pending_access_only_cleanup.is_some()
            || self.pending_interactive_sign_in.is_some()
            || self.pending_stored_seed
    }
}

/// One establishment of a connection's session: the call that makes an
/// `Authenticated` commit and runs its hook. It owns the hold the commit
/// places ([`EntryState::commit_authenticated_state`]) and ends it when the
/// hook ends ([`Self::end`]). However the call ends otherwise (a supersession
/// before the hook, an error, or the caller's future dropped), dropping the
/// scope ends the hold and reports the change, and marks the scope abandoned
/// under the cell's lock, so a commit that lands afterwards (from a driver's
/// blocking worker that outlives the call) places no hold.
struct EstablishingScope<'a, D: ConnectionAuthDriver> {
    set: &'a ConnectionSet<D>,
    entry: &'a ConnEntry<D>,
    cell: EstablishingCell,
}

/// The state an [`EstablishingScope`] shares with a commit made on its behalf,
/// possibly on another thread. Locked after the entry's state, never before.
type EstablishingCell = Arc<parking_lot::Mutex<ScopeCell>>;

struct ScopeCell {
    /// The scope has not been dropped, so a hold placed for it will end.
    live: bool,
    /// The hold the scope's last commit placed and that has not ended.
    token: Option<u64>,
    /// The scope's last commit, whether or not it placed a hold.
    commit: Option<u64>,
}

impl<'a, D: ConnectionAuthDriver> EstablishingScope<'a, D> {
    fn new(set: &'a ConnectionSet<D>, entry: &'a ConnEntry<D>) -> Self {
        Self {
            set,
            entry,
            cell: Arc::new(parking_lot::Mutex::new(ScopeCell {
                live: true,
                token: None,
                commit: None,
            })),
        }
    }

    /// Where a commit made for this scope records its hold.
    fn cell(&self) -> &EstablishingCell {
        &self.cell
    }

    /// End this scope's hold under `state`, the entry's state guard the
    /// caller holds for whatever else ends with it. `true` when the view
    /// changed.
    fn end(&self, state: &mut EntryState) -> bool {
        let token = self.cell.lock().token.take();
        token.is_some_and(|token| state.end_establishing(token))
    }

    /// Whether `state`'s current auth state is this scope's commit, under the
    /// entry's state guard the caller holds: no later commit and no other
    /// write of the auth state has replaced it.
    fn owns_commit(&self, state: &EntryState) -> bool {
        let commit = self.cell.lock().commit;
        commit.is_some() && state.committed_by == commit
    }

    /// End this scope's hold and report the change.
    fn finish(&self) {
        let token = self.cell.lock().token.take();
        if let Some(token) = token {
            self.set.finish_establishing(self.entry, token);
        }
    }
}

impl<D: ConnectionAuthDriver> Drop for EstablishingScope<'_, D> {
    fn drop(&mut self) {
        let token = {
            let mut cell = self.cell.lock();
            cell.live = false;
            cell.token.take()
        };
        if let Some(token) = token {
            self.set.finish_establishing(self.entry, token);
        }
    }
}

/// A cell no scope owns: a commit made with it places no hold and shows at
/// once.
#[cfg(test)]
fn detached_cell() -> EstablishingCell {
    Arc::new(parking_lot::Mutex::new(ScopeCell {
        live: false,
        token: None,
        commit: None,
    }))
}

/// The credential and identity generations owned by an authenticated commit.
/// Captured under the state lock so a delayed hook cannot own a newer commit.
#[derive(Clone, Copy, PartialEq, Eq)]
struct AuthenticatedCommit {
    cred_gen: u64,
    identity_gen: u64,
}

/// The durable predecessor an access-only sign-in may retire. Captured with
/// the local commit so a deferred cleanup cannot delete a newer peer sign-in.
#[derive(Clone, Copy, PartialEq, Eq)]
struct AccessOnlyCleanup {
    committed: AuthenticatedCommit,
    predecessor: StoredLineage,
    sign_in_generation: Option<u64>,
}

/// The durable lineage an interactive sign-in supersedes. This observation
/// survives local rotations and persistence retries without adopting a peer's
/// newer sign-in as the candidate's predecessor.
#[derive(Clone, Copy, PartialEq, Eq)]
struct InteractivePredecessor {
    stored: StoredLineage,
    sign_in_generation: Option<u64>,
}

enum InteractiveHead {
    Write(Expect),
    Superseded(StoredCredentials, u64),
}

struct ConnEntry<D: ConnectionAuthDriver> {
    driver: Arc<D>,
    /// Releasing this lock reports a change of the connection's access token;
    /// see [`token_state`].
    state: StateCell,
    /// Serializes a terminal interactive credential commit with stale-keyring
    /// purges. Without this lock, a failed warm-continue can delete a newer
    /// interactive winner after its generation check but before durable purge.
    credential_mutation: tokio::sync::Mutex<()>,
    /// The removing caller's purge intent, recorded (under the entries write
    /// lock, before unregistration) so an interactive commit that persists a
    /// durable head AFTER the removal reads the remover's actual intent instead
    /// of inferring deletion from unregistration alone: an explicit
    /// [`ConnectionSet::remove_connection`] (`true`) deletes the orphan, while a
    /// non-purging [`ConnectionSet::unregister_connection`] (`false`) preserves
    /// the durable head for the next warm continuation.
    purge_on_removal: AtomicBool,
    /// Whether this connection's durable secret is KNOWN to have been deleted.
    /// Set only by a `delete_credentials` that returned `Ok`, which is what
    /// separates it from [`Self::purge_on_removal`]: that flag records the
    /// remover's intent, while the delete itself is skipped when a live sibling
    /// shares the stable id, and can fail (both call sites discard the error for
    /// control flow). The teardown report gates on THIS, because what strands a
    /// consumed token is a secret still being there, not an intent to remove one.
    durable_secret_deleted: AtomicBool,
    /// Completed lock attempts that kept the current credential. Queued
    /// recoveries share this result without treating it as a credential commit
    /// or a failed grant. Entry ownership keeps it separate across re-adds.
    retained_refresh_gen: AtomicU64,
    refresh_task: Mutex<Option<JoinHandle<()>>>,
    /// Child of the set's parent token; cancelled when the entry is removed,
    /// which stops its background-refresh task deterministically.
    cancel: CancellationToken,
}

impl<D: ConnectionAuthDriver> ConnEntry<D> {
    /// Record the outcome of a teardown `delete_credentials`, so the teardown
    /// report knows whether a secret was actually left behind.
    ///
    /// `deleted` must come from a delete that RETURNED `Ok`; a failure leaves
    /// the secret marked as still present, which is what it is. Callers keep
    /// their own error handling — the teardown ones swallow it as best-effort
    /// orphan cleanup, `purge_persisted_credentials` propagates it.
    fn record_secret_deleted(&self, deleted: bool) {
        if deleted {
            self.durable_secret_deleted.store(true, Ordering::SeqCst);
            let mut state = self.state.lock();
            if state.stored != StoredLineage::Never {
                state.stored = StoredLineage::Lost;
            }
        }
    }
}

impl<D: ConnectionAuthDriver> Drop for ConnEntry<D> {
    fn drop(&mut self) {
        // The connection's token holder is gone with it.
        self.state.retire();
        self.cancel.cancel();
        if let Some(handle) = self.refresh_task.lock().take() {
            handle.abort();
        }
        // Persist-debt is process-local, so teardown is the last point at which
        // it can be reported: the durable store holds a refresh token a rotation
        // already consumed, and the next start would warm-continue on it. The
        // operator's action is to sign in again for this connection before that
        // start. `state` is a sync mutex and the last `Arc` is gone by the time
        // `drop` runs, so nothing can be holding it.
        //
        // Only a teardown that LEFT the durable head in place strands anything,
        // so the gate is the observed outcome of the delete, not the remover's
        // intent. A purge that ran deleted the secret before this drop, leaving
        // nothing stranded and no next start to protect. A purge whose delete
        // was skipped for a stable-id sibling, or that failed, left the consumed
        // predecessor exactly where it was — and that is when the operator most
        // needs to hear about it.
        //
        // A hard crash reports nothing — that is this report's bound.
        // TODO: add a durable record so the debt survives a hard crash.
        let guard = self.state.lock();
        if guard.persist_debt && !self.durable_secret_deleted.load(Ordering::SeqCst) {
            tracing::warn!(
                target: "ovstorage.connection",
                connection = %guard.connection.id.0,
                persist_debt = true,
                "connection torn down with outstanding credential persist-debt: its \
                 stored refresh token was PRESERVED, and it is the superseded one — \
                 the live successor was only ever in memory. Sign in again for this \
                 connection before the next start rather than warm-continuing on \
                 the stored credential",
            );
        }
    }
}

/// Generic connection-lifecycle machinery embedded by a connection-owning
/// backend layer. `D` is the per-backend driver; each connection carries its
/// own `Arc<D>` instance.
pub struct ConnectionSet<D: ConnectionAuthDriver> {
    config: ConnectionSetConfig,
    /// The connection registry: the map of live entries, bound to the
    /// `ConnectionChange` channel that reports its commits. They are one value
    /// because they are one guarantee — every membership change and the event
    /// describing it happen in the same critical section, and no call site can
    /// pair this guard with a different channel.
    entries: Ordered<HashMap<ConnectionId, Arc<ConnEntry<D>>>, broadcast::Sender<ConnectionChange>>,
    /// Per-connection async lock coalescing concurrent silent bring-ups.
    bringup_locks: Mutex<HashMap<ConnectionId, Arc<tokio::sync::Mutex<()>>>>,
    /// Per-connection failure cooldown (`Instant` of the last failed bring-up).
    cooldowns: Mutex<HashMap<ConnectionId, Instant>>,
    /// Per-connection bring-up generation + the winner's outcome, recorded
    /// after every completed `validate` attempt under the single-flight lock
    /// (`None` = the winner authenticated). A waiter captures the generation
    /// before awaiting the lock and, if it changed while waiting, shares the
    /// winner's ACTUAL outcome (its error, with its real class — transient /
    /// permission-denied / auth) instead of re-running `validate` — so a
    /// concurrent burst can't hammer the IdP and latch `AuthFailed` from a
    /// single failed winner. A `Cancelled` winner does NOT bump the generation:
    /// no attempt completed, so waiters (whose own tokens never fired) run
    /// their own validate rather than being converted into spurious
    /// sign-in demands.
    bringup_gens: Mutex<HashMap<ConnectionId, (u64, Option<Error>)>>,
    /// Per-STABLE-ID lock serializing a durable credential purge against a
    /// registration of that same identity. Secrets are keyed by stable id, so a
    /// purge and a registration resolving to the same key contend for one
    /// durable slot, and the purge's delete is awaited — so without this the
    /// delete can land on a credential a newly registered connection already
    /// persisted.
    ///
    /// Held by `Weak`, so the map does not grow with every stable id ever seen
    /// (which a peer could otherwise influence). Reclaiming is safe precisely
    /// because a dead entry proves nobody holds that lock: every user keeps the
    /// `Arc` alive for as long as it holds the guard, so a fresh mutex cannot
    /// split mutual exclusion with a live one.
    purge_locks: Mutex<HashMap<ConnectionId, Weak<tokio::sync::Mutex<()>>>>,
    /// Per-connection generation of COMPLETED refresh attempts (success or
    /// failure), bumped under the single-flight lock. `cred_gen` only moves on
    /// success, so `with_recovery` waiters queued behind a FAILED refresh
    /// winner use this to share the failure instead of each re-driving the
    /// grant with the same dead credentials (attempt inflation → `AuthFailed`).
    refresh_gens: Mutex<HashMap<ConnectionId, u64>>,
    /// Cross-process refresh-lock provider. `None` uses the host callbacks
    /// (production); tests inject an in-memory lock so the locked
    /// reload→grant→persist transaction is unit-testable.
    refresh_lock: Option<Arc<dyn CrossProcessRefreshLock>>,
    /// Parent token for every per-connection refresh task.
    cancel: CancellationToken,
    /// The owning layer's instance name, which keys the access-token reports
    /// of this set's connections. Unset, the set reports nothing.
    token_target: Arc<OnceLock<String>>,
    /// Test seam: invoked by [`Self::announce_connection`] after it resolves the
    /// entry and before it commits the announce decision, so a test can drive the
    /// announce/removal interleaving from a gate rather than from timing.
    #[cfg(test)]
    announce_seam: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test seam: invoked by [`Self::remove_inner`] immediately after its commit
    /// section, so a test can run a re-registration in the window where the
    /// removal's tail is still executing.
    #[cfg(test)]
    remove_seam: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test seam: apply the production no-store-lock-provider fast paths to a
    /// set with an injected lock, so peer races against them are observable.
    #[cfg(test)]
    lazy_store_seam: AtomicBool,
    /// Test seam: invoked by data-path recovery after it captures the
    /// generations a queued recovery compares against and before it awaits the
    /// per-connection single-flight lock. A test that counts these calls knows
    /// every concurrent recovery has queued, so it can hold the winner's
    /// refresh until then instead of sleeping.
    #[cfg(any(test, feature = "test-seams"))]
    recovery_queue_seam: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Outcome of a cross-process refresh lock attempt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RefreshLockOutcome {
    /// `run` completed successfully and the host published a fresh timestamp.
    Ran,
    /// A peer refreshed within the freshness window; `run` was not invoked.
    Skipped,
    /// The bound expired while a peer held the lock; `run` was not invoked.
    /// The caller may retain only a still-valid credential without a grant.
    Contended,
}

/// Abstraction over the host's cross-process refresh lock
/// (`HostCallbacks::auth_refresh_lock_try_with_refresh`) so the locked
/// reload→grant→persist transaction is testable — the real host callbacks are
/// a process-global FFI registration a unit test cannot safely install.
pub(crate) trait CrossProcessRefreshLock: Send + Sync + 'static {
    /// Run `run` under the per-`(backend_kind, stable)` cross-process lock,
    /// unless a peer refreshed within `freshness` or holds the lock past the
    /// acquisition bound. Hosts without the bounded callback use their legacy
    /// serialized callback, whose acquisition has no time bound. A timeout
    /// never invokes `run` or authorizes an unlocked grant.
    fn with_lock(
        &self,
        backend_kind: &str,
        stable: &ConnectionId,
        freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome>;
}

/// Production [`CrossProcessRefreshLock`]: the plugin host's
/// `auth_refresh_lock_try_with_refresh`. Constructed per call only when
/// `marshal::host()` is present.
struct HostRefreshLock;

impl CrossProcessRefreshLock for HostRefreshLock {
    fn with_lock(
        &self,
        backend_kind: &str,
        stable: &ConnectionId,
        freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome> {
        let Some(host) = crate::marshal::host() else {
            return Err(Error::new(
                ErrorCode::Internal,
                "cross-process refresh lock requested without a registered host",
            ));
        };
        let mut ran = false;
        let attempt = host.auth_refresh_lock_try_with_refresh(
            backend_kind,
            stable,
            freshness,
            REFRESH_LOCK_TIMEOUT,
            || {
                ran = true;
                run()
            },
        )?;
        Ok(match attempt {
            crate::marshal::RefreshLockAttempt::Contended => RefreshLockOutcome::Contended,
            crate::marshal::RefreshLockAttempt::Acquired if ran => RefreshLockOutcome::Ran,
            crate::marshal::RefreshLockAttempt::Acquired => RefreshLockOutcome::Skipped,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LockedRefresh<T> {
    Ran(T),
    Skipped,
    Contended,
}

fn finish_refresh_lock<T>(
    outcome: RefreshLockOutcome,
    result: Option<Result<T>>,
    backend_kind: &str,
) -> Result<LockedRefresh<T>> {
    match (outcome, result) {
        (RefreshLockOutcome::Ran, Some(result)) => result.map(LockedRefresh::Ran),
        (RefreshLockOutcome::Ran, None) => Err(Error::new(
            ErrorCode::CredentialUnavailable,
            "store lock completed without a transaction",
        )),
        (RefreshLockOutcome::Skipped, _) => Ok(LockedRefresh::Skipped),
        (RefreshLockOutcome::Contended, _) => {
            tracing::warn!(
                target: "ovstorage.connection",
                backend_kind,
                timeout_ms = REFRESH_LOCK_TIMEOUT.as_millis() as u64,
                "cross-process refresh lock acquisition timed out; credential transaction deferred",
            );
            Ok(LockedRefresh::Contended)
        }
    }
}

fn refresh_lock_retry_error() -> Error {
    Error::new(
        ErrorCode::Transient,
        "cross-process refresh lock acquisition timed out; retry the credential update",
    )
}

fn refresh_lock_contention_error() -> Error {
    Error::new(
        ErrorCode::Transient,
        "cross-process refresh-lock contention exhausted the acquisition budget; no valid access credential is available; retry",
    )
}

/// Retain a synchronous host lock on a blocking worker while the caller's
/// runtime drives the transaction. The completion channel also releases the
/// lock if the caller is cancelled, including while acquisition is pending.
async fn with_async_refresh_lock<T, F>(
    provider: Arc<dyn CrossProcessRefreshLock>,
    backend_kind: String,
    stable: ConnectionId,
    freshness: Duration,
    run: impl FnOnce() -> F,
) -> Result<LockedRefresh<T>>
where
    F: std::future::Future<Output = Result<T>>,
{
    let (acquired_tx, acquired_rx) = tokio::sync::oneshot::channel();
    let (released_tx, released_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    // A plain thread severs Tokio context for hosts whose synchronous callback
    // drives its own runtime; spawn_blocking inherits the caller's context.
    let worker_backend = backend_kind.clone();
    std::thread::Builder::new()
        .name("ovs-store-lock".into())
        .spawn(move || {
            crate::runtime_thread::mark_runtime_thread();
            let mut acquired_tx = Some(acquired_tx);
            let outcome = provider.with_lock(&worker_backend, &stable, freshness, &mut || {
                let acquired_tx = acquired_tx.take().ok_or_else(|| {
                    Error::new(
                        ErrorCode::CredentialUnavailable,
                        "store lock invoked a transaction more than once",
                    )
                })?;
                acquired_tx.send(()).map_err(|_| {
                    Error::new(ErrorCode::AuthCancelled, "store transaction cancelled")
                })?;
                finished_rx.recv().unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorCode::AuthCancelled,
                        "store transaction cancelled",
                    ))
                })
            });
            let _ = released_tx.send(outcome);
        })
        .map_err(|error| {
            Error::new(
                ErrorCode::CredentialUnavailable,
                format!("store lock worker could not start: {error}"),
            )
        })?;
    let outcome = if acquired_rx.await.is_ok() {
        let outcome = run().await;
        // A failed grant must not publish a successful refresh timestamp.
        let status = outcome.as_ref().map(|_| ()).map_err(Clone::clone);
        let _ = finished_tx.send(status);
        Some(outcome)
    } else {
        None
    };
    drop(finished_tx);
    let lock_outcome = released_rx.await.map_err(|error| {
        Error::new(
            ErrorCode::CredentialUnavailable,
            format!("store lock worker failed: {error}"),
        )
    })??;
    // Wait for the worker before returning: activation and hooks run after
    // this helper and must observe the host lock released.
    finish_refresh_lock(lock_outcome, outcome, &backend_kind)
}

impl<D: ConnectionAuthDriver> Drop for ConnectionSet<D> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl<D: ConnectionAuthDriver> ConnectionSet<D> {
    pub fn new(config: ConnectionSetConfig) -> Self {
        Self {
            config,
            entries: Ordered::broadcast(HashMap::new(), 64),
            bringup_locks: Mutex::new(HashMap::new()),
            cooldowns: Mutex::new(HashMap::new()),
            bringup_gens: Mutex::new(HashMap::new()),
            refresh_gens: Mutex::new(HashMap::new()),
            purge_locks: Mutex::new(HashMap::new()),
            refresh_lock: None,
            cancel: CancellationToken::new(),
            token_target: Arc::new(OnceLock::new()),
            #[cfg(test)]
            announce_seam: Mutex::new(None),
            #[cfg(test)]
            remove_seam: Mutex::new(None),
            #[cfg(test)]
            lazy_store_seam: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-seams"))]
            recovery_queue_seam: Mutex::new(None),
        }
    }

    /// Install the [`Self::announce_connection`] test seam.
    #[cfg(test)]
    pub(crate) fn set_announce_seam(&self, seam: Arc<dyn Fn() + Send + Sync>) {
        *self.announce_seam.lock() = Some(seam);
    }

    #[cfg(test)]
    fn announce_seam(&self) {
        let seam = self.announce_seam.lock().clone();
        if let Some(seam) = seam {
            seam();
        }
    }

    #[cfg(not(test))]
    fn announce_seam(&self) {}

    /// Install the [`Self::remove_inner`] test seam.
    #[cfg(test)]
    pub(crate) fn set_remove_seam(&self, seam: Arc<dyn Fn() + Send + Sync>) {
        *self.remove_seam.lock() = Some(seam);
    }

    #[cfg(test)]
    fn remove_seam(&self) {
        let seam = self.remove_seam.lock().clone();
        if let Some(seam) = seam {
            seam();
        }
    }

    #[cfg(not(test))]
    fn remove_seam(&self) {}

    /// Whether absence fast paths may skip the store lock. Production sets use
    /// the host lock, whose acquisition materializes the auth substrate.
    fn store_lock_is_lazy(&self) -> bool {
        #[cfg(test)]
        if self.lazy_store_seam.load(Ordering::SeqCst) {
            return true;
        }
        self.refresh_lock.is_none()
    }

    /// Install the data-path recovery queue seam: `seam` runs once per
    /// recovery that reaches the single-flight lock, after the recovery has
    /// captured the generations it compares against and before it waits.
    #[cfg(any(test, feature = "test-seams"))]
    #[doc(hidden)]
    pub fn set_recovery_queue_seam(&self, seam: Arc<dyn Fn() + Send + Sync>) {
        *self.recovery_queue_seam.lock() = Some(seam);
    }

    #[cfg(any(test, feature = "test-seams"))]
    fn recovery_queue_seam(&self) {
        let seam = self.recovery_queue_seam.lock().clone();
        if let Some(seam) = seam {
            seam();
        }
    }

    #[cfg(not(any(test, feature = "test-seams")))]
    fn recovery_queue_seam(&self) {}

    pub fn with_defaults() -> Self {
        Self::new(ConnectionSetConfig::default())
    }

    /// Name the owning layer instance, so the set reports its connections'
    /// access-token changes to the host under `(target, id)` keys and answers
    /// [`Self::current_access_token`]. The first call wins; call it before
    /// adding connections.
    pub fn bind_token_target(&self, target: impl Into<String>) {
        let _ = self.token_target.set(target.into());
    }

    /// The access token connection `id` holds, for
    /// [`Layer::current_access_token`](crate::Layer::current_access_token).
    ///
    /// A token inside the refresh skew is refreshed first, through the same
    /// single-flight recovery the data path uses. Never returns refresh
    /// material and never starts a sign-in.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — `id` is not registered.
    /// - [`ErrorCode::AuthRequired`] — the connection is parked awaiting
    ///   sign-in, its credentials were refused, or its token expired and could
    ///   not be refreshed.
    /// - [`ErrorCode::Unsupported`] — its credential is not an access token,
    ///   or the set has no bound token target.
    pub async fn current_access_token(self: &Arc<Self>, id: &ConnectionId) -> Result<AccessToken> {
        let entry = self.entry(id)?;
        if self.token_target.get().is_none() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "this layer does not report access tokens",
            ));
        }
        if !entry.driver.shares_access_token() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the connection's credential is a static key, not an access token",
            ));
        }
        let skew = self.config.refresh_skew;
        // Read the state first, outside any recovery: a parked connection
        // answers `AuthRequired` here, so no driver classification can turn
        // the read into a grant or a sign-in.
        let inside_skew = |entry: &ConnEntry<D>| -> Result<bool> {
            let state = entry.state.lock();
            match &state.connection.auth_state {
                ConnectionAuthState::Authenticated { .. } => {}
                ConnectionAuthState::Anonymous => {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        "the connection is anonymous and holds no access token",
                    ));
                }
                _ => {
                    return Err(Error::new(
                        ErrorCode::AuthRequired,
                        "the connection needs sign-in before it holds an access token",
                    ));
                }
            }
            match token_state::access_token_of(&state.credentials) {
                None => Err(Error::new(
                    ErrorCode::Unsupported,
                    "the connection's credential is not an access token",
                )),
                Some((_, Some(expires_at))) => Ok(!expires_at
                    .duration_since(SystemTime::now())
                    .is_ok_and(|ttl| ttl > skew)),
                Some((_, None)) => Ok(false),
            }
        };
        if inside_skew(&entry)? {
            // Only an authenticated token inside its skew enters the
            // data-path recovery, whose one action here is a refresh;
            // `CredentialExpired` is its recoverable class.
            let refreshed = self
                .with_recovery(id, || {
                    let entry = entry.clone();
                    async move {
                        match inside_skew(&entry)? {
                            true => Err(Error::new(
                                ErrorCode::CredentialExpired,
                                "the access token is inside its refresh skew",
                            )),
                            false => Ok(()),
                        }
                    }
                })
                .await;
            match refreshed {
                Ok(()) => {}
                // The refresh did not land; a token that has not expired yet
                // is still the current one.
                Err(error) if error.code() == ErrorCode::CredentialExpired => {
                    let still_valid = {
                        let state = entry.state.lock();
                        token_state::access_token_of(&state.credentials)
                            .is_some_and(|(_, at)| at.is_none_or(|at| at > SystemTime::now()))
                    };
                    if !still_valid {
                        return Err(Error::new(
                            ErrorCode::AuthRequired,
                            "the access token expired and could not be refreshed",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        let entry = self.entry(id)?;
        let snapshot = entry.state.token_snapshot().ok_or_else(|| {
            Error::new(
                ErrorCode::AuthRequired,
                "the connection no longer holds an access token",
            )
        })?;
        Ok(AccessToken {
            access_token: snapshot.token,
            expires_at: snapshot.expires_at,
            generation: snapshot.generation,
        })
    }

    /// The commit chokepoint: hold the `entries` write guard — the lock that
    /// orders every membership change — and run `f` with the map and the
    /// capability to emit on the connection-change channel that guard owns.
    ///
    /// Registration, unregistration, the `announced` decision and the event that
    /// reports them all happen here, so no subscriber can observe an event that
    /// disagrees with the committed membership.
    ///
    /// `f` runs under a `parking_lot` guard: it must not await, perform blocking
    /// I/O, or re-enter `entries` (including via `is_registered` /
    /// `stable_id_shared_by_other`). Locks nest `entries` → `entry.state`.
    /// Deferred supplied commits additionally nest driver token cells and the
    /// identity fence, with the driver's publication lock acquired BEFORE
    /// `entries`. These in-memory lock waits must stay short. Drivers must never
    /// acquire `entries` or `entry.state` while holding token cells or the
    /// identity fence, and must never acquire `entries` while holding entry state.
    fn commit<R>(
        &self,
        f: impl FnOnce(
            &mut HashMap<ConnectionId, Arc<ConnEntry<D>>>,
            &Emit<'_, broadcast::Sender<ConnectionChange>>,
        ) -> R,
    ) -> R {
        self.entries.commit(f)
    }

    /// Test constructor injecting an in-memory [`CrossProcessRefreshLock`] so
    /// the locked reload→grant→persist transaction can be exercised without a
    /// process-global host registration.
    #[cfg(test)]
    pub(crate) fn new_with_refresh_lock(
        config: ConnectionSetConfig,
        refresh_lock: Arc<dyn CrossProcessRefreshLock>,
    ) -> Self {
        let mut set = Self::new(config);
        set.refresh_lock = Some(refresh_lock);
        set
    }

    /// Subscribe to `ConnectionChange` events (add / update / remove).
    ///
    /// A slow consumer that overflows the broadcast buffer receives an `Err`
    /// *resync* item (rather than silently missing events): on lag, re-snapshot
    /// via [`Self::list_connections`] to recover the current state, then keep
    /// reading. This keeps the `updates: true` contract honest.
    pub fn subscribe(&self) -> ConnectionUpdateStream {
        let rx = self.entries.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(change) => Some((Ok(change), rx)),
                Err(broadcast::error::RecvError::Lagged(n)) => Some((
                    Err(Error::new(
                        ErrorCode::ResourceExhausted,
                        format!(
                            "connection update stream lagged {n} event(s); \
                             re-snapshot via list_connections() to resync"
                        ),
                    )),
                    rx,
                )),
                Err(broadcast::error::RecvError::Closed) => None,
            }
        }))
    }

    /// Snapshot the connection views (auth_state authoritative).
    ///
    /// Deferred (not-yet-announced) connections are EXCLUDED: this is the
    /// only host-facing enumerator, so filtering it here keeps a deferred
    /// connection invisible on BOTH the snapshot and the event channel — closing
    /// the pre-announce `ConnectionId` leak (a host could otherwise poll this,
    /// grab a not-yet-installed id, and `remove_connection` it during the
    /// install→lookup window) and the snapshot/stream ghost (a captured deferred
    /// connection whose discovery then fails emits neither `Added` nor
    /// `Removed`). Internal routing uses `connection()` / the layer's own
    /// instance table, never this, so filtering is safe.
    pub fn list_connections(&self) -> ConnectionSnapshot {
        let connections = self
            .entries
            .read()
            .values()
            .filter(|entry| entry.state.lock().announced)
            .map(|entry| entry.state.lock().view())
            .collect();
        ConnectionSnapshot {
            connections,
            updates: true,
        }
    }

    /// The current auth state for `id`, if present: the committed state the
    /// set acts on, which leads the outward view while a session hook runs
    /// (see [`Self::connection`]).
    pub fn auth_state(&self, id: &ConnectionId) -> Option<ConnectionAuthState> {
        self.entries
            .read()
            .get(id)
            .map(|entry| entry.state.lock().connection.auth_state.clone())
    }

    /// Snapshot the auth state and, if its parked attempt uses caller-managed
    /// backoff, the time that attempt committed. Subscribers can read the
    /// backoff start as soon as they receive the corresponding update.
    pub fn auth_state_with_interactive_failure(
        &self,
        id: &ConnectionId,
    ) -> Option<(ConnectionAuthState, Option<Instant>)> {
        self.entries
            .read()
            .get(id)
            .map(|entry| entry.state.lock().auth_state_with_interactive_failure())
    }

    /// Count all registered entries, including deferred entries still in validation.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn registered_connection_count(&self) -> usize {
        self.entries.read().len()
    }

    /// The current in-memory credentials for `id` (for the backend transport).
    pub fn credentials(&self, id: &ConnectionId) -> Option<SecretBundle> {
        self.entries.read().get(id).and_then(|entry| {
            let state = entry.state.lock();
            (!state.interactive_superseded).then(|| state.credentials.clone().into_bundle())
        })
    }

    /// Refuse new requests using a superseded or uncommitted interactive identity.
    /// Layers call this when routing operations that bypass recovery, including
    /// streaming writes. Already-started requests retain their own lifetime.
    pub fn ensure_credential_dispatch_allowed(&self, id: &ConnectionId) -> Result<()> {
        let entries = self.entries.read();
        let Some(entry) = entries.get(id) else {
            return Ok(());
        };
        let state = entry.state.lock();
        if state.interactive_superseded {
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "interactive authentication was superseded by a peer; credential adoption is pending",
            ));
        }
        if state.failed_interactive_commit_gen == Some(state.cred_gen) {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "interactive sign-in did not commit; authenticate the connection again",
            ));
        }
        Ok(())
    }

    /// Whether `id` currently carries persist-debt: a rotation successor is
    /// live in memory that the durable store REFUSED or failed to accept, so
    /// the stored credential is a refresh token the provider has already
    /// consumed. `None` when `id` is not registered.
    ///
    /// The debt is process-local, so a restart cannot see it. A host, CLI or
    /// probe reads this to tell an operator to sign in again for the connection
    /// rather than let the next start warm-continue on the stored credential.
    /// `persist_with_debt_policy` retires it whenever a later durable
    /// write succeeds — on a rotating connection, the next successful refresh
    /// inside the cross-process lock.
    pub fn persist_debt(&self, id: &ConnectionId) -> Option<bool> {
        self.entries
            .read()
            .get(id)
            .map(|entry| entry.state.lock().persist_debt)
    }

    /// The connection view for `id`, if present, as observers see it: an
    /// `Authenticated` commit shows only once its session hook has ended.
    pub fn connection(&self, id: &ConnectionId) -> Option<Connection> {
        self.entries
            .read()
            .get(id)
            .map(|entry| entry.state.lock().view())
    }

    /// Replace the addresses/capabilities on a connection view (the owning
    /// layer sets these; `ConnectionSet` only owns auth_state + credentials).
    pub fn set_addresses(
        &self,
        id: &ConnectionId,
        addresses: Vec<crate::Url>,
        capabilities: crate::Capabilities,
    ) {
        self.commit(|entries, emit| {
            let Some(entry) = entries.get(id) else {
                return;
            };
            let mut state = entry.state.lock();
            state.connection.current_addresses = addresses;
            state.connection.capabilities = capabilities;
            // Pre-announce (the layer sets roots between
            // `add_connection_deferred` and `announce_connection`): update
            // the view silently — the pending `Added` carries these
            // addresses. Suppresses an `Updated`-before-`Added`.
            if !state.announced {
                return;
            }
            let updated = state.view();
            drop(state);
            emit.send(ConnectionChange::Updated(updated));
        });
    }

    /// Patch a connection's `display_name` / `user_metadata` (the owning layer's
    /// `update_connection_attributes` slot), emitting `ConnectionChange::Updated`.
    /// `user_metadata` entries with `Some(value)` upsert; `None` removes the key.
    pub fn update_attributes(
        &self,
        id: &ConnectionId,
        display_name: Option<String>,
        user_metadata: Vec<(String, Option<String>)>,
    ) -> Result<Connection> {
        self.commit(|entries, emit| {
            let entry = entries
                .get(id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            let mut state = entry.state.lock();
            if let Some(name) = display_name {
                state.connection.display_name = name;
            }
            for (key, value) in user_metadata {
                match value {
                    Some(value) => {
                        state.connection.user_metadata.insert(key, value);
                    }
                    None => {
                        state.connection.user_metadata.remove(&key);
                    }
                }
            }
            let updated = state.view();
            let announced = state.announced;
            drop(state);
            // Suppress the `Updated` while still deferred (mirrors
            // `set_addresses`); the connection view is still returned to the
            // caller.
            if announced {
                emit.send(ConnectionChange::Updated(updated.clone()));
            }
            Ok(updated)
        })
    }

    /// Bring a connection up: validate `initial_creds` (or the driver's
    /// warm-continue creds), record the resulting `ConnectionAuthState`, spawn
    /// background refresh if authenticated with a known expiry, and emit
    /// `ConnectionChange::Added`. Never errors on auth grounds (it parks
    /// `AwaitingAuth`); `Err` only signals an internal contract violation.
    ///
    /// This is the single-shot form: it announces (`Added`) immediately. A
    /// connection-owning layer that must install a route BEFORE the connection
    /// becomes visible should instead call [`Self::add_connection_deferred`],
    /// install its route, then [`Self::announce_connection`] — closing the
    /// race where a subscriber reacting to `Added` by removing the connection
    /// wins against route installation.
    pub async fn add_connection(
        self: &Arc<Self>,
        connection: Connection,
        driver: Arc<D>,
        initial_creds: SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<ConnectionAuthState> {
        let id = connection.id.clone();
        let state = self
            .add_connection_deferred(connection, driver, initial_creds, cancel)
            .await?;
        self.announce_connection(&id);
        Ok(state)
    }

    /// Register + validate a connection WITHOUT emitting `ConnectionChange::Added`.
    /// The owning layer installs its route from the returned state, then
    /// calls [`Self::announce_connection`] to emit `Added`. Until announced, the
    /// connection is live (routable, removable) but invisible to subscribers, so
    /// no `Updated`/`Removed` is emitted for it and a remove-on-`Added` consumer
    /// cannot race route installation. Same auth semantics as
    /// [`Self::add_connection`]: never errors on auth grounds (parks
    /// `AwaitingAuth`); `Err` only signals an internal contract violation, and
    /// leaves nothing registered.
    pub async fn add_connection_deferred(
        self: &Arc<Self>,
        connection: Connection,
        driver: Arc<D>,
        initial_creds: SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<ConnectionAuthState> {
        self.register_deferred(connection, driver, initial_creds, cancel, false)
            .await
    }

    /// Register a deferred connection whose runtime ID is fresh and will never
    /// be reused. Retirement releases its token generation after reporting any
    /// revocation. Its stable credential-store identity may still be reused.
    pub async fn add_fresh_connection_deferred(
        self: &Arc<Self>,
        connection: Connection,
        driver: Arc<D>,
        initial_creds: SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<ConnectionAuthState> {
        self.register_deferred(connection, driver, initial_creds, cancel, true)
            .await
    }

    async fn register_deferred(
        self: &Arc<Self>,
        connection: Connection,
        driver: Arc<D>,
        mut initial_creds: SecretBundle,
        cancel: Option<CancellationToken>,
        single_use_id: bool,
    ) -> Result<ConnectionAuthState> {
        driver.strip_interactive_metadata(&mut initial_creds);
        let id = connection.id.clone();
        if !initial_creds.fields.is_empty() {
            // Ownership must be known before removal or bring-up can observe
            // this entry, including while initial validation waits for a lock.
            driver.note_supplied(&initial_creds);
        }
        // Claim this identity's durable slot for the whole
        // load-then-register window. A concurrent removal purging the same
        // stable id either completes its delete before this runs — so the
        // warm-continue load below correctly finds nothing — or blocks behind
        // this registration and then observes it live and skips the delete.
        // Without it the purge's membership check is stale by the time its
        // awaited delete fires, and it destroys this connection's credential.
        // Released before validation, so it never nests with the single-flight
        // bring-up lock taken there.
        let registration_guard = match driver.stable_id() {
            Some(stable) => Some(self.purge_lock_for(&stable).lock_owned().await),
            None => None,
        };
        // Warm-continue: if no creds were supplied, try the driver's persisted set.
        let mut creds = initial_creds;
        let mut lineage = Lineage::Fresh;
        if creds.fields.is_empty()
            && let Ok(Some(loaded)) = driver.load_stored_credentials().await
        {
            creds = loaded.credentials;
            // Warm-continue lineage: the grant reloads the secret store head under the
            // cross-process lock so a peer's concurrent rotation is picked up.
            lineage = Lineage::Stored;
        }

        let entry = Arc::new(ConnEntry {
            driver: driver.clone(),
            state: StateCell::new(
                EntryState {
                    connection: connection.clone(),
                    credentials: HeldCredentials::admit(&*driver, creds.clone()),
                    pending_stored_seed: lineage == Lineage::Stored,
                    history: Vec::new(),
                    interactive_failure_at: None,
                    attempts: 0,
                    cred_gen: 0,
                    stored: StoredLineage::Never,
                    sign_in_generation: None,
                    pending_sign_in: false,
                    pending_interactive_sign_in: None,
                    pending_access_only_cleanup: None,
                    interactive_superseded: false,
                    failed_interactive_commit_gen: None,
                    persist_debt: false,
                    establishing: None,
                    establishments: 0,
                    committed_by: None,
                    announced: false,
                },
                self.token_target.clone(),
                driver.shares_access_token(),
                single_use_id,
            ),
            credential_mutation: tokio::sync::Mutex::new(()),
            purge_on_removal: AtomicBool::new(false),
            durable_secret_deleted: AtomicBool::new(false),
            retained_refresh_gen: AtomicU64::new(0),
            refresh_task: Mutex::new(None),
            cancel: self.cancel.child_token(),
        });
        let lock = {
            let mut entries = self.entries.write();
            entries.insert(id.clone(), entry.clone());
            self.bringup_lock_for(&id)
        };
        drop(registration_guard);

        // Serialize the initial validate on the per-connection single-flight
        // lock — like `bring_up` / `update_credentials` — so a warm-continue
        // seed refresh grant driven inside `validate` cannot race a concurrent
        // data-path recovery or background-refresh grant on the same connection.
        // `run_validation` additionally routes the validate through
        // `validate_under_lock` (the stable-keyed CROSS-process lock), so a seed
        // grant is also coalesced with peer processes / same-host siblings
        // (3539838324).
        let state = {
            let _guard = lock.lock().await;
            match self
                .run_validation(
                    &entry,
                    &creds,
                    lineage,
                    cancel,
                    AuthReason::NeverAuthenticated,
                )
                .await
            {
                Ok(state) => state,
                Err(error) => {
                    // Roll back the staged registration and its per-ID state.
                    // A concurrent re-add under the same ID owns a different entry.
                    let _ = self.retire_connection(&id, false, Some(&entry), |_| ());
                    return Err(error);
                }
            }
        };
        // Deferred: `Added` is emitted by `announce_connection` AFTER the owning
        // layer installs its route.
        Ok(state)
    }

    /// Emit the deferred `ConnectionChange::Added` for a connection registered by
    /// [`Self::add_connection_deferred`], AFTER the owning layer has installed
    /// its route. Idempotent: a call on an already-announced or
    /// absent connection is a no-op. A connection removed before it is
    /// announced never emits `Added` (nor a paired `Removed`).
    pub fn announce_connection(&self, id: &ConnectionId) {
        self.commit(|entries, emit| {
            let Some(entry) = entries.get(id) else {
                return;
            };
            self.announce_seam();
            let mut guard = entry.state.lock();
            if guard.announced {
                return;
            }
            guard.announced = true;
            let view = guard.view();
            drop(guard);
            emit.send(ConnectionChange::Added(view));
        });
    }

    /// Test-Connection probe: `obtain_supplied(NonConsumingOnly)` on the supplied
    /// credentials, then `verify`, returning a [`ProbeOutcome`] verdict WITHOUT
    /// any durable side effect — it does not register the connection, persist
    /// credentials, spawn background refresh, run the `on_authenticated` hook, or
    /// emit any [`ConnectionChange`]. Hosts use this to test a prospective
    /// connection; a probe must not overwrite a keyring secret or perturb the
    /// live set.
    ///
    /// `obtain_supplied` / `verify` touch only driver-*private* staging state (the
    /// grant runs against a throwaway `DiscoveryState`; `verify` uses an ephemeral
    /// transport), so a probe never perturbs a live connection's token cell: a
    /// persist-inside-validate footgun cannot arise by construction.
    ///
    /// A probe never consumes a one-time credential: with
    /// [`GrantPolicy::NonConsumingOnly`], a bundle whose only path to a bearer
    /// would drive a refresh-token grant returns [`Obtained::WouldConsume`] →
    /// [`ProbeOutcome::Unverifiable`] (register the connection via the warm-
    /// continue `add_connection` path instead). The supplied bundle (even an
    /// EMPTY one) is still run through `obtain_supplied` — an anonymous-friendly
    /// backend reports [`Obtained::Anonymous`], so probe and `add_connection` agree on
    /// credential-less connections — but the probe never falls back to
    /// `load_stored_credentials`.
    pub async fn probe_connection(
        self: &Arc<Self>,
        driver: Arc<D>,
        initial_creds: SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<ProbeOutcome> {
        let mut creds = initial_creds;
        driver.strip_interactive_metadata(&mut creds);
        // `obtain_supplied(NonConsumingOnly)` produces a bearer from the supplied
        // bundle using only replayable work: a refresh-token-only bundle (whose only
        // path to a bearer would consume the token) returns `WouldConsume` →
        // `Unverifiable`, so a probe never burns a live refresh token. No lock,
        // no keyring read/write, no persist/register/events.
        match driver
            .obtain_supplied(&creds, GrantPolicy::NonConsumingOnly, cancel.clone())
            .await
        {
            Ok(Obtained::Bearer {
                credentials,
                expires_at,
            }) => match driver.verify(&credentials, cancel).await {
                Ok(()) => Ok(ProbeOutcome::Authenticated {
                    expires_at: renewal_expiry(&*driver, &credentials, expires_at),
                }),
                Err(error) => Self::probe_error(error),
            },
            Ok(Obtained::Anonymous) => Ok(ProbeOutcome::Anonymous),
            Ok(Obtained::AwaitingInteractive { reason }) => {
                Ok(ProbeOutcome::NeedsInteractive { reason })
            }
            Ok(Obtained::WouldConsume) => Ok(ProbeOutcome::Unverifiable),
            Err(error) => Self::probe_error(error),
        }
    }

    /// Map an `obtain_supplied`/`verify` error into a probe verdict: contract-class
    /// errors surface as `Err`; a soft backend/IdP rejection is a delivered
    /// `Rejected` verdict (no durable state mutated either way).
    fn probe_error(error: Error) -> Result<ProbeOutcome> {
        if matches!(
            error.code(),
            ErrorCode::Cancelled | ErrorCode::InvalidArgument | ErrorCode::Internal
        ) {
            return Err(error);
        }
        Ok(ProbeOutcome::Rejected { error })
    }

    /// Non-interactive credential update (operator paste, broker push, rotation).
    /// Validate, swap + persist on success (`Authenticated`), else park
    /// `AwaitingAuth { CredentialsRotated }` and return the error.
    /// Lock contention returns `Transient` without changing the existing
    /// credential or auth state. A host without the bounded callback uses
    /// the legacy serialized callback, whose wait may be unbounded.
    ///
    /// The validate-and-commit runs under the per-connection single-flight lock
    /// (shared with `bring_up`, `with_recovery`, and the background refresh
    /// task): an in-flight refresh grant of the OLD credential lineage must not
    /// remain concurrent with — and later overwrite — a successful rotation to
    /// a new lineage.
    pub async fn update_credentials(
        self: &Arc<Self>,
        id: &ConnectionId,
        mut credentials: SecretBundle,
        cancel: Option<CancellationToken>,
    ) -> Result<ConnectionAuthState> {
        let entry = self.entry(id)?;
        entry.driver.strip_interactive_metadata(&mut credentials);
        let deferred = entry
            .driver
            .defer_supplied_credentials_until_verified(&credentials);
        // Private candidates cannot consume the held lineage. Removal cancels
        // them before waiting for their protection guards and deleting that
        // lineage. Link the caller as well, and stop its relay on every exit.
        let lifecycle_cancel = deferred.then(|| entry.cancel.child_token());
        let _cancel_guard = lifecycle_cancel.clone().map(CancellationToken::drop_guard);
        if let (Some(lifecycle), Some(caller)) = (lifecycle_cancel.clone(), cancel.as_ref()) {
            if caller.is_cancelled() {
                lifecycle.cancel();
            } else {
                let caller = caller.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = caller.cancelled() => lifecycle.cancel(),
                        _ = lifecycle.cancelled() => {}
                    }
                });
            }
        }
        let cancel = lifecycle_cancel.or(cancel);
        let mut supplied_update = entry.driver.begin_supplied_update(&credentials).await?;
        let lock = self.bringup_lock_for(id);
        let _guard = if deferred {
            crate::race_cancel(cancel.as_ref(), async { Ok(lock.lock().await) }).await?
        } else {
            lock.lock().await
        };
        let deferred_generation =
            deferred.then(|| (entry.state.lock().cred_gen, entry.driver.identity_gen()));
        // Caller-supplied credentials → `Fresh` lineage (use them as-is, no
        // keyring-head reload). obtain (under the lock) → verify → commit.
        let outcome = async {
            let commit = self
                .obtain_under_lock(&entry, &credentials, Lineage::Fresh, false, cancel.clone())
                .await?;
            if let GrantOutcome::Retained(error) = &commit.outcome {
                return Ok(Some(error.clone()));
            }
            self.apply_grant(
                &entry,
                credentials.clone(),
                commit,
                &mut supplied_update,
                cancel.clone(),
            )
            .await
            .map(|()| None)
        }
        .await;
        match outcome {
            Ok(Some(error)) => return Err(error),
            Ok(None) => {}
            // Cancellation must not count as a rotation failure (no park, no
            // counter advance) — mirror `run_validation` / `bring_up`.
            Err(error) if error.code() == ErrorCode::Cancelled => return Err(error),
            Err(error) => {
                if let Some(generation) = deferred_generation {
                    self.park_supplied_rejected(
                        &entry,
                        credentials,
                        generation,
                        AuthReason::CredentialsRotated,
                        Some(error.clone()),
                    );
                } else {
                    self.park(&entry, AuthReason::CredentialsRotated, Some(error.clone()));
                }
                self.rearm_parked_refresh(&entry);
                self.emit_updated_if_live(&entry);
                return Err(error);
            }
        }
        self.rearm_parked_refresh(&entry);
        let state = entry.state.lock().connection.auth_state.clone();
        self.emit_updated_if_live(&entry);
        // Supplied credentials that did not produce `Authenticated`/`Anonymous`
        // are a failed update, not a success: return `Err` so rotation
        // automation does not believe rejected credentials were accepted. Map
        // the error by the PARK REASON: a `BackendUnreachable` park here means
        // the credentials were ACCEPTED and session establishment (the
        // `on_authenticated` hook) failed — surface the hook's own error (a
        // plain retry after the backend recovers suffices) rather than telling
        // rotation automation to drive a futile interactive sign-in.
        match state {
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous => Ok(state),
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ref last_attempt,
            } => Err(last_attempt
                .as_ref()
                .and_then(|attempt| attempt.error.clone())
                .unwrap_or_else(|| {
                    Error::new(
                        ErrorCode::Transient,
                        "credentials accepted but backend session establishment failed; retry",
                    )
                })),
            _ => Err(Error::new(
                ErrorCode::AuthRequired,
                "supplied credentials did not authenticate; interactive sign-in required",
            )),
        }
    }

    /// Drive the interactive flow. Returns the driver's `AuthEventStream` wrapped
    /// so that a `Succeeded { credentials: Some(..) }` event atomically swaps the
    /// new creds into the connection, transitions to `Authenticated`, restarts
    /// background refresh, and emits `ConnectionChange::Updated` before the event
    /// is forwarded; a `Failed` event records the attempt and parks with a reason
    /// derived from the driver's error class and code. Revoked or denied credentials
    /// park with `RefreshTokenRevoked`; recoverable credential failures park with
    /// `RefreshTokenExpired`. Non-auth `Transient`, `DeadlineExceeded` and
    /// `BrokerUnavailable` failures park with `BackendUnreachable`;
    /// `NeedsInteractive`, other non-auth failures and `AuthCancelled` park with
    /// `ManuallyRequested`. Failures latch `AuthFailed` at the attempt threshold.
    pub async fn authenticate(
        self: &Arc<Self>,
        id: &ConnectionId,
        capability: InteractiveAuthCapability,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        self.authenticate_inner(id, capability, cancel, None).await
    }

    /// Authenticate with caller-managed backoff. Each failure, cancellation
    /// or terminal stream error publishes `AwaitingAuth` with the latest
    /// attempt and leaves the connection available for another sign-in.
    /// `on_finished` receives the committed outcome (`true` for success),
    /// including cancellation by token or disposal of an unfinished stream.
    pub async fn authenticate_recording_interruptions(
        self: &Arc<Self>,
        id: &ConnectionId,
        capability: InteractiveAuthCapability,
        cancel: Option<CancellationToken>,
        on_finished: impl Fn(bool) + Send + Sync + 'static,
    ) -> Result<AuthEventStream> {
        self.authenticate_inner(id, capability, cancel, Some(Arc::new(on_finished)))
            .await
    }

    async fn authenticate_inner(
        self: &Arc<Self>,
        id: &ConnectionId,
        capability: InteractiveAuthCapability,
        cancel: Option<CancellationToken>,
        on_finished: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    ) -> Result<AuthEventStream> {
        let entry = self.entry(id)?;
        let connection = entry.state.lock().connection.clone();
        // Capture the supersession fence at flow start (cred_gen BEFORE
        // identity_gen, matching the sibling capture sites): a bundle-less
        // `Succeeded { None }` from a fence-lost sign-in must not regress a winner
        // that committed while this flow ran.
        let expected_cred_gen = entry.state.lock().cred_gen;
        let expected_identity_gen = entry.driver.identity_gen();
        // The flow's cancel token is a child of the ENTRY's lifecycle token, so
        // `remove_connection` (which cancels the entry) also cancels the flow —
        // the driver's flow thread uses this as its liveness fence: a sign-in
        // completing after removal must not durably re-persist a secret the
        // removal just deleted. A caller-supplied token is linked in.
        let flow_cancel = entry.cancel.child_token();
        let mut cancellation = if let Some(notify) = on_finished.clone() {
            let set = Arc::clone(self);
            let entry = Arc::clone(&entry);
            Some(InteractiveCancellation::new(
                cancel,
                flow_cancel.clone(),
                move || {
                    if set
                        .park_interactive_failure_if_current(
                            &entry,
                            expected_cred_gen,
                            None,
                            AuthReason::ManuallyRequested,
                            interactive_cancelled(),
                            true,
                        )
                        .is_ok()
                    {
                        notify(false);
                    }
                },
            ))
        } else {
            if let Some(caller) = cancel {
                let linked = flow_cancel.clone();
                tokio::spawn(async move {
                    caller.cancelled().await;
                    linked.cancel();
                });
            }
            None
        };
        let inner = entry
            .driver
            .interactive(connection, capability, Some(flow_cancel))
            .await
            .inspect_err(|_| {
                // A driver that fails to open a stream has returned its own error.
                if let Some(guard) = cancellation.take() {
                    guard.linked.cancel();
                    guard.claim_terminal();
                }
            })?;
        Ok(Box::new(AuthStreamAdapter {
            cancellation,
            inner,
            on_finished,
            set: self.clone(),
            entry,
            expected_cred_gen,
            expected_identity_gen,
        }))
    }

    /// Remove a connection: stop its refresh task, forget its cooldown/lock,
    /// delete persisted secrets, and emit `ConnectionChange::Removed`. This is
    /// explicit user removal — it purges the durable secret.
    pub async fn remove_connection(&self, id: &ConnectionId) -> Result<()> {
        self.remove_inner(id, true).await
    }

    /// Retire a connection synchronously and return its durable-secret cleanup.
    ///
    /// The owning layer can call this while holding its route write guard to
    /// order `Removed` with a route swap and a successor's `Added`. The returned
    /// future must be polled after releasing that guard; secret-store I/O must
    /// not run while routing is locked. Its first poll starts cleanup on the
    /// process-owned auth runtime, so dropping the caller or shutting down its
    /// runtime does not abandon the purge.
    pub fn remove_connection_deferred(
        self: &Arc<Self>,
        id: &ConnectionId,
    ) -> Result<impl std::future::Future<Output = ()> + Send + 'static> {
        self.remove_connection_deferred_with_guard(id, ())
    }

    /// Like [`Self::remove_connection_deferred`], retaining the caller's guard
    /// in the cleanup task until the durable purge settles. A layer can use
    /// the guard to reserve the identity against a new first-touch connection.
    pub fn remove_connection_deferred_with_guard(
        self: &Arc<Self>,
        id: &ConnectionId,
        guard: impl Send + 'static,
    ) -> Result<impl std::future::Future<Output = ()> + Send + 'static> {
        self.remove_connection_deferred_when_ready(id, std::future::ready(guard))
    }

    /// Retire the connection synchronously, then await `prepare` on the cleanup
    /// runtime before purging its durable credential. The task holds the guard
    /// returned by `prepare` until the purge settles.
    pub fn remove_connection_deferred_when_ready<G: Send + 'static>(
        self: &Arc<Self>,
        id: &ConnectionId,
        prepare: impl std::future::Future<Output = G> + Send + 'static,
    ) -> Result<impl std::future::Future<Output = ()> + Send + 'static> {
        let (entry, ()) = self.retire_connection(id, true, None, |_| ())?;
        let set = self.clone();
        Ok(async move {
            auth_commit_runtime()
                .spawn(async move {
                    let guard = prepare.await;
                    set.finish_removal(entry, true).await;
                    drop(guard);
                })
                .await
                .expect("durable-secret cleanup task panicked");
        })
    }

    /// Unregister a connection WITHOUT deleting its durable secret — for
    /// bring-up / root-discovery rollback, where a transient failure right after
    /// a rotating grant must not erase the only live refresh token. Cancels the
    /// refresh task and emits `Removed`, but reserves secret deletion for
    /// explicit [`Self::remove_connection`].
    pub async fn unregister_connection(&self, id: &ConnectionId) -> Result<()> {
        self.unregister_connection_now(id)
    }

    /// Roll back a registration synchronously, including from a drop guard.
    /// This preserves the durable credential, just like [`Self::unregister_connection`].
    pub fn unregister_connection_now(&self, id: &ConnectionId) -> Result<()> {
        self.retire_connection(id, false, None, |_| ()).map(drop)
    }

    /// Unregister without purging the credential and return the auth state and
    /// interactive failure timestamp as of the removal commit. A session cache
    /// can retain the original backoff even if its auth callback is delayed.
    pub fn unregister_connection_with_auth_state(
        &self,
        id: &ConnectionId,
    ) -> Result<(ConnectionAuthState, Option<Instant>)> {
        self.retire_connection(
            id,
            false,
            None,
            EntryState::auth_state_with_interactive_failure,
        )
        .map(|(_, snapshot)| snapshot)
    }

    /// Delete this connection's durable credential without unregistering it.
    ///
    /// Session-full drivers use this after a rejected credential replacement:
    /// the connection remains parked, but the prior identity must no longer be
    /// warm-continuable. If another live connection has the same stable id,
    /// return success without deleting the shared credential, preserving it for
    /// the surviving connection. Removal uses the same guard.
    pub async fn purge_persisted_credentials(&self, id: &ConnectionId) -> Result<()> {
        self.purge_persisted_credentials_with(id, StoreLock::Acquire)
            .await
    }

    pub(crate) async fn purge_persisted_credentials_with(
        &self,
        id: &ConnectionId,
        lock: StoreLock,
    ) -> Result<()> {
        let entry = self.entry(id)?;
        self.purge_durable_credential(&entry, DurablePurge::Purge, lock, || true)
            .await?;
        entry
            .state
            .lock()
            .credentials
            .update(&*entry.driver, |credentials| {
                credentials.fields.remove("oauth");
            });
        Ok(())
    }

    async fn remove_inner(&self, id: &ConnectionId, purge_secret: bool) -> Result<()> {
        let (entry, ()) = self.retire_connection(id, purge_secret, None, |_| ())?;
        self.finish_removal(entry, purge_secret).await;
        Ok(())
    }

    fn retire_connection<T>(
        &self,
        id: &ConnectionId,
        purge_secret: bool,
        expected: Option<&Arc<ConnEntry<D>>>,
        snapshot: impl FnOnce(&EntryState) -> T,
    ) -> Result<(Arc<ConnEntry<D>>, T)> {
        // Record the purge intent, unregister, decide announcedness and emit
        // `Removed` in one commit section. A concurrent interactive commit that
        // reaches its post-persist liveness check therefore observes both the
        // unregistration and this intent atomically (it reads the flag only
        // after seeing `!is_registered`, which the entries RwLock orders after
        // this store); and a concurrent `announce_connection` either commits its
        // `Added` before this section — in which case `announced` is true here
        // and the paired `Removed` follows — or finds the entry already gone and
        // emits nothing at all.
        //
        // `Removed` is emitted at the commit point rather than after the durable
        // credential purge below: the connection is unregistered the moment this
        // section ends, so a subscriber told later would be reading a stale set
        // for the whole purge (which does remote I/O).
        //
        // That makes the section publishing `Removed` the boundary a subscriber
        // can act on, so EVERYTHING keyed by `id` retires inside it. A consumer
        // reacting to `Removed` by re-registering the same id installs a fresh
        // single-flight lock, cooldown and generation counters; retiring the old
        // ones after the section would drop the NEW connection's entries and
        // leave its next grant unserialized against an in-flight one. The
        // sibling-stable-id decision is taken here too, against the membership
        // this section committed, so a re-add cannot land between the check and
        // the delete and lose its durable secret. Only entry-keyed work (the
        // cancel token, the refresh task) and the awaited purge itself remain
        // outside; neither can be claimed by a re-add.
        let Some((entry, snapshot)) = self.commit(|entries, emit| {
            let entry = entries.get(id)?;
            if expected.is_some_and(|staged| !Arc::ptr_eq(staged, entry)) {
                return None;
            }
            entry.purge_on_removal.store(purge_secret, Ordering::SeqCst);
            let entry = entries.remove(id)?;
            // Only a connection subscribers ever saw `Added` for gets a
            // `Removed`: a connection removed while still deferred was never
            // visible.
            let state = entry.state.lock();
            let snapshot = snapshot(&state);
            if state.announced {
                emit.send(ConnectionChange::Removed { id: id.clone() });
            }
            drop(state);
            // The incumbent's token state retires in the same section, so its
            // revocation is reported before a re-add of this id can report
            // the successor's token under the same key.
            entry.state.retire();
            self.bringup_locks.lock().remove(id);
            self.cooldowns.lock().remove(id);
            self.bringup_gens.lock().remove(id);
            self.refresh_gens.lock().remove(id);
            Some((entry, snapshot))
        }) else {
            return Err(Error::new(ErrorCode::NotFound, "connection not found"));
        };
        self.remove_seam();
        entry.cancel.cancel();
        if let Some(handle) = entry.refresh_task.lock().take() {
            handle.abort();
        }
        Ok((entry, snapshot))
    }

    async fn finish_removal(&self, entry: Arc<ConnEntry<D>>, purge_secret: bool) {
        // Delete the persisted secret only when no OTHER live connection shares
        // this connection's stable id (secrets are keyed per stable id, which
        // some drivers derive per host, so a sibling connection to the same host
        // must not lose its token).
        //
        // The check and the delete are taken under this identity's
        // registration lock, not under the membership commit above: the commit
        // section ends before the awaited delete, so a decision taken there is
        // stale by the time the delete lands, and a connection registered in
        // between would lose the credential it had just persisted. Holding the
        // lock across both makes "nothing live claims this identity" true AT the
        // delete rather than merely before it.
        if purge_secret {
            // Updates must settle before acquiring the store lock: a candidate
            // may be waiting for that same lock. Retirement cancels deferred
            // candidates, and the hook prevents late enrollment on this entry.
            entry.driver.finish_supplied_updates().await;
            // A never-persisted anonymous entry skips the store lock (which
            // materializes the auth substrate) when the store holds nothing to
            // delete. Absence is not lock ownership: a pair a peer publishes
            // after this read belongs to that peer, so it is left untouched
            // rather than deleted outside its transaction.
            if self.store_lock_is_lazy()
                && {
                    let state = entry.state.lock();
                    state.stored == StoredLineage::Never
                        && !state.persist_debt
                        && state.credentials.fields.is_empty()
                        && !state.pending_stored_seed
                }
                && matches!(entry.driver.load_stored_credentials().await, Ok(None))
            {
                return;
            }
            let _ = self
                .purge_durable_credential(&entry, DurablePurge::Delete, StoreLock::Acquire, || true)
                .await;
        }
    }

    /// Silent bring-up of a parked connection, coalesced single-flight with a
    /// failure cooldown. `force` skips the cooldown so an explicit re-auth can
    /// retry immediately.
    pub async fn bring_up(
        self: &Arc<Self>,
        id: &ConnectionId,
        force: bool,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let entry = self.entry(id)?;
        // Fast path: already authenticated / anonymous.
        if matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        ) {
            return Ok(());
        }
        if !force && self.in_cooldown(id) {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "connection awaiting bring-up; retry after cooldown or call authenticate",
            ));
        }
        // Capture the bring-up generation BEFORE awaiting the lock so we can
        // detect that a winner completed a `validate` attempt while we queued.
        let gen_before = self.bringup_gen(id);
        let retained_before = entry.retained_refresh_gen.load(Ordering::SeqCst);
        let lock = self.bringup_lock_for(id);
        let _guard = lock.lock().await;
        // Re-check under the single-flight lock — a waiter may have won the race.
        if matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        ) {
            return Ok(());
        }
        // A winner ran (and FAILED — else the check above returned) while we
        // waited: share its ACTUAL outcome instead of re-validating. Otherwise
        // one concurrent burst runs `validate` per waiter, each advancing
        // `attempts` and hammering the IdP off a single transient failure. The
        // stored outcome preserves the winner's real error class (transient /
        // permission-denied / auth), so headless waiters are not degraded from
        // a retryable state to a hard auth error. (A CANCELLED winner never
        // bumps the generation, so waiters behind it run their own validate.)
        // Non-forced callers additionally respect a cooldown set under the lock.
        if self.bringup_gen(id) != gen_before {
            if !force && self.in_cooldown(id) {
                return Err(Error::new(
                    ErrorCode::AuthRequired,
                    "connection awaiting bring-up; retry after cooldown or call authenticate",
                ));
            }
            return Err(self.bringup_outcome(id).unwrap_or_else(|| {
                Error::new(
                    ErrorCode::AuthRequired,
                    "silent bring-up did not authenticate; call authenticate",
                )
            }));
        }
        if entry.retained_refresh_gen.load(Ordering::SeqCst) != retained_before {
            let state = entry.state.lock();
            let valid_access = retained_access_is_valid(&state);
            return if matches!(
                state.connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ) && valid_access
            {
                Ok(())
            } else if valid_access {
                Err(refresh_lock_retry_error())
            } else {
                Err(refresh_lock_contention_error())
            };
        }
        // The locked transaction reloads durable state and honors persistence
        // debt. Capture only this process's credential before attempting the lock.
        let (creds, loaded_from_store) = {
            let state = entry.state.lock();
            (state.credentials.clone(), state.pending_stored_seed)
        };
        // Stored lineage: `obtain` reloads the head under the cross-process lock
        // (picking up a peer's concurrent rotation) before granting; `verify`
        // then runs outside the lock, and commit is fenced on cred/identity gen.
        let result = async {
            let commit = self
                .obtain_under_lock(
                    &entry,
                    &creds,
                    Lineage::Stored,
                    loaded_from_store,
                    cancel.clone(),
                )
                .await?;
            if let GrantOutcome::Retained(error) = &commit.outcome {
                return Ok(Some(error.clone()));
            }
            self.apply_grant(
                &entry,
                creds.clone().into_bundle(),
                commit,
                &mut None,
                cancel.clone(),
            )
            .await
            .map(|()| None)
        }
        .await;
        match result {
            Ok(Some(error)) => {
                let state = entry.state.lock();
                if matches!(
                    state.connection.auth_state,
                    ConnectionAuthState::Authenticated { .. }
                ) && retained_access_is_valid(&state)
                {
                    Ok(())
                } else {
                    Err(error)
                }
            }
            Ok(None) => {
                // Read the resulting state into a local FIRST (releasing the
                // parking_lot guard) — `emit_updated` re-locks `entry.state`, and
                // parking_lot mutexes are not reentrant.
                let authed = matches!(
                    entry.state.lock().connection.auth_state,
                    ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
                );
                if authed {
                    self.record_bringup_outcome(id, None);
                    self.clear_cooldown(id);
                    // Don't emit `Updated` for a connection removed while its
                    // bring-up validate was in flight — subscribers already saw
                    // `Removed` (3539858972).
                    self.emit_updated_if_live(&entry);
                    Ok(())
                } else {
                    // Still parked → surface (needs interactive).
                    let error = Error::new(
                        ErrorCode::AuthRequired,
                        "silent bring-up did not authenticate; call authenticate",
                    );
                    self.record_bringup_outcome(id, Some(error.clone()));
                    self.set_cooldown(id);
                    self.emit_updated_if_live(&entry);
                    Err(error)
                }
            }
            // Cancellation must never count as an auth attempt (no park, no
            // counter advance, no cooldown) — app shutdown / UI navigation
            // racing a silent bring-up would otherwise latch `AuthFailed`. It
            // also does NOT bump the bring-up generation: no attempt actually
            // completed, so queued waiters (whose own tokens never fired) run
            // their own validate instead of receiving a spurious auth error.
            Err(error) if error.code() == ErrorCode::Cancelled => Err(error),
            Err(error) => {
                let reason = if self.classify_reason(&entry, &error) {
                    AuthReason::NeverAuthenticated
                } else {
                    AuthReason::BackendUnreachable
                };
                self.record_bringup_outcome(id, Some(error.clone()));
                self.park(&entry, reason, Some(error.clone()));
                self.set_cooldown(id);
                self.emit_updated_if_live(&entry);
                Err(error)
            }
        }
    }

    /// Data-path recovery: run one object op, and if it fails with a
    /// driver-classified *recoverable credential* error, invalidate + refresh +
    /// retry **once** before surfacing. `PermissionDenied`, interactive-only,
    /// and non-auth errors surface without a retry.
    /// Lock contention returns a retryable error without replaying the rejected
    /// request unless a concurrent commit supplies a newer credential.
    ///
    /// Success is not read as evidence here. Use
    /// [`Self::with_recovery_promoting_if`] to promote a parked connection on
    /// an operation that the backend is KNOWN to have accepted.
    pub async fn with_recovery<T, F, Fut>(self: &Arc<Self>, id: &ConnectionId, op: F) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        self.recover(id, None::<fn() -> bool>, op).await
    }

    /// [`Self::with_recovery`], plus: ask `backend_accepted` whether the backend
    /// accepted a request signed with this connection's credentials while the
    /// operation ran, and if so promote a connection parked in `AwaitingAuth`
    /// to `Authenticated`, emitting `Updated`. Asked on BOTH arms — a request
    /// the service authenticated and then answered with a verdict the caller
    /// sees as an error is still proof of the credential.
    ///
    /// `backend_accepted` is asked AFTER the operation, deliberately. Whether a
    /// slot reached the wire is a property of the RUN, not of the slot: the same
    /// `read` mints a URL locally on a flat namespace and sends a kind preflight
    /// on a hierarchical one; a paged list can answer an empty page without
    /// asking; a `check_access` reports the backend's refusal as `Ok`. An
    /// implementation that answers this from a per-slot table is guessing —
    /// answer it from something that observed the response, such as a counter on
    /// the transport that saw it.
    pub async fn with_recovery_promoting_if<T, F, Fut, A>(
        self: &Arc<Self>,
        id: &ConnectionId,
        backend_accepted: A,
        op: F,
    ) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
        A: Fn() -> bool,
    {
        self.recover(id, Some(backend_accepted), op).await
    }

    /// Promote a parked connection on an operation the backend accepted,
    /// WITHOUT the retry-once recovery loop.
    ///
    /// A write consumes its body, so it cannot be replayed and does not run
    /// under [`Self::with_recovery`] — but a response the service gave it is
    /// the same evidence any other accepted request is, and a connection whose
    /// writes the backend is answering must not go on reporting that it needs
    /// authentication. `backend_accepted` carries the same contract as
    /// [`Self::with_recovery_promoting_if`]'s, including that it may be false
    /// for an operation whose requests were performed by someone else.
    pub async fn with_promotion_if<T, Fut, A>(
        self: &Arc<Self>,
        id: &ConnectionId,
        backend_accepted: A,
        op: Fut,
    ) -> Result<T>
    where
        Fut: std::future::Future<Output = Result<T>>,
        A: Fn() -> bool,
    {
        // Captured before the op, for the identity fence `recover` documents.
        let promotable = self.entries.read().get(id).cloned();
        self.ensure_credential_dispatch_allowed(id)?;
        let outcome = op.await;
        // Evidence, not outcome: a write that lost a precondition still had its
        // request authenticated, so it promotes exactly as a successful one
        // does. See `recover` for why both arms are read.
        if let Some(entry) = promotable
            && backend_accepted()
        {
            self.note_backend_accepted(&entry);
        }
        outcome
    }

    async fn recover<T, F, Fut, A>(
        self: &Arc<Self>,
        id: &ConnectionId,
        backend_accepted: Option<A>,
        op: F,
    ) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
        A: Fn() -> bool,
    {
        // Captured BEFORE the op so the promotion can be fenced on entry
        // IDENTITY, not just on the id: a removal and a re-add of the same id
        // while this op is in flight installs a DIFFERENT connection, and this
        // op's success says nothing about that one's credentials. A caller that
        // never promotes pays nothing for it.
        let promotable = backend_accepted
            .as_ref()
            .and_then(|_| self.entries.read().get(id).cloned());
        // Acceptance is read on BOTH arms, because an implementation's
        // allowlist deliberately counts verdicts that surface to the caller as
        // `Err` — a 412 for a lost precondition, say, or a plugin's own
        // directory refusal whose kind preflight the service answered before
        // `read` refused the address. Those are requests the backend
        // authenticated; a workload made of them would otherwise leave a
        // working connection parked forever. Which statuses qualify is the
        // implementation's judgment, not this function's.
        self.ensure_credential_dispatch_allowed(id)?;
        let first = op().await;
        // `promotable` is CAPTURED, not passed: it is the entry this operation
        // started against, and handing the closure a different one — the
        // post-op lookup below, say — would silently defeat the identity fence.
        let note_acceptance = || {
            if let (Some(entry), Some(check)) = (promotable.as_ref(), backend_accepted.as_ref())
                && check()
            {
                self.note_backend_accepted(entry);
            }
        };
        let error = match first {
            Ok(value) => {
                note_acceptance();
                return Ok(value);
            }
            Err(error) => {
                note_acceptance();
                error
            }
        };
        let Some(entry) = self.entries.read().get(id).cloned() else {
            return Err(error);
        };
        if !entry.driver.classify(&error).is_recoverable() {
            return Err(error);
        }
        // Coalesce concurrent recoveries: under load, N ops failing on the same
        // expired token must drive exactly ONE refresh grant — concurrent grants
        // on a rotating refresh token can trip IdP reuse-detection and revoke the
        // token family, turning a recoverable expiry into forced interactive
        // re-auth. Serialize on the per-connection lock (shared with `bring_up`),
        // then re-check: if another op/task already refreshed while we waited,
        // skip the grant and just retry the op with the fresh creds.
        let (gen_before, refresh_gen_before) = (entry.state.lock().cred_gen, self.refresh_gen(id));
        let retained_before = entry.retained_refresh_gen.load(Ordering::SeqCst);
        let lock = self.bringup_lock_for(id);
        // Only the `cred_gen` re-check and the refresh grant need the exclusion
        // (concurrent grants on a rotating refresh token can trip IdP
        // reuse-detection). The retried `op` — potentially a long data transfer
        // — is driven OUTSIDE the guard, so N ops recovering from the same
        // expiry don't serialize behind one slow retry.
        self.recovery_queue_seam();
        let refresh_outcome = {
            let _guard = lock.lock().await;
            if entry.state.lock().cred_gen != gen_before {
                // Another op/task already refreshed while we waited — retry with
                // the fresh creds, no grant of our own.
                RecoveryStep::Retry
            } else if self.refresh_gen(id) != refresh_gen_before {
                // A refresh attempt COMPLETED while we waited and did NOT move
                // `cred_gen` — i.e. the winner's refresh FAILED. Share that
                // failure (the winner already classified + parked as needed)
                // instead of re-driving the grant with the same dead
                // credentials: N queued waiters re-granting would hammer the
                // IdP and inflate `attempts` toward `AuthFailed` off a single
                // failing winner.
                RecoveryStep::Surface
            } else if entry.retained_refresh_gen.load(Ordering::SeqCst) != retained_before {
                // The bounded acquisition already completed while we queued.
                // Share its contention outcome instead of paying the same
                // acquisition bound once per waiting operation.
                RecoveryStep::Retained
            } else {
                let creds = entry.state.lock().credentials.clone();
                // Capture the driver's identity generation at grant start — the
                // second supersession fence (alongside `gen_before` / cred_gen)
                // threaded through the whole refresh→record window. A concurrent
                // interactive `Succeeded { credentials: None }` winner bumps ONLY
                // this, so both the in-lock commit and `record_refreshed` gate on
                // it to discard a superseded refresh whole.
                let identity_before = entry.driver.identity_gen();
                let outcome = self
                    .coalesced_refresh(
                        &entry,
                        &creds,
                        gen_before,
                        identity_before,
                        RefreshIntent::Required,
                    )
                    .await;
                // A retained credential is not a completed grant. Its separate
                // attempt generation shares the result with queued waiters;
                // completed grants (success or failure) advance this generation.
                if !matches!(
                    outcome,
                    WakeOutcome::KeepServing(KeepReason::LockUnavailable)
                ) {
                    self.bump_refresh_gen(id);
                }
                match outcome {
                    WakeOutcome::Refreshed(refreshed, persisted) => {
                        self.record_refreshed(
                            &entry,
                            refreshed,
                            gen_before,
                            identity_before,
                            persisted,
                        )
                        .await;
                        RecoveryStep::Retry
                    }
                    WakeOutcome::Adopted(stored) => {
                        self.record_adopted(&entry, stored, gen_before, identity_before)
                            .await;
                        RecoveryStep::Retry
                    }
                    WakeOutcome::Superseded(stored, generation) => {
                        self.record_adopted(&entry, stored, generation, identity_before)
                            .await;
                        self.rearm_parked_refresh(&entry);
                        RecoveryStep::Retry
                    }
                    WakeOutcome::KeepServing(KeepReason::Gone) => {
                        if self.park_missing_refresh_token(&entry, gen_before, identity_before) {
                            self.rearm_parked_refresh(&entry);
                        }
                        RecoveryStep::Surface
                    }
                    WakeOutcome::KeepServing(KeepReason::LockUnavailable) => RecoveryStep::Retained,
                    WakeOutcome::KeepServing(_) => RecoveryStep::Surface,
                    WakeOutcome::Failed(refresh_err) => {
                        // Classify the refresh failure: a credential/revoked/
                        // interactive-class failure means the token is dead —
                        // park + emit `Updated` so subscribers stop seeing a
                        // healthy connection and the host re-auths. A transient
                        // failure keeps `Authenticated` (a later op / background
                        // refresh may recover).
                        use super::driver::AuthErrorClass;
                        let class = entry.driver.classify(&refresh_err);
                        let should_park = matches!(
                            class,
                            AuthErrorClass::RecoverableCredential
                                | AuthErrorClass::Revoked
                                | AuthErrorClass::NeedsInteractive
                        ) || (class == AuthErrorClass::PermissionDenied
                            && entry.state.lock().stored != StoredLineage::Never);
                        // A durable connection parked by an earlier wake only
                        // reads the store; even a lock failure must not count
                        // as another authentication attempt.
                        if should_park
                            && self.park_refresh_failure(
                                &entry,
                                &refresh_err,
                                gen_before,
                                identity_before,
                            )
                        {
                            self.rearm_parked_refresh(&entry);
                        }
                        RecoveryStep::Surface
                    }
                }
            }
        };
        match refresh_outcome {
            RecoveryStep::Retry => {
                // The retry is an operation too: whatever the refresh did or
                // did not commit, a request the backend accepted on this
                // attempt is the same evidence the first attempt would have
                // been. A retry that succeeds because another task refreshed
                // meanwhile leaves the connection parked otherwise.
                self.ensure_credential_dispatch_allowed(id)?;
                let retried = op().await;
                note_acceptance();
                retried
            }
            RecoveryStep::Retained => {
                // Local expiry cannot override the backend's rejection. Retry
                // only when a concurrent commit supplied a newer credential.
                if entry.state.lock().cred_gen == gen_before {
                    return Err(Error::new(
                        ErrorCode::Transient,
                        "cross-process refresh-lock contention prevented credential recovery; retry",
                    ));
                }
                self.ensure_credential_dispatch_allowed(id)?;
                let retried = op().await;
                note_acceptance();
                retried
            }
            RecoveryStep::Surface => Err(error),
        }
    }

    /// Promote a connection parked in `AwaitingAuth` on evidence that the
    /// backend accepted one of its own data-path requests.
    ///
    /// Note "request", not "operation": the caller may report acceptance for an
    /// operation that went on to fail, because a lost precondition or a
    /// backend's own type refusal are answers to a request the service
    /// authenticated. Which statuses qualify is the implementation's judgment
    /// — every backend in this tree deliberately excludes 404, which a missing
    /// bucket earns without the credential deciding anything.
    ///
    /// `verify` proves one probe call on one verb; the data path proves the
    /// operation the caller actually asked for, with the credentials the
    /// connection actually holds. When the two disagree the data path is the
    /// better evidence, and the disagreement is reachable: a driver's probe can
    /// be refused (a verb the account scopes differently, a gateway in front of
    /// one path, clock skew at add time) while every subsequent signed request
    /// succeeds. Without this, such a connection reports `AwaitingAuth`
    /// permanently — a host trusting the report prompts for authentication that
    /// is not needed, or calls a working connection unavailable — and for a
    /// driver with no refresh and frozen credentials nothing can ever clear it.
    ///
    /// Only `AwaitingAuth` promotes. `Anonymous` has no credentials to
    /// vindicate, `Authenticated` is already the answer, and `AuthFailed` is
    /// latched deliberately for the host to act on. Credentials are untouched,
    /// so `cred_gen` does not move; the promotion carries no `expires_at`
    /// because a successful op tells us nothing about expiry. It does not go
    /// near the refresh task either — `spawn_refresh` is what would ABORT a
    /// live one on a `None` expiry, so a connection that still has a refresh
    /// armed from an earlier authenticated stretch keeps it.
    ///
    /// A parked connection with a durable lineage keeps its timer, which only
    /// reads and adopts the store until credentials change or the connection
    /// is promoted. A connection without a durable lineage can lose its timer
    /// while parked; after promotion its next expiry is recovered reactively.
    /// `entry` is the entry the operation actually ran against, captured before
    /// it started: a remove-then-re-add reuses the id with a FRESH entry, and
    /// this op's success is no evidence about that one's credentials. The
    /// commit section re-checks identity through [`Self::is_live`] for exactly
    /// that reason, as every other `Updated`-emitting path here does.
    fn note_backend_accepted(&self, entry: &Arc<ConnEntry<D>>) {
        // Every successful proving op passes here, so the common case — a
        // connection that is already `Authenticated` — costs one state peek.
        // Only a parked connection enters the commit section.
        if !matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ) {
            return;
        }
        self.commit(|entries, emit| {
            if !Self::is_live(entries, entry) {
                return;
            }
            let id = {
                // Re-checked under the commit section: a concurrent bring-up or
                // interactive success may have promoted it in the gap.
                let mut guard = entry.state.lock();
                if guard.interactive_superseded
                    || !matches!(
                        guard.connection.auth_state,
                        ConnectionAuthState::AwaitingAuth { .. }
                    )
                {
                    return;
                }
                let now = SystemTime::now();
                guard.set_auth_state(ConnectionAuthState::Authenticated {
                    last_authenticated_at: now,
                    expires_at: None,
                });
                guard.connection.last_probed = Some(now);
                guard.attempts = 0;
                guard.connection.id.clone()
            };
            // Inside the section, like every other retirement of id-keyed state:
            // a removal landing between the write and the clear would otherwise
            // drop the SUCCESSOR connection's cooldown.
            self.clear_cooldown(&id);
            self.emit_updated(emit, entry);
        });
    }

    // ---- internals -------------------------------------------------------

    fn entry(&self, id: &ConnectionId) -> Result<Arc<ConnEntry<D>>> {
        self.entries
            .read()
            .get(id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))
    }

    /// True when `error` is a credential-class failure (vs. backend/wire).
    fn classify_reason(&self, entry: &ConnEntry<D>, error: &Error) -> bool {
        use super::driver::AuthErrorClass;
        matches!(
            entry.driver.classify(error),
            AuthErrorClass::RecoverableCredential
                | AuthErrorClass::Revoked
                | AuthErrorClass::NeedsInteractive
                | AuthErrorClass::PermissionDenied
        )
    }

    /// Apply a `validate` outcome to the entry at bring-up (`add_connection`).
    /// Returns `Err` for cancellation + non-lifecycle contract errors
    /// (`Cancelled`/`InvalidArgument`/`Internal`) so the caller removes the
    /// staged entry rather than committing a retriable-looking parked ghost;
    /// genuine auth / backend-reachability failures park and return `Ok`.
    async fn run_validation(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        creds: &SecretBundle,
        lineage: Lineage,
        cancel: Option<CancellationToken>,
        park_reason: AuthReason,
    ) -> Result<ConnectionAuthState> {
        // obtain (under the cross-process lock) → verify (outside it) → commit.
        // An `obtain` error and a `verify` rejection both flow to the same park.
        let deferred_generation = (lineage == Lineage::Fresh
            && entry
                .driver
                .defer_supplied_credentials_until_verified(creds))
        .then(|| (entry.state.lock().cred_gen, entry.driver.identity_gen()));
        let outcome = async {
            let commit = self
                .obtain_under_lock(
                    entry,
                    creds,
                    lineage,
                    lineage == Lineage::Stored,
                    cancel.clone(),
                )
                .await?;
            if let GrantOutcome::Retained(error) = &commit.outcome {
                return Err(error.clone());
            }
            self.apply_grant(entry, creds.clone(), commit, &mut None, cancel.clone())
                .await
        }
        .await;
        if let Err(error) = outcome {
            if matches!(
                error.code(),
                ErrorCode::Cancelled | ErrorCode::InvalidArgument | ErrorCode::Internal
            ) {
                return Err(error);
            }
            let reason = if self.classify_reason(entry, &error) {
                park_reason
            } else {
                AuthReason::BackendUnreachable
            };
            if let Some(generation) = deferred_generation {
                self.park_supplied_rejected(entry, creds.clone(), generation, reason, Some(error));
            } else {
                self.park(entry, reason, Some(error));
            }
            self.set_cooldown(&entry.state.lock().connection.id.clone());
        }
        self.rearm_parked_refresh(entry);
        Ok(entry.state.lock().connection.auth_state.clone())
    }

    /// Commit a locked obtain grant: run `verify` (OUTSIDE the cross-process
    /// lock, on the driver's ephemeral transport) and, on backend acceptance,
    /// `activate` + swap state. Returns `Err(error)` ONLY when the backend
    /// `verify` rejected the bearer — the caller classifies + parks (same as an
    /// `obtain` error). `Anonymous` / `AwaitingInteractive` commit directly.
    async fn apply_grant(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        creds: SecretBundle,
        commit: GrantCommit,
        supplied_update: &mut Option<Box<dyn Send + Sync>>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let (outcome, reset_stored) = match commit.outcome {
            GrantOutcome::Retained(_) => return Ok(()),
            GrantOutcome::Obtained(outcome) => (outcome, false),
            GrantOutcome::FreshNonPersistable(outcome) => (outcome, true),
            GrantOutcome::Adopted(stored) => {
                self.record_adopted(
                    entry,
                    stored,
                    commit.expected_cred_gen,
                    commit.expected_identity_gen,
                )
                .await;
                return Ok(());
            }
            GrantOutcome::Superseded(stored, generation) => {
                self.record_adopted(entry, stored, generation, commit.expected_identity_gen)
                    .await;
                self.rearm_parked_refresh(entry);
                return Ok(());
            }
            GrantOutcome::StoredGone => {
                self.commit(|entries, _| {
                    if !Self::is_live(entries, entry) {
                        return;
                    }
                    let mut state = entry.state.lock();
                    if state.cred_gen != commit.expected_cred_gen
                        || entry.driver.identity_gen() != commit.expected_identity_gen
                    {
                        return;
                    }
                    if !matches!(
                        state.connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    ) || held_access_expired(&state)
                    {
                        Self::park_awaiting_state(&mut state, AuthReason::RefreshTokenExpired);
                    }
                });
                self.rearm_parked_refresh(entry);
                return Ok(());
            }
        };
        match outcome {
            Obtained::Bearer {
                credentials,
                expires_at,
            } => {
                // Prove backend acceptance on an ephemeral transport, OUTSIDE any
                // lock. Nothing touched the live cell yet, so a rejection needs no
                // rollback. A consuming successor is already durable (persisted
                // under the lock in `obtain_and_persist`); a deferred supplied
                // candidate remains private until this result commits or parks.
                entry.driver.verify(&credentials, cancel.clone()).await?;
                let expires_at = renewal_expiry(&*entry.driver, &credentials, expires_at);
                self.commit_authenticated(
                    entry,
                    credentials,
                    expires_at,
                    commit.expected_identity_gen,
                    commit.expected_cred_gen,
                    commit.lineage,
                    reset_stored,
                    supplied_update,
                    cancel,
                )
                .await?;
            }
            Obtained::Anonymous => {
                if commit.lineage == Lineage::Fresh
                    && entry
                        .driver
                        .defer_supplied_credentials_until_verified(&creds)
                {
                    let eligible = self.commit(|entries, _| {
                        Self::is_live(entries, entry)
                            && entry.state.lock().cred_gen == commit.expected_cred_gen
                            && entry.driver.identity_gen() == commit.expected_identity_gen
                    });
                    if !eligible {
                        return Ok(());
                    }
                    // Wait for publication before taking the set's locks, then
                    // recheck membership and both generations in the same
                    // section that clears the live credential and publishes
                    // the anonymous state.
                    let set = self.clone();
                    let commit_entry = entry.clone();
                    let credentials = creds.clone();
                    let expected_cred_gen = commit.expected_cred_gen;
                    let expected_identity_gen = commit.expected_identity_gen;
                    entry
                        .driver
                        .commit_supplied_anonymous(
                            &creds,
                            expected_identity_gen,
                            cancel,
                            Box::new(move |publish| {
                                set.commit(|entries, _| {
                                    if !Self::is_live(entries, &commit_entry) {
                                        return Ok(None);
                                    }
                                    let mut state = commit_entry.state.lock();
                                    if state.cred_gen != expected_cred_gen
                                        || commit_entry.driver.identity_gen()
                                            != expected_identity_gen
                                    {
                                        return Ok(None);
                                    }
                                    let Some(identity_gen) = publish()? else {
                                        return Ok(None);
                                    };
                                    // Anonymous acceptance transfers ownership
                                    // and abandons stored lineage in this commit.
                                    state.credentials =
                                        HeldCredentials::admit(&*commit_entry.driver, credentials);
                                    state.stored = StoredLineage::Never;
                                    state.sign_in_generation = None;
                                    state.pending_sign_in = false;
                                    state.pending_interactive_sign_in = None;
                                    state.persist_debt = false;
                                    state.interactive_superseded = false;
                                    state.pending_stored_seed = false;
                                    state.pending_access_only_cleanup = None;
                                    state.cred_gen = state.cred_gen.wrapping_add(1);
                                    state.set_auth_state(ConnectionAuthState::Anonymous);
                                    state.connection.last_probed = Some(SystemTime::now());
                                    state.attempts = 0;
                                    Ok(Some(identity_gen))
                                })
                            }),
                        )
                        .await?;
                } else {
                    self.set_state(entry, creds, ConnectionAuthState::Anonymous);
                }
            }
            Obtained::AwaitingInteractive { reason } => {
                // A successful grant that merely reports interactive sign-in is
                // required must NOT advance the failure counter.
                if commit.lineage == Lineage::Fresh
                    && entry
                        .driver
                        .defer_supplied_credentials_until_verified(&creds)
                {
                    self.park_supplied_rejected(
                        entry,
                        creds,
                        (commit.expected_cred_gen, commit.expected_identity_gen),
                        reason,
                        None,
                    );
                } else {
                    self.park_awaiting(entry, reason);
                }
            }
            Obtained::WouldConsume => {
                // `AllowConsuming` never yields `WouldConsume`; defensive.
                if commit.lineage == Lineage::Fresh
                    && entry
                        .driver
                        .defer_supplied_credentials_until_verified(&creds)
                {
                    self.park_supplied_rejected(
                        entry,
                        creds,
                        (commit.expected_cred_gen, commit.expected_identity_gen),
                        AuthReason::NeverAuthenticated,
                        None,
                    );
                } else {
                    self.park_awaiting(entry, AuthReason::NeverAuthenticated);
                }
            }
        }
        Ok(())
    }

    /// Install a verified bearer on the live cell and swap state, fenced on the
    /// supersession generations captured at grant start. `verify` ran OUTSIDE the
    /// cross-process lock, so a concurrent interactive success (identity_gen) or
    /// refresh/update (cred_gen) may have committed a NEWER bundle meanwhile —
    /// discard rather than regress to this now-stale bundle. Persistable
    /// successors were written under the lock; deferred supplied candidates are
    /// not persistable. Do NOT re-persist either here.
    #[allow(clippy::too_many_arguments)]
    async fn commit_authenticated(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        effective: SecretBundle,
        expires_at: Option<SystemTime>,
        expected_identity_gen: u64,
        expected_cred_gen: u64,
        lineage: Lineage,
        reset_stored: bool,
        supplied_update: &mut Option<Box<dyn Send + Sync>>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if lineage == Lineage::Fresh
            && entry
                .driver
                .defer_supplied_credentials_until_verified(&effective)
        {
            return self
                .commit_supplied_authenticated(
                    entry,
                    effective,
                    expires_at,
                    expected_identity_gen,
                    expected_cred_gen,
                    reset_stored,
                    supplied_update,
                    cancel,
                )
                .await;
        }
        let now = SystemTime::now();
        let id = entry.state.lock().connection.id.clone();
        // Fence removal (grant completed after removal) and a concurrent set-side
        // commit (cred_gen advanced): do not touch a removed / superseded entry.
        if !self.is_registered(&id) || entry.state.lock().cred_gen != expected_cred_gen {
            return Ok(());
        }
        // Install on the live cell, identity_gen-fenced INSIDE the driver: a
        // concurrent interactive success bumped identity_gen → the fenced install
        // SKIPS (reporting `Ok(false)`) rather than regress the live cell. A driver
        // `Err` (e.g. a malformed bundle) is likewise discarded. A `Fresh` explicit
        // update (operator paste / rotation push) is a NEW identity, so it commits
        // with REPLACE semantics (overwrite/clear the refresh + M2M slots, bump
        // identity_gen); a stored-lineage bring-up / warm-continue merges onto the same
        // identity.
        //
        // The returned flag is whether the fenced install COMMITTED, computed under
        // the driver's install lock (`identity_gen == expected`). Gate the set-side
        // write on THIS flag, not a post-hoc `identity_gen()` re-read: the replace
        // path (`activate_replacing`) bumps `identity_gen` ITSELF on a successful
        // commit, so an equality re-read cannot tell the driver's own legitimate
        // bump from a racing winner's — it would false-positive on every `Fresh`
        // commit and drop the whole set-side write. A re-read would also reopen the
        // race a winner landing between the internal commit and the re-read exploits.
        let replacing = lineage == Lineage::Fresh || entry.state.lock().interactive_superseded;
        let committed = match replacing {
            true => {
                entry
                    .driver
                    .activate_replacing(&effective, expected_identity_gen)
                    .await
            }
            false => {
                entry
                    .driver
                    .activate(&effective, expected_identity_gen)
                    .await
            }
        };
        // A driver error or a NON-committed fenced install (a real racing winner
        // superseded this grant before it could install) discards set-side, exactly
        // as an identity_gen mismatch did.
        if !matches!(committed, Ok(true)) {
            return Ok(());
        }
        // Perform the final cred_gen recheck AND the set-side state write
        // under ONE held `entry.state` guard. `verify` and the fenced install ran
        // OUTSIDE the cross-process lock, so a concurrent interactive winner may
        // commit set-side (its `set_state` bumps cred_gen) meanwhile. With the
        // recheck and the write as SEPARATE lock acquisitions, that winner's
        // set-side commit could land BETWEEN them, letting this now-stale grant
        // regress `entry.credentials` / `auth_state`. Holding the guard across the
        // cred_gen check and the state write — with NO await between them —
        // serializes this commit against the winner's set-side write, so a
        // superseded grant DISCARDS rather than regresses. (The live-cell / M2M
        // resurrection is already fenced INSIDE the install by the committed flag
        // above.) Inlines `set_state`'s body because the recheck and the write must
        // share one guard (a re-entrant `set_state` call would deadlock the
        // parking_lot mutex).
        let establishing = EstablishingScope::new(&**self, entry);
        let hook_commit = {
            let mut guard = entry.state.lock();
            if guard.cred_gen != expected_cred_gen {
                return Ok(());
            }
            // The `cred_gen` flag alone gates the `Fresh` / replace path: its
            // `activate_replacing` self-bumps `identity_gen` on a successful commit,
            // so an equality re-read here would false-positive on every `Fresh`
            // commit. The `secret store` bring-up / warm-continue path's `activate` does
            // NOT bump `identity_gen`, so a racing interactive winner can bump it
            // between this grant's `activate` returning `Ok(true)` and this guard,
            // with `cred_gen` unchanged — recheck `identity_gen` on the secret store arm
            // to discard rather than commit a stale grant over the newer identity.
            if !replacing && entry.driver.identity_gen() != expected_identity_gen {
                return Ok(());
            }
            let identity_gen = entry.driver.identity_gen();
            // This gate fences a peer-store sign-in superseding the local flow;
            // driver-specific interactive handoff fences live in credentials_are_current.
            if guard.interactive_superseded
                && (!entry.driver.credentials_are_current(&effective)
                    || entry.driver.identity_gen() != identity_gen)
            {
                return Ok(());
            }
            if reset_stored {
                guard.stored = StoredLineage::Never;
                guard.sign_in_generation = None;
                guard.pending_sign_in = false;
                guard.pending_interactive_sign_in = None;
                guard.persist_debt = false;
            }
            guard.credentials = HeldCredentials::admit(&*entry.driver, effective);
            guard.interactive_superseded = false;
            guard.pending_stored_seed = false;
            guard.pending_access_only_cleanup = None;
            guard.cred_gen = guard.cred_gen.wrapping_add(1);
            let committed = guard.commit_authenticated_state(
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: now,
                    expires_at,
                },
                entry.driver.identity_gen(),
                establishing.cell(),
            );
            guard.connection.last_probed = Some(now);
            guard.attempts = 0;
            committed
        };
        // Committed ownership now protects the row. Release this candidate's
        // temporary guard before session discovery so a new interactive sign-in
        // can supersede it while the hook waits for the backend. Other queued
        // updates retain their own guards.
        drop(supplied_update.take());
        // Run the session-establishment hook BEFORE arming refresh; a hook
        // failure parks the connection rather than leaving it `Authenticated`.
        if self
            .run_on_authenticated(entry, hook_commit, &establishing, cancel)
            .await
            .is_err()
        {
            return Ok(());
        }
        self.spawn_refresh(entry, expires_at);
        Ok(())
    }

    /// Publish a deferred host bearer under the driver's publication lock and
    /// the set's membership/state locks. A removal or newer set credential
    /// refuses the mutation before it can change live tokens or ownership.
    #[allow(clippy::too_many_arguments)]
    async fn commit_supplied_authenticated(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        effective: SecretBundle,
        expires_at: Option<SystemTime>,
        expected_identity_gen: u64,
        expected_cred_gen: u64,
        reset_stored: bool,
        supplied_update: &mut Option<Box<dyn Send + Sync>>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let set = self.clone();
        let commit_entry = entry.clone();
        let credentials = effective.clone();
        let commit_cancel = cancel.clone();
        // The worker the driver runs the commit on can outlive this call; the
        // scope's cell tells it whether a hold it places would ever end.
        let establishing = EstablishingScope::new(&**self, entry);
        let scope = establishing.cell().clone();
        let identity_gen = entry
            .driver
            .commit_supplied_bearer(
                &effective,
                expected_identity_gen,
                cancel.clone(),
                Box::new(move |publish| {
                    set.commit(|entries, emit| {
                        if !Self::is_live(entries, &commit_entry)
                            || commit_entry.cancel.is_cancelled()
                            || commit_cancel
                                .as_ref()
                                .is_some_and(CancellationToken::is_cancelled)
                        {
                            return Err(Error::new(
                                ErrorCode::Cancelled,
                                "supplied update cancelled",
                            ));
                        }
                        let mut state = commit_entry.state.lock();
                        if state.cred_gen != expected_cred_gen {
                            return Ok(None);
                        }
                        let Some(identity_gen) = publish()? else {
                            return Ok(None);
                        };
                        if reset_stored {
                            state.stored = StoredLineage::Never;
                            state.sign_in_generation = None;
                            state.pending_sign_in = false;
                            state.pending_interactive_sign_in = None;
                            state.persist_debt = false;
                        }
                        state.credentials =
                            HeldCredentials::admit(&*commit_entry.driver, credentials);
                        state.interactive_superseded = false;
                        state.pending_stored_seed = false;
                        state.pending_access_only_cleanup = None;
                        state.cred_gen = state.cred_gen.wrapping_add(1);
                        let now = SystemTime::now();
                        let shown = state.view().auth_state;
                        state.commit_authenticated_state(
                            ConnectionAuthState::Authenticated {
                                last_authenticated_at: now,
                                expires_at,
                            },
                            identity_gen,
                            &scope,
                        );
                        state.connection.last_probed = Some(now);
                        state.attempts = 0;
                        // A commit that shows at once does so because its
                        // caller has gone, and with it the report the caller
                        // makes once the hook ends; it is reported here.
                        let updated = state.view();
                        if state.announced && updated.auth_state != shown {
                            drop(state);
                            emit.send(ConnectionChange::Updated(updated));
                        }
                        Ok(Some(identity_gen))
                    })
                }),
            )
            .await?;
        let Some(identity_gen) = identity_gen else {
            return Ok(());
        };
        drop(supplied_update.take());
        if self
            .run_on_authenticated(
                entry,
                AuthenticatedCommit {
                    cred_gen: expected_cred_gen.wrapping_add(1),
                    identity_gen,
                },
                &establishing,
                cancel,
            )
            .await
            .is_err()
        {
            return Ok(());
        }
        self.spawn_refresh(entry, expires_at);
        Ok(())
    }

    /// Run the driver's `on_authenticated` session-establishment hook after an
    /// authenticated commit made under `establishing`. A failure parks and
    /// emits only while this commit owns the state, so a stale hook cannot park
    /// a newer authenticated commit. Every path that ESTABLISHES a connection's
    /// credentials routes the hook through here, so the extension point runs
    /// consistently. The one transition to `Authenticated` that does not is
    /// [`Self::note_backend_accepted`], and deliberately: it commits no
    /// credentials and establishes no session — the op whose success promoted
    /// the connection already ran over the session this hook would set up.
    ///
    /// The commit's hold on the outward view ends under the same state guard
    /// as the hook's outcome: with nothing else on success, and with the park
    /// on failure, so no observer sees a failed commit as `Authenticated`.
    async fn run_on_authenticated(
        &self,
        entry: &ConnEntry<D>,
        committed: AuthenticatedCommit,
        establishing: &EstablishingScope<'_, D>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let connection = {
            let state = entry.state.lock();
            if state.cred_gen != committed.cred_gen
                || entry.driver.identity_gen() != committed.identity_gen
            {
                drop(state);
                establishing.finish();
                return Err(Error::new(
                    ErrorCode::AuthCancelled,
                    "authenticated transition was superseded",
                ));
            }
            state.connection.clone()
        };
        let outcome = entry.driver.on_authenticated(&connection, cancel).await;
        match outcome {
            Ok(()) => {
                // The hook has ended, so the commit shows. The caller reports
                // the change.
                establishing.end(&mut entry.state.lock());
                Ok(())
            }
            Err(error) => {
                // Check ownership and park under the same state lock. A newer
                // commit can arrive while the hook awaits I/O or persistence;
                // its state, attempt history and notifications belong to it.
                let superseded = self.commit(|entries, emit| {
                    let live = Self::is_live(entries, entry);
                    let mut state = entry.state.lock();
                    if !live {
                        establishing.end(&mut state);
                        return false;
                    }
                    // Generations alone cannot tell two bundle-less sign-ins
                    // apart, so the commit's own record decides as well.
                    let superseded = state.cred_gen != committed.cred_gen
                        || entry.driver.identity_gen() != committed.identity_gen
                        || !establishing.owns_commit(&state);
                    let mut changed = !superseded;
                    if !superseded {
                        self.park_state(
                            &mut state,
                            AuthReason::BackendUnreachable,
                            Some(error.clone()),
                        );
                    }
                    changed |= establishing.end(&mut state);
                    let updated = state.view();
                    let announced = state.announced;
                    drop(state);
                    if announced && changed {
                        emit.send(ConnectionChange::Updated(updated));
                    }
                    superseded
                });
                if superseded {
                    return Err(Error::new(
                        ErrorCode::AuthCancelled,
                        "authenticated transition was superseded",
                    ));
                }
                Err(error)
            }
        }
    }

    /// End the hold placed under `token` on the outward view, for a commit
    /// whose hook will not run or was abandoned, and report the change.
    fn finish_establishing(&self, entry: &ConnEntry<D>, token: u64) {
        if entry.state.lock().end_establishing(token) {
            self.emit_updated_if_live(entry);
        }
    }

    /// Store creds + auth_state, clear the failure counter on success.
    fn set_state(
        &self,
        entry: &ConnEntry<D>,
        creds: SecretBundle,
        auth_state: ConnectionAuthState,
    ) {
        let mut guard = entry.state.lock();
        guard.credentials = HeldCredentials::admit(&*entry.driver, creds);
        guard.pending_stored_seed = false;
        guard.pending_access_only_cleanup = None;
        guard.cred_gen = guard.cred_gen.wrapping_add(1);
        let authed = matches!(
            auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        );
        guard.set_auth_state(auth_state);
        guard.connection.last_probed = Some(SystemTime::now());
        if authed {
            guard.attempts = 0;
        }
    }

    fn commit_interactive_credentials(
        &self,
        entry: &ConnEntry<D>,
        mut credentials: SecretBundle,
        expires_at: Option<SystemTime>,
        lock: Option<StoreLock>,
        scope: &EstablishingCell,
    ) -> Option<AuthenticatedCommit> {
        let id = entry.state.lock().connection.id.clone();
        if !self.is_registered(&id) {
            return None;
        }
        let mut guard = entry.state.lock();
        // The flow was fenced before its terminal event was QUEUED; this is the
        // point where the queue has drained, and a newer flow may have committed
        // in the gap. Capture identity before checking the published credential
        // so a concurrent publication cannot lend its newer generation to this
        // candidate's later persistence. Refusing here leaves the winner intact.
        let identity_gen = entry.driver.identity_gen();
        if !entry.driver.credentials_are_current(&credentials)
            || entry.driver.identity_gen() != identity_gen
        {
            return None;
        }
        entry.driver.strip_interactive_metadata(&mut credentials);
        let persistable = matches!(
            credentials.fields.get("oauth"),
            Some(SecretValue::OAuthToken {
                refresh: Some(refresh),
                ..
            }) if !refresh.0.is_empty()
        );
        let access_only = !persistable
            && matches!(
                credentials.fields.get("oauth"),
                Some(SecretValue::OAuthToken { .. })
            );
        // A wake that observes this credential generation must also observe
        // its pending sign-in intent before it can read or adopt a peer's pair.
        guard.pending_sign_in = !access_only && (lock.is_some() || persistable);
        guard.pending_interactive_sign_in =
            guard.pending_sign_in.then_some(InteractivePredecessor {
                stored: guard.stored,
                sign_in_generation: guard.sign_in_generation,
            });
        // Contended access-only success retires its durable predecessor only
        // after coordinated cleanup; acquired non-persistable writes keep it.
        guard.persist_debt |= lock.is_none() && persistable;
        guard.credentials = HeldCredentials::admit(&*entry.driver, credentials);
        guard.interactive_superseded = false;
        guard.pending_stored_seed = false;
        guard.cred_gen = guard.cred_gen.wrapping_add(1);
        let committed = guard.commit_authenticated_state(
            ConnectionAuthState::Authenticated {
                last_authenticated_at: SystemTime::now(),
                expires_at,
            },
            identity_gen,
            scope,
        );
        guard.connection.last_probed = Some(SystemTime::now());
        guard.attempts = 0;
        guard.pending_access_only_cleanup =
            (access_only && lock.is_none()).then_some(AccessOnlyCleanup {
                committed,
                predecessor: guard.stored,
                sign_in_generation: guard.sign_in_generation,
            });
        Some(committed)
    }

    /// Retire an access-only sign-in's prior durable identity. The caller holds
    /// credential mutation after acquiring the host lock. The coordinated read
    /// fences deletion to the predecessor's sign-in lineage, or its exact stored
    /// generation when a sign-in marker is unavailable. A different peer sign-in
    /// settles the intent without deleting or adopting that peer's credentials.
    async fn cleanup_access_only_credentials(
        &self,
        entry: &ConnEntry<D>,
        committed: AuthenticatedCommit,
        lock: StoreLock,
    ) -> Result<bool> {
        let Some(pending) = entry
            .state
            .lock()
            .pending_access_only_cleanup
            .filter(|pending| pending.committed == committed)
        else {
            return Ok(false);
        };
        let cleanup = || async {
            let owns_cleanup = || {
                if !Self::is_live(&self.entries.read(), entry) {
                    return false;
                }
                let state = entry.state.lock();
                state.pending_access_only_cleanup == Some(pending)
                    && state.cred_gen == committed.cred_gen
                    && entry.driver.identity_gen() == committed.identity_gen
            };
            if !owns_cleanup() {
                return Ok(false);
            }
            let stored = entry.driver.load_stored_credentials().await?;
            let retire = stored.as_ref().is_some_and(|stored| {
                let StoredLineage::Held(generation) = pending.predecessor else {
                    return false;
                };
                match (
                    pending.sign_in_generation,
                    sign_in_generation_of(&stored.credentials),
                ) {
                    (Some(predecessor), Some(current)) => predecessor == current,
                    _ => generation == stored.generation,
                }
            });
            if retire {
                let attempted = AtomicBool::new(false);
                self.purge_durable_credential(entry, DurablePurge::Retire, StoreLock::Held, || {
                    let owned = owns_cleanup();
                    attempted.store(owned, Ordering::SeqCst);
                    owned
                })
                .await?;
                // A sibling can keep the predecessor alive. Only this call's
                // successful delete retires it; an earlier flag proves nothing.
                if !attempted.load(Ordering::SeqCst) {
                    return Ok(false);
                }
            }
            let entries = self.entries.read();
            if !Self::is_live(&entries, entry) {
                return Ok(false);
            }
            let mut state = entry.state.lock();
            if state.pending_access_only_cleanup != Some(pending)
                || state.cred_gen != committed.cred_gen
                || entry.driver.identity_gen() != committed.identity_gen
            {
                return Ok(false);
            }
            state.pending_access_only_cleanup = None;
            state.stored = StoredLineage::Lost;
            state.sign_in_generation = None;
            state.pending_sign_in = false;
            state.pending_interactive_sign_in = None;
            state.persist_debt = false;
            Ok(true)
        };
        // The same acquisition covers the head comparison and any deletion.
        match lock {
            StoreLock::Acquire => self.under_store_lock(entry, |_| cleanup()).await,
            StoreLock::Held => cleanup().await,
        }
    }

    /// Transition to `Authenticated` WITHOUT swapping the stored credential
    /// bundle — for an interactive `Succeeded { credentials: None }` where the
    /// driver installed tokens into its own transport/state and reports success
    /// but hands back no bundle for us to store. Resets the failure counter.
    ///
    /// Fenced on `expected_cred_gen` / `expected_identity_gen` (captured at flow
    /// start) under one held guard, mirroring [`Self::record_refreshed`]: a
    /// superseded loser's terminal `Succeeded { None }` (a driver downgrades a
    /// fence-lost sign-in to exactly that) must not overwrite the winner's
    /// `expires_at` — clobbering it to `None` would silently disarm proactive
    /// refresh. Returns the committed generations when the transition lands.
    fn set_authenticated_keep_creds(
        &self,
        entry: &ConnEntry<D>,
        expires_at: Option<SystemTime>,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        scope: &EstablishingCell,
    ) -> Option<AuthenticatedCommit> {
        let mut guard = entry.state.lock();
        if guard.interactive_superseded
            || guard.cred_gen != expected_cred_gen
            || entry.driver.identity_gen() != expected_identity_gen
        {
            return None;
        }
        let committed = guard.commit_authenticated_state(
            ConnectionAuthState::Authenticated {
                last_authenticated_at: SystemTime::now(),
                expires_at,
            },
            entry.driver.identity_gen(),
            scope,
        );
        guard.connection.last_probed = Some(SystemTime::now());
        guard.attempts = 0;
        // A bundle-less success keeps cred_gen, so release its dispatch fence here.
        guard.failed_interactive_commit_gen = None;
        Some(committed)
    }

    /// Park `AwaitingAuth { reason }` WITHOUT advancing the failure counter or
    /// recording a (non-error) attempt — for a successful validation that only
    /// reports interactive sign-in is required, or a missing durable pair whose
    /// held access token has expired. Only real `Err` outcomes (via [`Self::park`])
    /// advance toward `AuthFailed`.
    fn park_awaiting(&self, entry: &ConnEntry<D>, reason: AuthReason) {
        Self::park_awaiting_state(&mut entry.state.lock(), reason);
    }

    fn park_awaiting_state(state: &mut EntryState, reason: AuthReason) {
        state.set_auth_state(ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt: None,
        });
        state.connection.last_probed = Some(SystemTime::now());
    }

    /// Park `AwaitingAuth { reason }` (or latch `AuthFailed` past the attempt
    /// threshold), recording the attempt in bounded history.
    fn park(&self, entry: &ConnEntry<D>, reason: AuthReason, error: Option<Error>) {
        self.park_state(&mut entry.state.lock(), reason, error);
    }

    /// Retain a deferred supplied candidate only when its rejection parks the
    /// connection. A cancelled or superseded attempt leaves the old credential
    /// and the driver's ownership unchanged.
    fn park_supplied_rejected(
        &self,
        entry: &ConnEntry<D>,
        credentials: SecretBundle,
        expected: (u64, u64),
        reason: AuthReason,
        error: Option<Error>,
    ) {
        self.commit(|entries, _| {
            if !Self::is_live(entries, entry) {
                return;
            }
            let mut state = entry.state.lock();
            if state.cred_gen != expected.0 || entry.driver.identity_gen() != expected.1 {
                return;
            }
            if !entry
                .driver
                .note_supplied_rejected(&credentials, expected.1)
            {
                return;
            }
            state.credentials = HeldCredentials::admit(&*entry.driver, credentials);
            state.stored = StoredLineage::Never;
            state.sign_in_generation = None;
            state.pending_sign_in = false;
            state.pending_interactive_sign_in = None;
            state.persist_debt = false;
            state.pending_stored_seed = false;
            state.pending_access_only_cleanup = None;
            state.cred_gen = state.cred_gen.wrapping_add(1);
            if error.is_some() {
                self.park_state(&mut state, reason, error);
            } else {
                Self::park_awaiting_state(&mut state, reason);
            }
        });
    }

    fn record_attempt(
        &self,
        guard: &mut EntryState,
        error: Option<Error>,
        interactive_failure_at: Option<Instant>,
    ) -> AuthAttempt {
        let attempt = AuthAttempt {
            at: SystemTime::now(),
            error,
        };
        guard.interactive_failure_at = interactive_failure_at;
        guard.history.push(attempt.clone());
        let max = self.config.max_attempt_history;
        if guard.history.len() > max {
            let overflow = guard.history.len() - max;
            guard.history.drain(0..overflow);
        }
        attempt
    }

    fn record_counted_attempt(&self, guard: &mut EntryState, error: Option<Error>) -> AuthAttempt {
        guard.attempts = guard.attempts.saturating_add(1);
        self.record_attempt(guard, error, None)
    }

    fn park_state(&self, guard: &mut EntryState, reason: AuthReason, error: Option<Error>) {
        let attempt = self.record_counted_attempt(guard, error.clone());
        if guard.attempts >= self.config.max_auth_attempts {
            let error = error.unwrap_or_else(|| {
                Error::new(ErrorCode::AuthRequired, "auth attempt threshold reached")
            });
            guard.set_auth_state(ConnectionAuthState::AuthFailed {
                error,
                attempts: guard.attempts,
            });
        } else {
            guard.set_auth_state(ConnectionAuthState::AwaitingAuth {
                reason,
                last_attempt: Some(attempt),
            });
        }
    }

    /// Record refreshed creds (background refresh + data-path recovery): swap in
    /// the fresh bundle, set `Authenticated`, persist, respawn the refresh task.
    ///
    /// `expected_gen` / `expected_identity_gen` are the `cred_gen` and the
    /// driver's `identity_gen` the refresh's INPUT credentials were cloned at: if
    /// EITHER moved while the grant was in flight (an interactive success —
    /// including a `Succeeded { credentials: None }` that bumps ONLY
    /// `identity_gen` — or a credential update / refresh committed a NEWER
    /// lineage), the stale result is DISCARDED rather than committed. A refresh of
    /// old lineage A must not overwrite a successful rotation to B, nor let a
    /// refresh successor clobber an interactive identity set-side, in memory or
    /// the secret store.
    async fn record_refreshed(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        refreshed: Refreshed,
        expected_gen: u64,
        expected_identity_gen: u64,
        persisted: bool,
    ) {
        // Fence removal: if the connection was removed while this refresh grant
        // was in flight, do NOT re-persist the (just-deleted) secret, respawn a
        // task, or emit `Updated` for a removed id.
        let id = entry.state.lock().connection.id.clone();
        if !self.is_registered(&id) {
            return;
        }
        let now = SystemTime::now();
        // Perform the dual-generation supersession recheck AND the set-side state
        // write under ONE held `entry.state` guard, with NO `.await` between them
        // (mirrors `commit_authenticated`). This refresh grant ran OUTSIDE the
        // bring-up lock, so a concurrent interactive winner may commit a NEWER
        // lineage set-side WITHOUT taking that lock: its `AuthStreamAdapter`
        // `set_state` bumps `cred_gen`, and a `Succeeded { credentials: None }`
        // winner's driver token replacement bumps ONLY the driver's `identity_gen`.
        // With the recheck and the write as SEPARATE lock acquisitions, that
        // winner's set-side commit could land BETWEEN them, letting this now-stale
        // refresh successor regress `entry.credentials` / `auth_state` / `cred_gen`
        // back to the consumed predecessor's lineage — and, on the `!persisted`
        // fallback below, persist it OVER the winner. Holding the guard across the
        // `identity_gen` read (a driver-side atomic), the `cred_gen` check, and the
        // state write serializes this commit against the winner's set-side write,
        // so a superseded grant DISCARDS rather than regresses. Inlines
        // `set_state`'s body (state / credentials / cred_gen / auth_state write)
        // because the recheck and the write must share one guard — a re-entrant
        // `set_state` call would deadlock the parking_lot mutex.
        let establishing = EstablishingScope::new(self, entry);
        let hook_commit = {
            let mut guard = entry.state.lock();
            if guard.cred_gen != expected_gen
                || (guard.interactive_superseded
                    && !entry.driver.credentials_are_current(&refreshed.credentials))
                || entry.driver.identity_gen() != expected_identity_gen
            {
                tracing::debug!(
                    target: "ovstorage.connection",
                    connection = %id.0,
                    "discarding a refresh result superseded by a newer credential or identity commit",
                );
                return;
            }
            guard.credentials =
                HeldCredentials::admit(&*entry.driver, refreshed.credentials.clone());
            guard.interactive_superseded = false;
            guard.pending_stored_seed = false;
            guard.pending_access_only_cleanup = None;
            guard.cred_gen = guard.cred_gen.wrapping_add(1);
            let committed = guard.commit_authenticated_state(
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: now,
                    expires_at: refreshed.expires_at,
                },
                entry.driver.identity_gen(),
                establishing.cell(),
            );
            guard.connection.last_probed = Some(now);
            guard.attempts = 0;
            committed
        };
        // Persist only when the wake routine has not handled persistence.
        // The fallback acquires the host lock for its conditional write, so
        // the comparison and write cannot race a peer's refresh transaction.
        if !persisted {
            // Store or lock failures leave debt and retain the successor in memory.
            let expected = expectation(&entry.state.lock().stored);
            let persisted = self
                .under_store_lock(entry, |_| async {
                    Ok(self
                        .persist_with_debt_policy(entry, &refreshed.credentials, expected, expected_identity_gen)
                        .await)
                })
                .await
                .unwrap_or_else(|error| {
                    entry.state.lock().persist_debt = true;
                    tracing::warn!(target: "ovstorage.connection", %error, "refresh persistence lock failed");
                    PersistResult { outcome: None, superseded_cred_gen: None }
                });
            let conflicted = matches!(persisted.outcome, Some(PersistOutcome::Conflict { .. }));
            if let Some(PersistOutcome::Conflict {
                stored: Some(stored),
            }) = persisted.outcome
            {
                self.record_adopted(
                    entry,
                    stored,
                    persisted
                        .superseded_cred_gen
                        .unwrap_or(hook_commit.cred_gen),
                    expected_identity_gen,
                )
                .await;
                if persisted.superseded_cred_gen.is_some() {
                    self.rearm_parked_refresh(entry);
                }
                return;
            }
            // The `is_registered` check above and this persist are not atomic
            // (3539858875): a `remove_connection` landing between them would
            // leave the just-deleted secret re-written as an orphan. Re-check
            // liveness after the persist; if the connection was removed (and no
            // sibling shares its stable id), delete the orphan, mirroring
            // `remove_inner`'s guard.
            if !self.is_registered(&id) {
                if !conflicted {
                    let _ = self
                        .purge_durable_credential(
                            entry,
                            DurablePurge::Delete,
                            StoreLock::Acquire,
                            || !self.is_registered(&id),
                        )
                        .await;
                }
                return;
            }
        }
        // Re-run the session-establishment hook on every re-authentication (a
        // refreshed bearer may need the session re-established); park on failure.
        if self
            .run_on_authenticated(entry, hook_commit, &establishing, None)
            .await
            .is_err()
        {
            self.rearm_parked_refresh(entry);
            return;
        }
        self.spawn_refresh(entry, refreshed.expires_at);
        self.emit_updated_if_live(entry);
    }

    /// Adopt the store's current pair, regardless of the identity it represents.
    /// Both generations are checked under the state guard so an observation
    /// delayed behind another local commit cannot replace that winner.
    async fn record_adopted(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        stored: StoredCredentials,
        mut expected_cred_gen: u64,
        expected_identity_gen: u64,
    ) {
        let id = entry.state.lock().connection.id.clone();
        if !self.is_registered(&id) {
            return;
        }
        let mut stored = stored;
        loop {
            let usable = oauth_access_is_usable(&stored.credentials, self.config.refresh_skew);
            {
                let mut state = entry.state.lock();
                if state.cred_gen != expected_cred_gen
                    || entry.driver.identity_gen() != expected_identity_gen
                    || entry.cancel.is_cancelled()
                {
                    return;
                }
                // Retain observation if this first durable adoption fails.
                if !usable && state.stored == StoredLineage::Never {
                    state.stored = StoredLineage::Lost;
                }
            }
            if usable {
                break;
            }
            // A CAS winner can be refresh-only. Build its usable session under
            // the store lock instead of activating the discarded grant's staging.
            match self
                .coalesced_refresh(
                    entry,
                    &stored.credentials,
                    expected_cred_gen,
                    expected_identity_gen,
                    RefreshIntent::Adopt,
                )
                .await
            {
                WakeOutcome::Refreshed(refreshed, persisted) => {
                    // record_refreshed can itself resolve a persistence conflict
                    // through adoption, so box this recursive transition edge.
                    Box::pin(self.record_refreshed(
                        entry,
                        refreshed,
                        expected_cred_gen,
                        expected_identity_gen,
                        persisted,
                    ))
                    .await;
                    return;
                }
                WakeOutcome::Adopted(winner) => stored = winner,
                WakeOutcome::Superseded(winner, generation) => {
                    stored = winner;
                    expected_cred_gen = generation;
                }
                WakeOutcome::Failed(error) => {
                    if self.classify_reason(entry, &error)
                        || held_access_expired(&entry.state.lock())
                    {
                        self.park_refresh_failure(
                            entry,
                            &error,
                            expected_cred_gen,
                            expected_identity_gen,
                        );
                    }
                    self.rearm_parked_refresh(entry);
                    return;
                }
                WakeOutcome::KeepServing(reason) => {
                    if matches!(reason, KeepReason::Gone) {
                        self.park_missing_refresh_token(
                            entry,
                            expected_cred_gen,
                            expected_identity_gen,
                        );
                    }
                    self.rearm_parked_refresh(entry);
                    return;
                }
            }
        }
        let bundle = stored.credentials;
        let expires_at = bundle_expiry(&*entry.driver, &bundle);
        // Activation must succeed before this entry advertises authentication.
        // Session-full drivers cannot install a refresh-only pair without a grant.
        let replacing = {
            let state = entry.state.lock();
            if state.cred_gen != expected_cred_gen
                || entry.driver.identity_gen() != expected_identity_gen
            {
                return;
            }
            state.interactive_superseded
        };
        let activated = if replacing {
            entry
                .driver
                .activate_replacing(&bundle, expected_identity_gen)
                .await
        } else {
            entry.driver.activate(&bundle, expected_identity_gen).await
        };
        if !matches!(activated, Ok(true)) {
            return;
        }
        let establishing = EstablishingScope::new(&**self, entry);
        let hook_commit = {
            let mut state = entry.state.lock();
            if state.cred_gen != expected_cred_gen
                || (!replacing && entry.driver.identity_gen() != expected_identity_gen)
            {
                return;
            }
            let identity_gen = entry.driver.identity_gen();
            if replacing
                && (!entry.driver.credentials_are_current(&bundle)
                    || entry.driver.identity_gen() != identity_gen)
            {
                return;
            }
            let now = SystemTime::now();
            state.credentials = HeldCredentials::admit(&*entry.driver, bundle.clone());
            state.interactive_superseded = false;
            state.pending_stored_seed = false;
            state.pending_access_only_cleanup = None;
            state.cred_gen = state.cred_gen.wrapping_add(1);
            let committed = state.commit_authenticated_state(
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: now,
                    expires_at,
                },
                identity_gen,
                establishing.cell(),
            );
            state.connection.last_probed = Some(now);
            state.stored = StoredLineage::Held(stored.generation);
            state.sign_in_generation = sign_in_generation_of(&bundle);
            state.pending_sign_in = false;
            state.pending_interactive_sign_in = None;
            state.persist_debt = false;
            state.attempts = 0;
            committed
        };
        if self
            .run_on_authenticated(
                entry,
                hook_commit,
                &establishing,
                Some(entry.cancel.clone()),
            )
            .await
            .is_err()
        {
            self.rearm_parked_refresh(entry);
            return;
        }
        self.spawn_refresh(entry, expires_at);
        self.emit_updated_if_live(entry);
    }

    /// Whether another live connection shares `entry`'s driver stable id — used
    /// to avoid deleting a per-stable (e.g. per-host/origin) secret a sibling
    /// connection still needs. Mirrors `remove_inner`'s sibling guard.
    fn stable_id_shared_by_other(&self, entry: &ConnEntry<D>) -> bool {
        let Some(stable) = entry.driver.stable_id() else {
            return false;
        };
        self.entries.read().values().any(|other| {
            !std::ptr::eq(other.as_ref(), entry)
                && other.driver.stable_id().as_ref() == Some(&stable)
        })
    }

    /// Emit `Updated` for `entry` from inside a commit section.
    fn emit_updated(
        &self,
        emit: &Emit<'_, broadcast::Sender<ConnectionChange>>,
        entry: &ConnEntry<D>,
    ) {
        let guard = entry.state.lock();
        // Suppress `Updated` until the connection has been announced —
        // e.g. a validation hook failure during `add_connection_deferred`.
        // The pending `Added` will carry the current state.
        if !guard.announced {
            return;
        }
        let view = guard.view();
        drop(guard);
        emit.send(ConnectionChange::Updated(view));
    }

    /// Whether `entry` is still THIS set's registered entry — identity, not just
    /// "something is registered under that id". A remove-then-re-add reuses the
    /// id with a fresh entry, and the retired entry's view must not be reported
    /// as an update to the new connection.
    fn is_live(entries: &HashMap<ConnectionId, Arc<ConnEntry<D>>>, entry: &ConnEntry<D>) -> bool {
        let id = entry.state.lock().connection.id.clone();
        entries
            .get(&id)
            .is_some_and(|current| std::ptr::eq(current.as_ref(), entry))
    }

    /// Emit `Updated` for `entry`, but only while it is still registered — an
    /// operation whose connection was removed while it was in flight must not
    /// emit `Updated` for an id subscribers just saw `Removed`. Nothing follows
    /// it, so a consumer keyed by connection resurrects a dead entry.
    ///
    /// The liveness check and the emission share the commit section that orders
    /// unregistration, so the removal lands wholly before this (and nothing is
    /// emitted) or wholly after (and its `Removed` follows this `Updated`). Split
    /// across two sections they interleave, and the fence is advisory.
    ///
    /// This is the only way to emit `Updated`: every caller's mutation is
    /// committed under `entry.state`, which does not order against the `entries`
    /// map, so none of them may report it unfenced.
    fn emit_updated_if_live(&self, entry: &ConnEntry<D>) {
        self.commit(|entries, emit| {
            if Self::is_live(entries, entry) {
                self.emit_updated(emit, entry);
            }
        });
    }

    /// Park `entry` and emit its `Updated`, both only while it is still
    /// registered. For the callers that must not park a removed entry either.
    fn park_and_emit_if_live(
        &self,
        entry: &ConnEntry<D>,
        reason: AuthReason,
        error: Option<Error>,
    ) {
        self.commit(|entries, emit| {
            if !Self::is_live(entries, entry) {
                return;
            }
            self.park(entry, reason, error);
            self.emit_updated(emit, entry);
        });
    }

    /// A delayed interactive failure may park only the credential generation
    /// that started its flow. Check and publish under the same commit as a
    /// concurrent credential replacement, including after the driver yields.
    fn park_interactive_failure_if_current(
        &self,
        entry: &ConnEntry<D>,
        expected_cred_gen: u64,
        uncommitted_identity_gen: Option<u64>,
        reason: AuthReason,
        error: Error,
        caller_manages_backoff: bool,
    ) -> Result<()> {
        self.commit(|entries, emit| {
            if !Self::is_live(entries, entry) {
                return Ok(());
            }
            let mut state = entry.state.lock();
            if state.cred_gen != expected_cred_gen
                || state.interactive_superseded
                || uncommitted_identity_gen
                    .is_some_and(|generation| entry.driver.identity_gen() != generation)
            {
                return Err(Error::new(
                    ErrorCode::AuthCancelled,
                    "interactive authentication was superseded",
                ));
            }
            if caller_manages_backoff {
                if uncommitted_identity_gen.is_some() || error.code() == ErrorCode::AuthCancelled {
                    state.failed_interactive_commit_gen = Some(expected_cred_gen);
                }
                let attempt = self.record_attempt(&mut state, Some(error), Some(Instant::now()));
                state.set_auth_state(ConnectionAuthState::AwaitingAuth {
                    reason,
                    last_attempt: Some(attempt),
                });
            } else {
                self.park_state(&mut state, reason, Some(error));
            }
            drop(state);
            self.emit_updated(emit, entry);
            Ok(())
        })
    }

    /// The purge/registration lock for a driver's stable credential key.
    fn purge_lock_for(&self, stable: &ConnectionId) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.purge_locks.lock();
        if let Some(live) = locks.get(stable).and_then(Weak::upgrade) {
            return live;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(stable.clone(), Arc::downgrade(&lock));
        // Drop identities nobody is purging or registering. The entry just
        // inserted is kept alive by `lock`.
        locks.retain(|_, held| held.strong_count() > 0);
        lock
    }

    /// The ONE path that may delete a durable credential.
    ///
    /// Durable secrets are keyed by the driver's stable id, so a delete races
    /// every registration resolving to that same key. This takes the identity's
    /// lock, re-evaluates orphanhood UNDER it, and only then deletes — making
    /// "nothing live claims this identity" true AT the delete rather than merely
    /// before it. The host refresh lock precedes this registration lock and
    /// covers the delete, serializing it with peer refresh comparisons and writes.
    ///
    /// Liveness a caller tests before calling is already stale by the time the
    /// awaited delete lands; that is the defect this exists to retire, and it
    /// recurred at six separate sites. Put every such condition in
    /// `still_orphaned`, which runs under the lock. The shared-stable-id check
    /// is built in, since all six sites need it.
    ///
    /// `set/tests.rs::every_durable_credential_delete_goes_through_the_chokepoint`
    /// enforces that no call site bypasses this.
    async fn purge_durable_credential(
        &self,
        entry: &ConnEntry<D>,
        verb: DurablePurge,
        lock: StoreLock,
        still_orphaned: impl Fn() -> bool,
    ) -> Result<()> {
        let delete = || async {
            let stable = entry.driver.stable_id();
            let lock = stable.as_ref().map(|stable| self.purge_lock_for(stable));
            let _guard = match &lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            // Re-evaluated under the lock: a sibling connection sharing this stable
            // id keeps the secret, and the caller's own condition may have been
            // invalidated by a registration that landed since it was tested.
            if self.stable_id_shared_by_other(entry) || !still_orphaned() {
                return Ok(());
            }
            // Each verb deletes durable state and records the outcome:
            // a persist-debt latched before this must not be reported at teardown as
            // a preserved token that is no longer there.
            match verb {
                DurablePurge::Delete | DurablePurge::Retire => {
                    let outcome = entry.driver.delete_credentials().await; // purge-chokepoint
                    entry.record_secret_deleted(outcome.is_ok());
                    if verb == DurablePurge::Retire {
                        outcome?;
                    }
                }
                // `purge_credentials` defaults to `delete_credentials`; unlike the
                // orphan-cleanup paths its failure is surfaced to the caller.
                DurablePurge::Purge => {
                    let outcome = entry.driver.purge_credentials().await; // purge-chokepoint
                    entry.record_secret_deleted(outcome.is_ok());
                    outcome?;
                }
            }
            Ok(())
        };
        match lock {
            StoreLock::Acquire => self.under_store_lock(entry, |_| delete()).await,
            StoreLock::Held => delete().await,
        }
    }

    fn bringup_lock_for(&self, id: &ConnectionId) -> Arc<tokio::sync::Mutex<()>> {
        self.bringup_locks
            .lock()
            .entry(id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn in_cooldown(&self, id: &ConnectionId) -> bool {
        self.cooldowns
            .lock()
            .get(id)
            .map(|t| t.elapsed() < self.config.bringup_cooldown)
            .unwrap_or(false)
    }

    fn set_cooldown(&self, id: &ConnectionId) {
        self.cooldowns.lock().insert(id.clone(), Instant::now());
    }

    fn clear_cooldown(&self, id: &ConnectionId) {
        self.cooldowns.lock().remove(id);
    }

    fn bringup_gen(&self, id: &ConnectionId) -> u64 {
        self.bringup_gens
            .lock()
            .get(id)
            .map(|(generation, _)| *generation)
            .unwrap_or(0)
    }

    /// The stored outcome of the most recent COMPLETED bring-up attempt
    /// (`None` = authenticated, or no attempt recorded).
    fn bringup_outcome(&self, id: &ConnectionId) -> Option<Error> {
        self.bringup_gens
            .lock()
            .get(id)
            .and_then(|(_, outcome)| outcome.clone())
    }

    /// Record a COMPLETED bring-up attempt: bump the generation and store the
    /// winner's outcome so queued waiters share the actual error class.
    /// Cancelled attempts are never recorded (see `bring_up`).
    fn record_bringup_outcome(&self, id: &ConnectionId, outcome: Option<Error>) {
        let mut gens = self.bringup_gens.lock();
        let slot = gens.entry(id.clone()).or_insert((0, None));
        slot.0 = slot.0.wrapping_add(1);
        slot.1 = outcome;
    }

    fn refresh_gen(&self, id: &ConnectionId) -> u64 {
        self.refresh_gens.lock().get(id).copied().unwrap_or(0)
    }

    /// Record a COMPLETED refresh attempt (success or failure) under the
    /// single-flight lock, so `with_recovery` waiters queued behind a FAILED
    /// winner share the failure instead of re-driving the grant.
    fn bump_refresh_gen(&self, id: &ConnectionId) {
        let mut gens = self.refresh_gens.lock();
        let g = gens.entry(id.clone()).or_insert(0);
        *g = g.wrapping_add(1);
    }

    /// True while `id` is still a live entry — lifecycle commits check this
    /// before persisting/emitting so work finishing after `remove_connection`
    /// does not re-persist a deleted secret or emit `Updated` for a removed id.
    fn is_registered(&self, id: &ConnectionId) -> bool {
        self.entries.read().contains_key(id)
    }

    /// Arm a parked durable connection at the floor cadence. Keep the state
    /// guard through installation so a concurrent authenticated commit owns the
    /// final schedule. A stable key is observed even before its first stored
    /// credential; authenticated static credentials retain the no-timer rule.
    fn rearm_parked_refresh(self: &Arc<Self>, entry: &Arc<ConnEntry<D>>) {
        let state = entry.state.lock();
        if !matches!(
            state.connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ) && (state.stored != StoredLineage::Never
            || matches!(
                state.connection.auth_state,
                ConnectionAuthState::AwaitingAuth { .. } | ConnectionAuthState::AuthFailed { .. }
            ))
            && entry.driver.stable_id().is_some()
        {
            self.spawn_refresh(
                entry,
                Some(SystemTime::now() + self.config.min_refresh_delay),
            );
        }
    }

    /// Spawn (replacing any prior) the one background-refresh task for `entry`,
    /// waking at `expires_at - refresh_skew`. Durable lineages without an expiry
    /// poll the store at the floor cadence without refreshing an unchanged pair.
    /// Pending persistence also arms this timer for a new interactive lineage.
    /// Parked connections grant only when a changed pair needs usable access.
    /// The counting park family is reached at most once per failure episode;
    /// an empty store with expired access uses the non-counting awaiting park.
    fn spawn_refresh(self: &Arc<Self>, entry: &Arc<ConnEntry<D>>, expires_at: Option<SystemTime>) {
        let expires_at = expires_at.or_else(|| {
            let state = entry.state.lock();
            (entry.driver.stable_id().is_some()
                && (state.stored != StoredLineage::Never
                    || state.persist_debt
                    || state.pending_access_only_cleanup.is_some()
                    || matches!(
                        state.connection.auth_state,
                        ConnectionAuthState::AwaitingAuth { .. }
                            | ConnectionAuthState::AuthFailed { .. }
                    )))
            .then(|| SystemTime::now() + self.config.min_refresh_delay)
        });
        let Some(expires_at) = expires_at else {
            // Non-durable static credentials have no timer.
            if let Some(handle) = entry.refresh_task.lock().take() {
                handle.abort();
            }
            return;
        };
        let set = Arc::downgrade(self);
        let weak_entry = Arc::downgrade(entry);
        let cancel = entry.cancel.clone();
        let skew = self.config.refresh_skew;
        let min_delay = self.config.min_refresh_delay;
        let handle = tokio::spawn(async move {
            let mut next_wakeup = expires_at;
            loop {
                if weak_entry
                    .upgrade()
                    .is_some_and(|entry| entry.state.lock().pending_access_only_cleanup.is_some())
                {
                    next_wakeup = next_wakeup.min(SystemTime::now() + min_delay);
                }
                let sleep = wakeup_delay(next_wakeup, skew, min_delay);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(sleep) => {}
                }
                let (Some(set), Some(entry)) = (set.upgrade(), weak_entry.upgrade()) else {
                    return;
                };
                // Snapshot before waiting for the single-flight lock; a newer
                // commit while queued supplies its own credentials and expiry.
                let (id, gen_before) = {
                    let guard = entry.state.lock();
                    (guard.connection.id.clone(), guard.cred_gen)
                };
                let retained_before = entry.retained_refresh_gen.load(Ordering::SeqCst);
                // Serialize the grant on the per-connection bring-up lock with a
                // `cred_gen` recheck, mirroring `with_recovery`: on the
                // hostless fallback path `coalesced_refresh`
                // grants in-process, and without this a background grant could
                // race a concurrent data-path recovery grant on the same
                // rotating refresh token (IdP reuse-detection).
                let lock = set.bringup_lock_for(&id);
                let guard = lock.lock().await;
                if cancel.is_cancelled() {
                    return;
                }
                // Re-clone the credentials AND re-read the generation in ONE
                // lock acquisition AFTER acquiring the single-flight lock: a
                // credential commit landing between a stale creds clone and the
                // generation read could pass the recheck while the grant is
                // driven with the consumed pre-rotation bundle (reuse-detection
                // family revocation).
                let (creds, gen_now, read_only, observe_only) = {
                    let g = entry.state.lock();
                    let read_only = !matches!(
                        g.connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    );
                    if read_only
                        && (entry.driver.stable_id().is_none()
                            || (g.stored == StoredLineage::Never
                                && matches!(
                                    g.connection.auth_state,
                                    ConnectionAuthState::Anonymous
                                )))
                    {
                        return;
                    }
                    let observe_only = read_only
                        || (entry.driver.stable_id().is_some()
                            && g.stored != StoredLineage::Never
                            && matches!(
                                g.connection.auth_state,
                                ConnectionAuthState::Authenticated { expires_at, .. }
                                    if expires_at.is_none_or(|at| at.duration_since(SystemTime::now())
                                        .is_ok_and(|ttl| ttl > skew))
                            ));
                    (g.credentials.clone(), g.cred_gen, read_only, observe_only)
                };
                if gen_now != gen_before
                    || entry.retained_refresh_gen.load(Ordering::SeqCst) != retained_before
                {
                    // A concurrent op/task refreshed or completed a bounded
                    // acquisition while we queued. Share that attempt and re-arm.
                    drop(guard);
                    next_wakeup = match entry.state.lock().connection.auth_state {
                        ConnectionAuthState::Authenticated {
                            expires_at: Some(exp),
                            ..
                        } => exp,
                        _ => SystemTime::now() + min_delay,
                    };
                    continue;
                }
                // Capture the driver's identity generation at grant start — the
                // second supersession fence (alongside `gen_now` / cred_gen)
                // threaded through the refresh→record window so a concurrent
                // interactive `Succeeded { credentials: None }` winner (which bumps
                // ONLY identity_gen) makes this refresh discard whole.
                let identity_now = entry.driver.identity_gen();
                let outcome = set
                    .coalesced_refresh(
                        &entry,
                        &creds,
                        gen_now,
                        identity_now,
                        if observe_only {
                            RefreshIntent::Observe
                        } else {
                            RefreshIntent::Required
                        },
                    )
                    .await;
                // A completed attempt (success or failure) is shared with
                // queued `with_recovery` waiters via the refresh generation.
                // Observation is not a failed grant: a queued 401 must still
                // refresh, including replayable credentials on a parked entry.
                if !(matches!(
                    outcome,
                    WakeOutcome::KeepServing(KeepReason::LockUnavailable)
                ) || observe_only
                    && matches!(outcome, WakeOutcome::KeepServing(KeepReason::Unchanged)))
                {
                    set.bump_refresh_gen(&id);
                }
                if read_only {
                    // No park of any kind on a parked wake, including host-lock
                    // failures. Attempts, history and auth state stay untouched
                    // until a changed pair can be adopted.
                    match outcome {
                        WakeOutcome::Adopted(stored) => {
                            set.record_adopted(&entry, stored, gen_now, identity_now)
                                .await;
                        }
                        WakeOutcome::Superseded(stored, generation) => {
                            set.record_adopted(&entry, stored, generation, identity_now)
                                .await;
                        }
                        WakeOutcome::Refreshed(refreshed, persisted) => {
                            set.record_refreshed(
                                &entry,
                                refreshed,
                                gen_now,
                                identity_now,
                                persisted,
                            )
                            .await;
                        }
                        _ => {}
                    }
                    next_wakeup = SystemTime::now() + min_delay;
                    continue;
                }
                match outcome {
                    WakeOutcome::Refreshed(refreshed, persisted) => {
                        next_wakeup = refreshed
                            .expires_at
                            .unwrap_or_else(|| SystemTime::now() + Duration::from_secs(3600));
                        set.record_refreshed(&entry, refreshed, gen_now, identity_now, persisted)
                            .await;
                        drop(guard);
                    }
                    WakeOutcome::Adopted(stored) => {
                        next_wakeup = bundle_expiry(&*entry.driver, &stored.credentials)
                            .unwrap_or_else(|| SystemTime::now() + Duration::from_secs(3600));
                        set.record_adopted(&entry, stored, gen_now, identity_now)
                            .await;
                        drop(guard);
                    }
                    WakeOutcome::Superseded(stored, generation) => {
                        set.record_adopted(&entry, stored, generation, identity_now)
                            .await;
                        next_wakeup = match entry.state.lock().connection.auth_state {
                            ConnectionAuthState::Authenticated { expires_at, .. } => {
                                expires_at.unwrap_or_else(|| SystemTime::now() + min_delay)
                            }
                            _ => SystemTime::now() + min_delay,
                        };
                        drop(guard);
                    }
                    WakeOutcome::KeepServing(KeepReason::Gone) => {
                        set.park_missing_refresh_token(&entry, gen_now, identity_now);
                        next_wakeup = match entry.state.lock().connection.auth_state {
                            ConnectionAuthState::Authenticated { expires_at, .. } => {
                                expires_at.unwrap_or_else(|| SystemTime::now() + min_delay)
                            }
                            _ => SystemTime::now() + min_delay,
                        };
                    }
                    WakeOutcome::KeepServing(KeepReason::ReadFailed(error)) => {
                        tracing::warn!(
                            target: "ovstorage.connection",
                            error = %error,
                            "credential store read failed; keeping current credentials",
                        );
                        next_wakeup = SystemTime::now() + skew;
                    }
                    WakeOutcome::KeepServing(
                        KeepReason::Unchanged | KeepReason::LockUnavailable,
                    ) => {
                        next_wakeup = SystemTime::now() + min_delay;
                    }
                    WakeOutcome::Failed(error) => {
                        use super::driver::AuthErrorClass;
                        match entry.driver.classify(&error) {
                            // A durable lineage waits for a peer's new pair.
                            // The next wake only reads, so a dead grant is
                            // attempted and counted at most once per episode.
                            AuthErrorClass::RecoverableCredential
                            | AuthErrorClass::Revoked
                            | AuthErrorClass::NeedsInteractive
                            | AuthErrorClass::PermissionDenied => {
                                let parked =
                                    set.park_refresh_failure(&entry, &error, gen_now, identity_now);
                                if parked && entry.driver.stable_id().is_none() {
                                    return;
                                }
                                next_wakeup = SystemTime::now() + min_delay;
                            }
                            // Transient errors keep serving and retry at the
                            // floor cadence without counting an auth attempt.
                            AuthErrorClass::NotAuth => {
                                tracing::warn!(
                                    target: "ovstorage.connection",
                                    error = %error,
                                    "background token refresh hit a transient failure; retrying",
                                );
                                next_wakeup = SystemTime::now() + skew;
                            }
                        }
                    }
                }
            }
        });
        // Install the new task under a single guard and abort the displaced one
        // (not drop-detach): concurrent credential commits must not leave two
        // refresh loops racing the same rotating refresh token.
        let mut slot = entry.refresh_task.lock();
        if let Some(old) = slot.replace(handle) {
            old.abort();
        }
    }

    /// Drive `driver.obtain` under the SAME stable-id-keyed cross-process
    /// refresh lock `coalesced_refresh` uses.
    ///
    /// A warm-continue / rotation SEED grant (`obtain`) is otherwise the one
    /// grant path outside the reuse-detection serialization — and the
    /// highest-frequency one, at connection bring-up: two processes, or two
    /// same-host sibling connections (distinct `ConnectionId`s, one stable id),
    /// warm-continuing the same discovery URL both consume the same refresh
    /// token, and a reuse-detecting IdP revokes the whole family
    /// (3539838324). Serializing `obtain` on the stable-keyed lock coalesces it
    /// with `coalesced_refresh` and with peer processes. A ZERO freshness
    /// window: `obtain` must always run (it mints THIS process's access token);
    /// the set-side keyring-head reload (by `Lineage`, in `obtain_and_persist`)
    /// before the grant picks up a peer's completed rotation. Falls back to an
    /// unlocked obtain when no provider or stable id is available. A bounded
    /// timeout returns `GrantOutcome::Retained` without a reload, grant, or
    /// persistence. Initial validation parks and explicit updates return the
    /// retryable cause. Stored revalidation retains only valid access; expired
    /// or missing access gets two bounded acquisition attempts before an error.
    /// A missing bounded callback uses the legacy serialized callback, which
    /// may wait indefinitely. Both runtime flavors keep acquired
    /// transactions under the host lock.
    /// Callers already hold the per-`ConnectionId`
    /// `bringup_lock`, so lock ordering (bringup → host) is the same as
    /// `coalesced_refresh`'s; no deadlock. `loaded_from_store` records whether
    /// the input came from a preliminary read, without advancing the entry's
    /// generation before the locked transaction succeeds.
    async fn obtain_under_lock(
        &self,
        entry: &ConnEntry<D>,
        creds: &SecretBundle,
        lineage: Lineage,
        loaded_from_store: bool,
        cancel: Option<CancellationToken>,
    ) -> Result<GrantCommit> {
        if lineage == Lineage::Fresh && !creds.fields.is_empty() {
            // A contended store lock can skip obtain_supplied entirely. Record
            // provenance first so parked entries retain their ownership rules.
            entry.driver.note_supplied(creds);
        }
        // Capture the supersession fences BEFORE the grant, so they cover the
        // whole obtain→verify→activate window: a concurrent interactive success
        // bumps the driver's identity_gen (live cell), a concurrent refresh /
        // update bumps this entry's cred_gen — the commit discards rather than
        // regress if either advanced.
        //
        // Read `cred_gen` FIRST (parity with the sibling capture sites
        // `with_recovery` and the background-refresh task): a concurrent refresh
        // bumps only `cred_gen`, so capturing it before `identity_gen` ensures a
        // refresh committing between the two reads is caught pre-bump →
        // mismatch → discarded, rather than captured post-bump.
        let expected_cred_gen = entry.state.lock().cred_gen;
        let expected_identity_gen = entry.driver.identity_gen();
        let make = |outcome: GrantOutcome| GrantCommit {
            outcome,
            expected_identity_gen,
            expected_cred_gen,
            lineage,
        };

        let mut unlocked_outcome = None;
        if self.store_lock_is_lazy() && creds.fields.is_empty() {
            match lineage {
                Lineage::Fresh => {
                    let outcome = entry
                        .driver
                        .obtain_supplied(creds, GrantPolicy::AllowConsuming, cancel.clone())
                        .await?;
                    if entry
                        .driver
                        .defer_supplied_credentials_until_verified(creds)
                    {
                        return Ok(make(GrantOutcome::FreshNonPersistable(outcome)));
                    }
                    if !matches!(outcome, Obtained::Bearer { .. }) {
                        return Ok(make(GrantOutcome::Obtained(outcome)));
                    }
                    unlocked_outcome = Some(outcome);
                }
                Lineage::Stored if !loaded_from_store => {
                    let has_durable_state = entry.state.lock().has_durable_state();
                    if !has_durable_state && entry.driver.load_stored_credentials().await?.is_none()
                    {
                        let outcome = entry
                            .driver
                            .obtain(creds, GrantPolicy::AllowConsuming, cancel.clone())
                            .await?;
                        if !matches!(outcome, Obtained::Bearer { .. }) {
                            return Ok(make(GrantOutcome::Obtained(outcome)));
                        }
                        unlocked_outcome = Some(outcome);
                    }
                }
                Lineage::Stored => {}
            }
        }

        let mut attempts = 0;
        let outcome = loop {
            let outcome = self
                .try_under_store_lock(entry, |lock| {
                    let unlocked_outcome = unlocked_outcome.clone();
                    let cancel = cancel.clone();
                    async move {
                        if let Some(outcome) = unlocked_outcome {
                            // Reuse the empty-bundle grant without reloading a peer's rotating token.
                            self.commit_obtained(
                                entry,
                                outcome,
                                lineage,
                                expected_cred_gen,
                                expected_identity_gen,
                                lock,
                            )
                            .await
                        } else {
                            self.obtain_and_persist(
                                entry,
                                creds,
                                lineage,
                                loaded_from_store,
                                expected_cred_gen,
                                expected_identity_gen,
                                cancel,
                                lock,
                            )
                            .await
                        }
                    }
                })
                .await?;
            attempts += 1;
            if matches!(outcome, LockedRefresh::Contended)
                && lineage == Lineage::Stored
                && !retained_access_is_valid(&entry.state.lock())
                && attempts < REFRESH_LOCK_ATTEMPTS
            {
                if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        "credential validation cancelled",
                    ));
                }
                continue;
            }
            break outcome;
        };
        match outcome {
            LockedRefresh::Ran(outcome) => Ok(make(outcome)),
            LockedRefresh::Contended => {
                if lineage == Lineage::Stored {
                    entry.retained_refresh_gen.fetch_add(1, Ordering::SeqCst);
                }
                let error = if lineage == Lineage::Stored
                    && !retained_access_is_valid(&entry.state.lock())
                {
                    refresh_lock_contention_error()
                } else {
                    refresh_lock_retry_error()
                };
                Ok(make(GrantOutcome::Retained(error)))
            }
            LockedRefresh::Skipped => Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "store lock skipped a zero-window transaction",
            )),
        }
    }

    /// Run a store transaction under the host's stable-keyed refresh lock.
    /// Writes require acquisition. Contention is retriable; hosts without the
    /// bounded callback use the legacy serialized callback.
    async fn under_store_lock<T, F>(
        &self,
        entry: &ConnEntry<D>,
        run: impl FnMut(StoreLock) -> F,
    ) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        match self.try_under_store_lock(entry, run).await? {
            LockedRefresh::Ran(result) => Ok(result),
            LockedRefresh::Contended => Err(Error::new(
                ErrorCode::Transient,
                "cross-process refresh lock acquisition timed out; retry the credential store operation",
            )),
            LockedRefresh::Skipped => Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "store lock skipped a zero-window transaction",
            )),
        }
    }

    /// The callback receives `Held` only while the host lock is held. Hostless
    /// callers run inline with `Acquire`. Current-thread runtimes keep the
    /// host lock on a worker while driving the transaction on their runtime.
    async fn try_under_store_lock<T, F>(
        &self,
        entry: &ConnEntry<D>,
        mut run: impl FnMut(StoreLock) -> F,
    ) -> Result<LockedRefresh<T>>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let stable = entry.driver.stable_id();
        let multi_thread = matches!(
            tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
            Ok(tokio::runtime::RuntimeFlavor::MultiThread)
        );
        let provider: Option<Arc<dyn CrossProcessRefreshLock>> = self
            .refresh_lock
            .clone()
            .or_else(|| crate::marshal::host().map(|_| Arc::new(HostRefreshLock) as Arc<_>));
        let (Some(provider), Some(stable)) = (provider, stable) else {
            return run(StoreLock::Acquire).await.map(LockedRefresh::Ran);
        };
        if !multi_thread {
            return with_async_refresh_lock(
                provider,
                entry.driver.backend_kind().to_string(),
                stable,
                Duration::ZERO,
                || run(StoreLock::Held),
            )
            .await;
        }
        let backend_kind = entry.driver.backend_kind().to_string();
        let slot = Mutex::new(None);
        let outcome = {
            let mut locked = || -> Result<()> {
                let outcome = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(run(StoreLock::Held))
                });
                *slot.lock() = Some(outcome);
                Ok(())
            };
            tokio::task::block_in_place(|| {
                provider.with_lock(&backend_kind, &stable, Duration::ZERO, &mut locked)
            })?
        };
        finish_refresh_lock(outcome, slot.into_inner(), &backend_kind)
    }

    /// Check a pending interactive sign-in against the coordinated durable head.
    /// A rotation of its predecessor can be replaced; a different sign-in must
    /// survive. The caller holds the host lock across this check and the write.
    fn check_interactive_head(
        &self,
        entry: &ConnEntry<D>,
        pending: InteractivePredecessor,
        stored: Option<StoredCredentials>,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
    ) -> Result<InteractiveHead> {
        let mut state = entry.state.lock();
        if state.cred_gen != expected_cred_gen
            || entry.driver.identity_gen() != expected_identity_gen
            || state.pending_interactive_sign_in != Some(pending)
        {
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "interactive authentication was superseded",
            ));
        }
        let Some(stored) = stored else {
            return Ok(InteractiveHead::Write(Expect::Absent));
        };
        let predecessor = match pending.stored {
            StoredLineage::Held(generation) => match (
                pending.sign_in_generation,
                sign_in_generation_of(&stored.credentials),
            ) {
                (Some(previous), Some(current)) => previous == current,
                _ => generation == stored.generation,
            },
            StoredLineage::Never | StoredLineage::Lost => false,
        };
        if predecessor {
            return Ok(InteractiveHead::Write(Expect::Generation(
                stored.generation,
            )));
        }
        state.pending_sign_in = false;
        state.pending_interactive_sign_in = None;
        state.persist_debt = false;
        state.interactive_superseded = true;
        state.stored = StoredLineage::Lost;
        state.sign_in_generation = None;
        state.cred_gen = state.cred_gen.wrapping_add(1);
        Self::park_awaiting_state(&mut state, AuthReason::ManuallyRequested);
        Ok(InteractiveHead::Superseded(stored, state.cred_gen))
    }

    async fn prepare_interactive_sign_in(
        &self,
        entry: &ConnEntry<D>,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
    ) -> Result<Option<InteractiveHead>> {
        let Some(pending) = entry.state.lock().pending_interactive_sign_in else {
            return Ok(None);
        };
        let stored = entry.driver.load_stored_credentials().await?;
        self.check_interactive_head(
            entry,
            pending,
            stored,
            expected_cred_gen,
            expected_identity_gen,
        )
        .map(Some)
    }

    /// Persist against the caller's observed stored generation. Pending
    /// interactive sign-ins first check their captured predecessor lineage.
    /// Conditional conflicts return for adoption and retire debt; they never
    /// retry against a peer's generation. Only exhausted write errors leave
    /// debt, keeping the in-memory rotation successor authoritative until a
    /// later durable write succeeds. Non-persistable bundles leave state intact.
    async fn persist_with_debt_policy(
        &self,
        entry: &ConnEntry<D>,
        bundle: &SecretBundle,
        expected: Expect,
        expected_identity_gen: u64,
    ) -> PersistResult {
        /// Bounded persist attempts before declaring persist-debt.
        const MAX_ATTEMPTS: u32 = 3;
        /// Short backoff between persist attempts (a transient keyring/store
        /// outage often clears within a few ms).
        const RETRY_BACKOFF: Duration = Duration::from_millis(20);
        let (pending_sign_in, persist_cred_gen) = {
            let state = entry.state.lock();
            (state.pending_sign_in, state.cred_gen)
        };
        let expected = match self
            .prepare_interactive_sign_in(entry, persist_cred_gen, expected_identity_gen)
            .await
        {
            Ok(Some(InteractiveHead::Write(expected))) => expected,
            Ok(Some(InteractiveHead::Superseded(stored, generation))) => {
                return PersistResult {
                    outcome: Some(PersistOutcome::Conflict {
                        stored: Some(stored),
                    }),
                    superseded_cred_gen: Some(generation),
                };
            }
            Ok(None) => expected,
            Err(error) => {
                let mut state = entry.state.lock();
                if error.code() != ErrorCode::AuthCancelled
                    && state.cred_gen == persist_cred_gen
                    && entry.driver.identity_gen() == expected_identity_gen
                {
                    state.persist_debt = true;
                }
                tracing::warn!(target: "ovstorage.connection", %error, "interactive credential lineage read failed; persistence deferred");
                return PersistResult {
                    outcome: None,
                    superseded_cred_gen: None,
                };
            }
        };
        let kind = if pending_sign_in || matches!(expected, Expect::Absent | Expect::Any) {
            WriteKind::SignIn
        } else {
            WriteKind::Rotation
        };
        let mut attempt: u32 = 0;
        loop {
            if entry.state.lock().cred_gen != persist_cred_gen
                || entry.driver.identity_gen() != expected_identity_gen
            {
                return PersistResult {
                    outcome: None,
                    superseded_cred_gen: None,
                };
            }
            attempt += 1;
            match entry
                .driver
                .persist_stored_credentials(bundle, expected, kind, expected_identity_gen)
                .await
            {
                Ok(outcome) => {
                    let mut state = entry.state.lock();
                    // A completed older write cannot retire the pending intent
                    // or debt of a newer interactive credential commit.
                    if state.cred_gen != persist_cred_gen
                        || entry.driver.identity_gen() != expected_identity_gen
                    {
                        return PersistResult {
                            outcome: None,
                            superseded_cred_gen: None,
                        };
                    }
                    match &outcome {
                        PersistOutcome::Written { generation }
                        | PersistOutcome::Unchanged { generation } => {
                            state.stored = StoredLineage::Held(*generation);
                            if kind == WriteKind::SignIn {
                                state.sign_in_generation = Some(*generation);
                            }
                            state.pending_sign_in = false;
                            state.pending_interactive_sign_in = None;
                            state.persist_debt = false;
                            entry.durable_secret_deleted.store(false, Ordering::SeqCst);
                        }
                        PersistOutcome::Conflict { stored } => {
                            state.pending_sign_in = false;
                            state.pending_interactive_sign_in = None;
                            state.persist_debt = false;
                            if stored.is_none() {
                                state.stored = StoredLineage::Lost;
                            }
                        }
                        PersistOutcome::NotPersistable => {}
                    }
                    return PersistResult {
                        outcome: Some(outcome),
                        superseded_cred_gen: None,
                    };
                }
                Err(err) if err.code() == ErrorCode::AuthCancelled => {
                    // A superseded candidate owes no write to the winner's
                    // lineage. Its caller discards it at the identity fence.
                    return PersistResult {
                        outcome: None,
                        superseded_cred_gen: None,
                    };
                }
                Err(err) if attempt < MAX_ATTEMPTS => {
                    tracing::debug!(
                        target: "ovstorage.connection",
                        error = %err,
                        attempt,
                        "secret persist failed; retrying under the debt policy",
                    );
                    tokio::time::sleep(RETRY_BACKOFF).await;
                }
                Err(err) => {
                    // Final failure: strand the stored copy, keep memory authoritative.
                    {
                        let mut state = entry.state.lock();
                        if state.cred_gen != persist_cred_gen
                            || entry.driver.identity_gen() != expected_identity_gen
                        {
                            return PersistResult {
                                outcome: None,
                                superseded_cred_gen: None,
                            };
                        }
                        state.persist_debt = true;
                    }
                    tracing::warn!(
                        target: "ovstorage.connection",
                        error = %err,
                        attempts = MAX_ATTEMPTS,
                        "secret persist failed after all retries; the durable store \
                         is stranded on the pre-rotation predecessor while in-memory \
                         credentials hold the rotated successor (memory is \
                         authoritative). A stored-lineage bring-up will grant the \
                         in-memory successor and skip the stale head reload until a \
                         later persist retires the debt",
                    );
                    return PersistResult {
                        outcome: None,
                        superseded_cred_gen: None,
                    };
                }
            }
        }
    }

    /// Reload the secret store head (secret store lineage) → `obtain(AllowConsuming)` →
    /// commit the effective successor to in-memory `entry.credentials` → persist
    /// it. Runs INSIDE the cross-process lock (and on the unlocked fallback).
    /// Committing the rotated successor to MEMORY and persisting it HERE, before
    /// the caller's `verify`, is what makes a consumed rotation survive a verify
    /// rejection AND a persist failure: memory holds the successor, the secret store
    /// holds it (or, on persist failure, latches debt while memory stays
    /// authoritative), and nothing was installed on the live cell to roll back.
    /// `expected_cred_gen` / `expected_identity_gen` are the entry's `cred_gen`
    /// and the driver's `identity_gen` captured at grant start: the memory commit
    /// AND the persist are fenced on BOTH (WITHOUT bumping `cred_gen`) so a
    /// concurrent interactive success / credential update / refresh that won
    /// meanwhile is not regressed — see the superseded-discard note at the commit.
    #[allow(clippy::too_many_arguments)]
    async fn obtain_and_persist(
        &self,
        entry: &ConnEntry<D>,
        creds: &SecretBundle,
        lineage: Lineage,
        loaded_from_store: bool,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        cancel: Option<CancellationToken>,
        lock: StoreLock,
    ) -> Result<GrantOutcome> {
        let pending_cleanup = entry.state.lock().pending_access_only_cleanup;
        if lineage == Lineage::Stored
            && let Some(pending) = pending_cleanup
        {
            let committed = pending.committed;
            if committed.cred_gen != expected_cred_gen
                || committed.identity_gen != expected_identity_gen
            {
                return Ok(GrantOutcome::Retained(refresh_lock_retry_error()));
            }
            let _mutation = entry.credential_mutation.lock().await;
            return if self
                .cleanup_access_only_credentials(entry, committed, lock)
                .await?
            {
                Ok(GrantOutcome::StoredGone)
            } else {
                Ok(GrantOutcome::Retained(refresh_lock_retry_error()))
            };
        }
        if lineage == Lineage::Stored
            && let Some(InteractiveHead::Superseded(stored, generation)) = self
                .prepare_interactive_sign_in(entry, expected_cred_gen, expected_identity_gen)
                .await?
        {
            return Ok(GrantOutcome::Superseded(stored, generation));
        }
        let base = match lineage {
            Lineage::Fresh => creds.clone(),
            // Persist-debt short-circuit: a prior rotation stranded the secret store on
            // a CONSUMED predecessor while memory holds the successor (passed in as
            // `creds`). Memory is strictly newer, so skip `load_stored_credentials`
            // and grant it directly — reloading the stale head would replay it into IdP
            // reuse-detection. A successful `persist_with_debt_policy` below retires
            // the debt, after which the normal head-reload resumes.
            Lineage::Stored if entry.state.lock().persist_debt => creds.clone(),
            Lineage::Stored => match entry.driver.load_stored_credentials().await {
                Ok(Some(loaded)) => {
                    let mut state = entry.state.lock();
                    if state.cred_gen == expected_cred_gen
                        && entry.driver.identity_gen() == expected_identity_gen
                    {
                        state.stored = StoredLineage::Held(loaded.generation);
                        state.sign_in_generation = sign_in_generation_of(&loaded.credentials);
                    }
                    loaded.credentials
                }
                Ok(None) => {
                    let mut state = entry.state.lock();
                    if loaded_from_store || state.stored != StoredLineage::Never {
                        if state.cred_gen == expected_cred_gen
                            && entry.driver.identity_gen() == expected_identity_gen
                        {
                            state.stored = StoredLineage::Lost;
                        }
                        // A deleted durable pair cannot authorize a grant from
                        // the cached copy, even when an absent-slot write would win.
                        return Ok(GrantOutcome::StoredGone);
                    }
                    // Client credentials and anonymous connections have no
                    // durable OAuth lineage and obtain from their own bundle.
                    creds.clone()
                }
                // Secret-store READ error: fail CLOSED — cannot confirm `creds` is the
                // persisted head, and granting a possibly-consumed token trips IdP
                // reuse-detection.
                Err(err) => return Err(err),
            },
        };
        let obtained = match lineage {
            Lineage::Fresh => {
                entry
                    .driver
                    .obtain_supplied(&base, GrantPolicy::AllowConsuming, cancel)
                    .await
            }
            Lineage::Stored => {
                entry
                    .driver
                    .obtain(&base, GrantPolicy::AllowConsuming, cancel)
                    .await
            }
        };
        let outcome = match obtained {
            Ok(outcome) => outcome,
            Err(error)
                if matches!(lineage, Lineage::Stored)
                    && matches!(
                        error.code(),
                        ErrorCode::AuthRequired
                            | ErrorCode::AuthExpired
                            | ErrorCode::PermissionDenied
                    ) =>
            {
                let _mutation = entry.credential_mutation.lock().await;
                let still_current = {
                    let state = entry.state.lock();
                    state.cred_gen == expected_cred_gen
                        && entry.driver.identity_gen() == expected_identity_gen
                };
                if still_current {
                    let id = entry.state.lock().connection.id.clone();
                    let _ = self.purge_persisted_credentials_with(&id, lock).await;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if lineage == Lineage::Fresh
            && entry
                .driver
                .defer_supplied_credentials_until_verified(creds)
        {
            // This candidate has no consumed successor to preserve. Keep the
            // held bundle intact until verification commits or rejection parks.
            return Ok(GrantOutcome::FreshNonPersistable(outcome));
        }
        self.commit_obtained(
            entry,
            outcome,
            lineage,
            expected_cred_gen,
            expected_identity_gen,
            lock,
        )
        .await
    }

    /// Fence the obtained successor's memory commit and conditional persistence.
    /// An empty-bundle grant can run before locking; committing its result uses
    /// the same transaction as a grant obtained under the store lock.
    async fn commit_obtained(
        &self,
        entry: &ConnEntry<D>,
        outcome: Obtained,
        lineage: Lineage,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        lock: StoreLock,
    ) -> Result<GrantOutcome> {
        if let Obtained::Bearer { credentials, .. } = &outcome {
            // Commit the rotated successor to in-memory `entry.credentials` as
            // part of the grant transaction — BEFORE persist and REGARDLESS of the
            // later `verify` outcome. Without this, a verify REJECTION plus a
            // persist failure strands the successor: memory keeps the consumed
            // predecessor while the secret store holds the successor, and the next
            // secret store-lineage grant replays the consumed predecessor into IdP
            // reuse-detection.
            //
            // Dual-generation supersession fence (mirrors `commit_authenticated`):
            // the memory commit AND the persist are applied ONLY if NEITHER
            // `cred_gen` NOR the driver's `identity_gen` advanced since grant start.
            // A concurrent interactive success / credential update / refresh runs
            // lock-free (outside the bring-up lock this grant holds): a
            // `Succeeded { credentials: Some(..) }` / update / refresh bumps
            // `cred_gen`, while a `Succeeded { credentials: None }` bumps ONLY the
            // driver's `identity_gen` (it installs a new live-cell identity but
            // hands back no bundle, so nothing bumps `cred_gen`). Fencing on
            // `cred_gen` alone let that identity-only winner slip through, so this
            // grant would (a) on a persist failure latch a SPURIOUS `persist_debt`
            // stranding the durable head on a superseded lineage — a cross-process
            // consumed-token replay — and (b) for an M2M `client_credentials` grant
            // durably RESURRECT the superseded identity in memory AND the secret store
            // before `commit_authenticated` later discards it set-side. If EITHER
            // generation advanced the grant is superseded → DISCARD it whole: no
            // memory write, no persist, no `persist_debt`. Read BOTH gens under the
            // SAME `entry.state` guard as the memory write (no await between) to
            // serialize against the winner's set-side commit. On the non-superseded
            // path this still commits + persists exactly as before; on the
            // verify-success path `commit_authenticated` re-commits the same
            // successor via `set_state` (bumping cred_gen).
            let superseded = {
                let mut g = entry.state.lock();
                if g.cred_gen != expected_cred_gen
                    || entry.driver.identity_gen() != expected_identity_gen
                {
                    true
                } else {
                    g.credentials = HeldCredentials::admit(&*entry.driver, credentials.clone());
                    g.pending_stored_seed = false;
                    g.pending_access_only_cleanup = None;
                    g.pending_sign_in |= lineage == Lineage::Fresh;
                    if lineage == Lineage::Fresh {
                        g.pending_interactive_sign_in = None;
                    }
                    false
                }
            };
            if superseded {
                return Ok(GrantOutcome::Obtained(outcome));
            }
            // Persist the effective (possibly rotated) successor now, before the
            // caller runs `verify`. Fenced on liveness so a removal mid-grant does
            // not re-persist a deleted secret; re-fence + orphan-delete if removed
            // during the (non-atomic) persist. The persist runs under the
            // debt policy: a keyring write failure marks persist-debt (keeping the
            // successor live in memory) rather than silently stranding memory on a
            // predecessor the next reload would replay.
            let id = entry.state.lock().connection.id.clone();
            if self.is_registered(&id) {
                let expected = expectation(&entry.state.lock().stored);
                let persisted = self
                    .persist_with_debt_policy(entry, credentials, expected, expected_identity_gen)
                    .await;
                let reset_stored = lineage == Lineage::Fresh
                    && matches!(persisted.outcome, Some(PersistOutcome::NotPersistable));
                if let Some(PersistOutcome::Conflict { stored }) = persisted.outcome {
                    return Ok(match (stored, persisted.superseded_cred_gen) {
                        (Some(stored), Some(generation)) => {
                            GrantOutcome::Superseded(stored, generation)
                        }
                        (Some(stored), None) => GrantOutcome::Adopted(stored),
                        (None, _) => GrantOutcome::Obtained(outcome),
                    });
                }
                let _ = self
                    .purge_durable_credential(entry, DurablePurge::Delete, lock, || {
                        !self.is_registered(&id)
                    })
                    .await;
                if reset_stored {
                    return Ok(GrantOutcome::FreshNonPersistable(outcome));
                }
            }
        }
        Ok(GrantOutcome::Obtained(outcome))
    }

    /// Re-read and classify the durable pair under the host's cross-process
    /// refresh lock. A changed pair with usable access is returned for adoption;
    /// an authenticated connection refreshes an unchanged pair and conditionally
    /// persists before the lock releases. Parked connections with a stored lineage
    /// grant only a changed pair that lacks usable access. Reactive recovery of a
    /// never-persisted connection may grant from memory. Missing held lineages and
    /// read failures leave credentials untouched. Observation grants from memory
    /// while parked only to settle a pending explicit interactive sign-in.
    /// Persistence debt makes memory authoritative for authenticated grants;
    /// pending interactive sign-ins check their predecessor on all wakes.
    ///
    /// Both local generations fence the successor's memory commit and persist.
    /// Adoption and authenticated hooks run in the caller after releasing the
    /// store lock. Without a lock provider or stable id, the same protocol runs
    /// in-process through `refresh_from_head`.
    /// A timed-out acquisition retains only still-valid access. Expired or
    /// missing access uses at most two acquisition attempts, including a
    /// freshness skip and its zero-window re-entry. `KeepServing(LockUnavailable)`
    /// shares the completed budget with queued callers, which return a
    /// retryable contention error if access is invalid. Neither path reloads,
    /// grants, persists, or changes authentication state without the lock.
    /// A missing bounded callback uses the legacy serialized callback.
    async fn coalesced_refresh(
        self: &Arc<Self>,
        entry: &Arc<ConnEntry<D>>,
        creds: &SecretBundle,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        intent: RefreshIntent,
    ) -> WakeOutcome {
        let stable = entry.driver.stable_id();
        let multi_thread = matches!(
            tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
            Ok(tokio::runtime::RuntimeFlavor::MultiThread)
        );
        let provider: Option<Arc<dyn CrossProcessRefreshLock>> = self
            .refresh_lock
            .clone()
            .or_else(|| crate::marshal::host().map(|_| Arc::new(HostRefreshLock) as Arc<_>));
        let (Some(provider), Some(stable)) = (provider, stable) else {
            return self
                .refresh_from_head(
                    entry,
                    creds,
                    expected_cred_gen,
                    expected_identity_gen,
                    StoreLock::Acquire,
                    intent,
                )
                .await;
        };
        if self.store_lock_is_lazy() && creds.fields.is_empty() {
            let has_durable_state = entry.state.lock().has_durable_state();
            // Grant from memory on the observed absence without re-reading:
            // a pair a peer publishes after this read is only discovered by
            // the conditional persist, which acquires the store lock and
            // returns that pair for adoption instead of redeeming it here.
            if !has_durable_state
                && matches!(entry.driver.load_stored_credentials().await, Ok(None))
            {
                return self
                    .refresh_from_observed_head(
                        entry,
                        creds,
                        expected_cred_gen,
                        expected_identity_gen,
                        StoreLock::Acquire,
                        intent,
                        true,
                    )
                    .await;
            }
        }
        let backend_kind = entry.driver.backend_kind().to_string();
        // Read, optional grant, fenced memory commit, and conditional persist
        // share one acquisition. Freshness skips retry with a zero window.
        let mut window = self.config.refresh_freshness_window;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let outcome = if !multi_thread {
                with_async_refresh_lock(
                    provider.clone(),
                    backend_kind.clone(),
                    stable.clone(),
                    window,
                    || async {
                        match self
                            .refresh_from_head(
                                entry,
                                creds,
                                expected_cred_gen,
                                expected_identity_gen,
                                StoreLock::Held,
                                intent,
                            )
                            .await
                        {
                            WakeOutcome::Failed(error) => Err(error),
                            outcome => Ok(outcome),
                        }
                    },
                )
                .await
            } else {
                let slot = Mutex::new(None);
                let result = {
                    let mut run = || -> Result<()> {
                        let outcome = tokio::task::block_in_place(|| {
                            tokio::runtime::Handle::current().block_on(self.refresh_from_head(
                                entry,
                                creds,
                                expected_cred_gen,
                                expected_identity_gen,
                                StoreLock::Held,
                                intent,
                            ))
                        });
                        let status = match &outcome {
                            WakeOutcome::Failed(error) => Err(error.clone()),
                            _ => Ok(()),
                        };
                        *slot.lock() = Some(Ok(outcome));
                        status
                    };
                    tokio::task::block_in_place(|| {
                        provider.with_lock(&backend_kind, &stable, window, &mut run)
                    })
                };
                result.and_then(|outcome| {
                    finish_refresh_lock(outcome, slot.into_inner(), &backend_kind)
                })
            };
            match outcome {
                Ok(LockedRefresh::Ran(outcome)) => return outcome,
                Ok(LockedRefresh::Contended) => {
                    if !retained_access_is_valid(&entry.state.lock())
                        && attempts < REFRESH_LOCK_ATTEMPTS
                    {
                        window = Duration::ZERO;
                        continue;
                    }
                    entry.retained_refresh_gen.fetch_add(1, Ordering::SeqCst);
                    return WakeOutcome::KeepServing(KeepReason::LockUnavailable);
                }
                Err(error) => return WakeOutcome::Failed(error),
                Ok(LockedRefresh::Skipped) if attempts < REFRESH_LOCK_ATTEMPTS => {
                    window = Duration::ZERO;
                }
                Ok(LockedRefresh::Skipped) => {
                    // In-tree hosts never skip a zero freshness window. Fail
                    // closed: an unlocked head reload and grant could replay
                    // a token a peer has redeemed but not yet replaced.
                    return WakeOutcome::Failed(Error::new(
                        ErrorCode::CredentialUnavailable,
                        "store lock skipped a zero-window transaction",
                    ));
                }
            }
        }
    }

    /// Read and classify the durable pair before deciding whether to grant.
    /// Used inside the host lock and by every unlocked fallback. A changed
    /// generation with usable access is adopted. Observation wakes retain the
    /// working session and learn only a changed refresh credential. When access
    /// needs replacement, a refresh-only or expiring pair supplies the grant input.
    /// Only a never-persisted connection may grant from memory on an empty read.
    /// A missing held lineage becomes `Lost`; a read failure leaves it intact.
    /// A parked durable connection reads changed generations and grants before
    /// authenticating when the new pair lacks usable access. Reactive recovery
    /// of a never-persisted connection may grant from memory; its parked timer
    /// only observes. Observation wakes do not grant unchanged pairs.
    ///
    /// On authenticated wakes, persistence debt skips the read because memory
    /// holds a successor whose predecessor in the store is consumed. Parked
    /// wakes still read, but never adopt or grant that unchanged predecessor.
    /// Pending interactive sign-ins keep memory authoritative while the durable
    /// head belongs to their predecessor. A newer peer sign-in supersedes the
    /// pending write before a grant can redeem the in-memory refresh token.
    /// After a grant, commit the successor to memory behind both generation
    /// fences, then conditionally persist it.
    /// Exhausted write errors retain the successor and debt; a conflict returns
    /// the peer's pair for adoption after the lock releases.
    async fn refresh_from_head(
        &self,
        entry: &ConnEntry<D>,
        creds: &SecretBundle,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        lock: StoreLock,
        intent: RefreshIntent,
    ) -> WakeOutcome {
        self.refresh_from_observed_head(
            entry,
            creds,
            expected_cred_gen,
            expected_identity_gen,
            lock,
            intent,
            false,
        )
        .await
    }

    /// [`Self::refresh_from_head`] for a caller that already read an empty
    /// store outside the lock (`observed_absent`). That read stands in for the
    /// head read, so nothing stored after it is reloaded or granted from
    /// before the conditional persist takes the lock.
    #[allow(clippy::too_many_arguments)]
    async fn refresh_from_observed_head(
        &self,
        entry: &ConnEntry<D>,
        creds: &SecretBundle,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
        lock: StoreLock,
        intent: RefreshIntent,
        observed_absent: bool,
    ) -> WakeOutcome {
        let pending_cleanup = entry.state.lock().pending_access_only_cleanup;
        if let Some(pending) = pending_cleanup {
            let committed = pending.committed;
            if committed.cred_gen != expected_cred_gen
                || committed.identity_gen != expected_identity_gen
            {
                return WakeOutcome::KeepServing(KeepReason::Unchanged);
            }
            let cleanup = |lock| async move {
                let _mutation = entry.credential_mutation.lock().await;
                self.cleanup_access_only_credentials(entry, committed, lock)
                    .await
            };
            let result = match lock {
                StoreLock::Held => cleanup(StoreLock::Held).await,
                StoreLock::Acquire => self.under_store_lock(entry, cleanup).await,
            };
            return match result {
                Ok(true) => WakeOutcome::KeepServing(KeepReason::Gone),
                Ok(false) => WakeOutcome::KeepServing(KeepReason::Unchanged),
                Err(error) => WakeOutcome::KeepServing(KeepReason::ReadFailed(error)),
            };
        }
        match self
            .prepare_interactive_sign_in(entry, expected_cred_gen, expected_identity_gen)
            .await
        {
            Ok(Some(InteractiveHead::Superseded(stored, generation))) => {
                return WakeOutcome::Superseded(stored, generation);
            }
            Err(error) => return WakeOutcome::KeepServing(KeepReason::ReadFailed(error)),
            _ => {}
        }
        let (
            debted,
            pending_interactive_sign_in,
            pending_stored_seed,
            mut stored,
            mut sign_in_generation,
            read_only,
        ) = {
            let state = entry.state.lock();
            (
                state
                    .persist_debt
                    .then(|| state.credentials.clone().into_bundle()),
                state.pending_interactive_sign_in,
                state.pending_stored_seed,
                state.stored,
                state.sign_in_generation,
                entry.driver.stable_id().is_some()
                    && !matches!(
                        state.connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    ),
            )
        };
        let base = match debted {
            Some(successor)
                if pending_interactive_sign_in.is_some()
                    || (!read_only && intent != RefreshIntent::Adopt) =>
            {
                successor
            }
            _ => match classify_store(
                if observed_absent {
                    Ok(None)
                } else {
                    entry.driver.load_stored_credentials().await
                },
                &stored,
            ) {
                StoreView::NoLineage if pending_stored_seed => {
                    let mut state = entry.state.lock();
                    if state.cred_gen == expected_cred_gen
                        && entry.driver.identity_gen() == expected_identity_gen
                    {
                        state.stored = StoredLineage::Lost;
                    }
                    // A preliminary stored seed cannot authorize a grant after
                    // the coordinated read discovers its lineage was deleted.
                    return WakeOutcome::KeepServing(KeepReason::Gone);
                }
                // An empty store does not prevent a reactive machine grant.
                // Parked timer wakes only observe until a peer writes a pair.
                StoreView::NoLineage if read_only && intent == RefreshIntent::Observe => {
                    return WakeOutcome::KeepServing(KeepReason::Unchanged);
                }
                StoreView::Unchanged(_) if read_only && intent != RefreshIntent::Adopt => {
                    return WakeOutcome::KeepServing(KeepReason::Unchanged);
                }
                StoreView::NoLineage if intent == RefreshIntent::Adopt => {
                    return WakeOutcome::KeepServing(KeepReason::Gone);
                }
                StoreView::NoLineage => creds.clone(),
                StoreView::Unchanged(_) if intent == RefreshIntent::Observe => {
                    return WakeOutcome::KeepServing(KeepReason::Unchanged);
                }
                StoreView::Unchanged(pair)
                    if intent == RefreshIntent::Adopt
                        && oauth_access_is_usable(&pair.credentials, self.config.refresh_skew) =>
                {
                    return WakeOutcome::Adopted(pair);
                }
                StoreView::Unchanged(pair) => {
                    sign_in_generation = sign_in_generation_of(&pair.credentials);
                    pair.credentials
                }
                StoreView::Changed(pair) => {
                    if oauth_access_is_usable(&pair.credentials, self.config.refresh_skew) {
                        return WakeOutcome::Adopted(pair);
                    }
                    let peer_sign_in = sign_in_generation_of(&pair.credentials);
                    if intent == RefreshIntent::Observe
                        && !read_only
                        && peer_sign_in.is_some()
                        && peer_sign_in == sign_in_generation
                    {
                        let mut state = entry.state.lock();
                        if state.cred_gen == expected_cred_gen
                            && entry.driver.identity_gen() == expected_identity_gen
                        {
                            // A rotation within the same sign-in keeps the working
                            // bearer/session while learning the next refresh token.
                            // This is not a successful refresh: queued 401s must
                            // still see the same cred_gen.
                            state.credentials.update(&*entry.driver, |held| {
                                if let Some(SecretValue::OAuthToken { refresh, .. }) =
                                    pair.credentials.fields.get("oauth")
                                {
                                    let oauth =
                                        held.fields.entry("oauth".into()).or_insert_with(|| {
                                            SecretValue::OAuthToken {
                                                token: crate::SecretBytes(Vec::new()),
                                                refresh: None,
                                                expires_at: None,
                                            }
                                        });
                                    if let SecretValue::OAuthToken { refresh: held, .. } = oauth {
                                        *held = refresh.clone();
                                    }
                                }
                                if let Some(expiry) =
                                    pair.credentials.fields.get("refresh_expires_at")
                                {
                                    held.fields
                                        .insert("refresh_expires_at".into(), expiry.clone());
                                } else {
                                    held.fields.remove("refresh_expires_at");
                                }
                            });
                            state.stored = StoredLineage::Held(pair.generation);
                        }
                        // Access is unchanged; only refresh metadata is imported.
                        return WakeOutcome::KeepServing(KeepReason::Unchanged);
                    }
                    stored = StoredLineage::Held(pair.generation);
                    sign_in_generation = peer_sign_in;
                    pair.credentials
                }
                StoreView::Gone => {
                    let mut state = entry.state.lock();
                    if state.cred_gen == expected_cred_gen
                        && entry.driver.identity_gen() == expected_identity_gen
                    {
                        state.stored = StoredLineage::Lost;
                    }
                    return WakeOutcome::KeepServing(KeepReason::Gone);
                }
                StoreView::ReadFailed(error) => {
                    return WakeOutcome::KeepServing(KeepReason::ReadFailed(error));
                }
            },
        };
        let refreshed = match entry
            .driver
            .refresh(&base, None, expected_identity_gen)
            .await
        {
            Ok(refreshed) => Refreshed {
                expires_at: renewal_expiry(
                    &*entry.driver,
                    &refreshed.credentials,
                    refreshed.expires_at,
                ),
                ..refreshed
            },
            Err(error) => {
                // A transient failure leaves the new pair pending: the next
                // parked wake must still classify it as Changed and retry.
                // Definitive credential failures suppress replay of this pair.
                if entry.driver.classify(&error) != super::driver::AuthErrorClass::NotAuth {
                    let mut state = entry.state.lock();
                    if state.cred_gen == expected_cred_gen
                        && entry.driver.identity_gen() == expected_identity_gen
                    {
                        state.stored = stored;
                    }
                }
                return WakeOutcome::Failed(error);
            }
        };
        // Retain the rotation successor before persistence, even when writes
        // fail. Check both generations under the same guard as the memory write
        // so a newer interactive identity cannot be replaced by this result.
        let id = {
            let mut state = entry.state.lock();
            if state.cred_gen != expected_cred_gen
                || entry.driver.identity_gen() != expected_identity_gen
            {
                // The caller's matching fence discards this result too.
                return WakeOutcome::Refreshed(refreshed, false);
            }
            state.stored = stored;
            state.sign_in_generation = sign_in_generation;
            state.credentials =
                HeldCredentials::admit(&*entry.driver, refreshed.credentials.clone());
            state.pending_stored_seed = false;
            state.connection.id.clone()
        };
        if !self.is_registered(&id) {
            return WakeOutcome::Refreshed(refreshed, false);
        }
        // Ordinary debt keeps this wake's CAS observation. A pending interactive
        // sign-in checks its predecessor lineage again before the conditional write.
        let persist = || async {
            Ok(self
                .persist_with_debt_policy(
                    entry,
                    &refreshed.credentials,
                    expectation(&stored),
                    expected_identity_gen,
                )
                .await)
        };
        let persisted = match lock {
            StoreLock::Held => persist().await,
            StoreLock::Acquire => self.under_store_lock(entry, |_| persist()).await,
        };
        let persisted = match persisted {
            Ok(persisted) => persisted,
            Err(error) => {
                entry.state.lock().persist_debt = true;
                return WakeOutcome::Failed(error);
            }
        };
        if let Some(PersistOutcome::Conflict { stored }) = persisted.outcome {
            return match (stored, persisted.superseded_cred_gen) {
                (Some(pair), Some(generation)) => WakeOutcome::Superseded(pair, generation),
                (Some(pair), None) => WakeOutcome::Adopted(pair),
                (None, _) => WakeOutcome::KeepServing(KeepReason::Gone),
            };
        }
        // Removal can race the write. Recheck after persistence and use the
        // shared deletion chokepoint to clean up a newly written orphan.
        let _ = self
            .purge_durable_credential(entry, DurablePurge::Delete, lock, || {
                !self.is_registered(&id)
            })
            .await;
        WakeOutcome::Refreshed(refreshed, true)
    }

    /// A missing record is not a failed authentication attempt. Park only the
    /// authenticated owner of this wake, once its held token actually expires.
    fn park_missing_refresh_token(
        &self,
        entry: &ConnEntry<D>,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
    ) -> bool {
        let mut state = entry.state.lock();
        if state.cred_gen != expected_cred_gen
            || entry.driver.identity_gen() != expected_identity_gen
            || !held_access_expired(&state)
        {
            return false;
        }
        Self::park_awaiting_state(&mut state, AuthReason::RefreshTokenExpired);
        drop(state);
        self.emit_updated_if_live(entry);
        true
    }

    fn park_refresh_failure(
        &self,
        entry: &ConnEntry<D>,
        error: &Error,
        expected_cred_gen: u64,
        expected_identity_gen: u64,
    ) -> bool {
        use super::driver::AuthErrorClass;
        let mut state = entry.state.lock();
        if state.cred_gen != expected_cred_gen
            || entry.driver.identity_gen() != expected_identity_gen
            || ((state.stored != StoredLineage::Never || entry.driver.stable_id().is_some())
                && !matches!(
                    state.connection.auth_state,
                    ConnectionAuthState::Authenticated { .. }
                ))
        {
            return false;
        }
        let reason = if state.stored == StoredLineage::Lost && held_access_expired(&state) {
            AuthReason::RefreshTokenExpired
        } else {
            match entry.driver.classify(error) {
                AuthErrorClass::Revoked => AuthReason::RefreshTokenRevoked,
                AuthErrorClass::RecoverableCredential | AuthErrorClass::NeedsInteractive => {
                    AuthReason::RefreshTokenExpired
                }
                _ => AuthReason::BackendUnreachable,
            }
        };
        let attempt = self.record_counted_attempt(&mut state, Some(error.clone()));
        // Background failures retain diagnostic history without applying the
        // terminal threshold reserved for explicit authentication attempts.
        state.set_auth_state(ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt: Some(attempt),
        });
        drop(state);
        self.emit_updated_if_live(entry);
        true
    }
}

fn held_access_expired(state: &EntryState) -> bool {
    matches!(state.connection.auth_state,
        ConnectionAuthState::Authenticated { expires_at: Some(expires_at), .. }
            if expires_at <= SystemTime::now())
}

/// The acquisition fallback may use static credentials or an unexpired bearer,
/// but never an expired or refresh-only OAuth credential. The refresh skew is
/// intentionally excluded: a token due for proactive renewal can still serve.
fn retained_access_is_valid(state: &EntryState) -> bool {
    if held_access_expired(state) {
        return false;
    }
    if matches!(state.connection.auth_state, ConnectionAuthState::Anonymous) {
        return true;
    }
    !state.credentials.fields.is_empty()
        && state.credentials.fields.values().all(|value| match value {
            SecretValue::OAuthToken {
                token, expires_at, ..
            } => !token.0.is_empty() && expires_at.is_none_or(|at| at > SystemTime::now()),
            _ => true,
        })
}

/// Minimum background-refresh re-arm interval. A token whose TTL is `<= skew`
/// (or a driver returning an already-past `expires_at`) would otherwise make the
/// loop fire every ~1 ms, hammering the token endpoint + keyring; this floor
/// bounds the rate. A token that
/// expires sooner than this is covered on the data path by
/// [`ConnectionSet::with_recovery`] in the meantime.
// Private internal timing constant flooring the background token-refresh
// re-arm cadence; not a C ABI symbol.
/// cbindgen:ignore
const MIN_REFRESH_DELAY: Duration = Duration::from_secs(30);

/// Delay until `expires_at - skew`, floored at `min_delay` (the
/// [`ConnectionSetConfig::min_refresh_delay`] knob, default
/// [`MIN_REFRESH_DELAY`]) so a short-TTL / already-past expiry re-arms on a
/// bounded cadence rather than busy-looping.
fn wakeup_delay(expires_at: SystemTime, skew: Duration, min_delay: Duration) -> Duration {
    let target = expires_at.checked_sub(skew).unwrap_or(expires_at);
    let remaining = target
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    remaining.max(min_delay)
}

/// The action [`ConnectionSet::with_recovery`] takes after its guarded refresh
/// step, decided under the single-flight lock but executed after releasing it.
enum RecoveryStep {
    Retained,
    /// Creds are fresh (we refreshed, or a peer did) — retry the op once.
    Retry,
    /// Refresh could not recover — surface the original op error.
    Surface,
}

fn interactive_failure_reason(class: super::driver::AuthErrorClass, error: &Error) -> AuthReason {
    use super::driver::AuthErrorClass;
    if error.code() == ErrorCode::AuthCancelled {
        return AuthReason::ManuallyRequested;
    }
    match class {
        // Interactive PermissionDenied means IdP refusal; refresh uses BackendUnreachable.
        AuthErrorClass::Revoked | AuthErrorClass::PermissionDenied => {
            AuthReason::RefreshTokenRevoked
        }
        AuthErrorClass::RecoverableCredential => AuthReason::RefreshTokenExpired,
        AuthErrorClass::NeedsInteractive => AuthReason::ManuallyRequested,
        AuthErrorClass::NotAuth => match error.code() {
            ErrorCode::Transient | ErrorCode::DeadlineExceeded | ErrorCode::BrokerUnavailable => {
                AuthReason::BackendUnreachable
            }
            _ => AuthReason::ManuallyRequested,
        },
    }
}

type PublishCancellation = Box<dyn FnOnce() + Send>;

/// The caller token, disposal of an unfinished stream, and a terminal pull
/// compete to publish the outcome of one interactive attempt.
struct InteractiveCancellation {
    caller: Option<CancellationToken>,
    linked: CancellationToken,
    finished: CancellationToken,
    publish: Arc<Mutex<Option<PublishCancellation>>>,
}

impl InteractiveCancellation {
    fn new(
        caller: Option<CancellationToken>,
        linked: CancellationToken,
        publish: impl FnOnce() + Send + 'static,
    ) -> Self {
        let watch = Self {
            caller: caller.clone(),
            linked: linked.clone(),
            finished: CancellationToken::new(),
            publish: Arc::new(Mutex::new(Some(Box::new(publish)))),
        };
        if let Some(caller) = caller {
            let finished = watch.finished.clone();
            let publish = Arc::clone(&watch.publish);
            auth_commit_runtime().spawn(async move {
                tokio::select! {
                    _ = caller.cancelled() => {
                        Self::cancel_unfinished(&linked, &mut publish.lock());
                    }
                    _ = finished.cancelled() => {}
                }
            });
        }
        watch
    }

    fn cancel_unfinished(linked: &CancellationToken, publish: &mut Option<PublishCancellation>) {
        if let Some(notify) = publish.take() {
            linked.cancel();
            notify();
        }
    }

    fn claim_terminal(self) -> bool {
        let mut publish = self.publish.lock();
        if self
            .caller
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            Self::cancel_unfinished(&self.linked, &mut publish);
            return false;
        }
        publish.take().is_some()
    }
}

impl Drop for InteractiveCancellation {
    fn drop(&mut self) {
        self.finished.cancel();
        Self::cancel_unfinished(&self.linked, &mut self.publish.lock());
    }
}

fn interactive_cancelled() -> Error {
    Error::new(
        ErrorCode::AuthCancelled,
        "interactive authentication was cancelled",
    )
}

/// Wraps the driver's interactive `AuthEventStream`, intercepting `Succeeded` /
/// `Failed` to keep the connection's auth state consistent (RFC §1995).
struct AuthStreamAdapter<D: ConnectionAuthDriver> {
    // Cancel an abandoned flow before the driver's iterator is dropped.
    cancellation: Option<InteractiveCancellation>,
    inner: AuthEventStream,
    on_finished: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    set: Arc<ConnectionSet<D>>,
    entry: Arc<ConnEntry<D>>,
    /// `cred_gen` / `identity_gen` captured at flow start — the supersession
    /// fence for a bundle-less `Succeeded { None }` transition (see
    /// [`ConnectionSet::set_authenticated_keep_creds`]). The credential
    /// generation also fences failure publication against a newer commit.
    expected_cred_gen: u64,
    expected_identity_gen: u64,
}

impl<D: ConnectionAuthDriver> Iterator for AuthStreamAdapter<D> {
    type Item = Result<AuthEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        let event = self.inner.next()?;
        if matches!(
            event,
            Ok(AuthEvent::Progress { .. }
                | AuthEvent::OpenBrowser { .. }
                | AuthEvent::DeviceCode { .. })
        ) {
            return Some(event);
        }
        let notify = self.on_finished.take();
        // A terminal pull observes cancellation even before the watcher runs.
        if self
            .cancellation
            .take()
            .is_some_and(|watch| !watch.claim_terminal())
        {
            return Some(Ok(AuthEvent::Cancelled));
        }
        let event = self.apply_terminal(event, notify.is_some());
        if let Some(notify) = notify {
            notify(matches!(event, Ok(AuthEvent::Succeeded { .. })));
        }
        Some(event)
    }
}

impl<D: ConnectionAuthDriver> AuthStreamAdapter<D> {
    fn apply_terminal(
        &self,
        mut event: Result<AuthEvent>,
        record_interruptions: bool,
    ) -> Result<AuthEvent> {
        let error = match &mut event {
            Ok(AuthEvent::Succeeded {
                connection,
                credentials,
            }) => {
                // EVERY `Succeeded` is a terminal authenticated transition —
                // the `AuthEvent` contract defines `Succeeded { None }` as a
                // successful flow that installed tokens itself or uses static
                // creds (the host default emits exactly that). Only the
                // credential swap + persistence is conditioned on `Some`.
                let expires_at = credentials
                    .as_ref()
                    .and_then(|bundle| bundle_expiry(&*self.entry.driver, bundle));
                // The effective bundle is an internal handoff to ConnectionSet.
                // Scrub it BEFORE any liveness branch so a success racing
                // removal cannot leak replayable credentials to FFI/broker/REST.
                let effective = credentials.take();
                if let Err(failure) = complete_interactive_transition(
                    self.set.clone(),
                    self.entry.clone(),
                    effective,
                    expires_at,
                    self.expected_cred_gen,
                    self.expected_identity_gen,
                ) {
                    match failure.publication {
                        FailurePublication::StoreLock { identity_gen } if record_interruptions => {
                            if let Err(superseded) = self.set.park_interactive_failure_if_current(
                                &self.entry,
                                self.expected_cred_gen,
                                Some(identity_gen),
                                AuthReason::BackendUnreachable,
                                failure.error.clone(),
                                record_interruptions,
                            ) {
                                return Ok(AuthEvent::Failed { error: superseded });
                            }
                        }
                        FailurePublication::WorkerLost => self.set.park_and_emit_if_live(
                            &self.entry,
                            AuthReason::BackendUnreachable,
                            Some(failure.error.clone()),
                        ),
                        _ => {}
                    }
                    return Ok(AuthEvent::Failed {
                        error: failure.error,
                    });
                }
                // The driver seeded this event's `connection` from a
                // pre-transition clone. Now that the transition is committed,
                // refresh it from the entry so `Succeeded` reports the actual
                // post-authentication view (`Authenticated`, current
                // capabilities), not the stale `AwaitingAuth` snapshot — every
                // backend emits its true post-transition connection.
                **connection = self.entry.state.lock().view();
                return event;
            }
            Ok(AuthEvent::Failed { error }) => error.clone(),
            Ok(AuthEvent::Cancelled) if record_interruptions => interactive_cancelled(),
            Err(error) if record_interruptions => error.clone(),
            _ => return event,
        };
        self.set.park_interactive_failure_if_current(
            &self.entry,
            self.expected_cred_gen,
            None,
            interactive_failure_reason(self.entry.driver.classify(&error), &error),
            error,
            record_interruptions,
        )?;
        event
    }
}

struct InteractiveTransitionFailure {
    error: Error,
    publication: FailurePublication,
}

enum FailurePublication {
    /// The store lock failed before the offered identity could be committed.
    StoreLock {
        identity_gen: u64,
    },
    /// The entry was removed/superseded or its hook already published the failure.
    Handled,
    WorkerLost,
}

fn complete_interactive_transition<D: ConnectionAuthDriver>(
    set: Arc<ConnectionSet<D>>,
    entry: Arc<ConnEntry<D>>,
    credentials: Option<SecretBundle>,
    expires_at: Option<SystemTime>,
    expected_cred_gen: u64,
    expected_identity_gen: u64,
) -> std::result::Result<(), InteractiveTransitionFailure> {
    let transition = async move {
        let id = entry.state.lock().connection.id.clone();
        // Owns the hold the `Authenticated` commit places, so a failure or a
        // drop before its hook ends lets the commit show.
        let establishing = EstablishingScope::new(&set, &entry);
        let scope = establishing.cell();
        // Match rejected-obtain cleanup's lock order: host, then mutation.
        // On contention, only the memory commit runs under mutation. The
        // authenticated hook runs after all guards have been released.
        let commit = |lock: Option<StoreLock>| {
            let (set, entry, credentials, id, scope) = (&*set, &*entry, &credentials, &id, scope);
            async move {
                let _mutation = entry.credential_mutation.lock().await;
                if !set.is_registered(id) {
                    return Err(Error::new(
                        ErrorCode::AuthCancelled,
                        "connection removed during interactive authentication",
                    ));
                }
                let previous_sign_in = entry.state.lock().sign_in_generation;
                let hook_commit = match credentials.as_ref() {
                    Some(credentials) => set.commit_interactive_credentials(
                        entry,
                        credentials.clone(),
                        expires_at,
                        lock,
                        scope,
                    ),
                    None => set.set_authenticated_keep_creds(
                        entry,
                        expires_at,
                        expected_cred_gen,
                        expected_identity_gen,
                        scope,
                    ),
                }
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::AuthCancelled,
                        "interactive authentication was superseded",
                    )
                })?;
                set.clear_cooldown(id);

                if let Some(credentials) = credentials.as_ref() {
                    let Some(lock) = lock else {
                        // The interactive flow already minted and installed this
                        // identity. Keep it without touching the peer's durable
                        // pair; its pending write or access-only cleanup retries
                        // once the lock is available.
                        return Ok(hook_commit);
                    };
                    let pending = entry.state.lock().pending_interactive_sign_in;
                    let mut sign_in_generation = None;
                    let reconcile = async {
                        let stored = entry.driver.load_stored_credentials().await?;
                        if let Some(stored) = stored.as_ref()
                            && sign_in_generation_of(&stored.credentials).is_some()
                            && sign_in_generation_of(&stored.credentials) != previous_sign_in
                            && let Some(mut pair) = StoredPair::from_bundle(credentials, 0)
                            && let Some(stored_pair) =
                                StoredPair::from_bundle(&stored.credentials, 0)
                            && {
                                pair.sign_in_generation = stored_pair.sign_in_generation;
                                pair == stored_pair
                            }
                        {
                            // The flow callback already wrote this complete pair.
                            sign_in_generation = sign_in_generation_of(&stored.credentials);
                            return Ok(PersistOutcome::Unchanged {
                                generation: stored.generation,
                            });
                        }
                        let expected = if let Some(pending) = pending {
                            match set.check_interactive_head(
                                entry,
                                pending,
                                stored,
                                hook_commit.cred_gen,
                                hook_commit.identity_gen,
                            )? {
                                InteractiveHead::Write(expected) => expected,
                                InteractiveHead::Superseded(stored, _) => {
                                    return Ok(PersistOutcome::Conflict {
                                        stored: Some(stored),
                                    });
                                }
                            }
                        } else {
                            stored.as_ref().map_or(Expect::Absent, |stored| {
                                Expect::Generation(stored.generation)
                            })
                        };
                        entry
                            .driver
                            .persist_stored_credentials(
                                credentials,
                                expected,
                                WriteKind::SignIn,
                                hook_commit.identity_gen,
                            )
                            .await
                    }
                    .await;
                    let conflicted = matches!(&reconcile, Ok(PersistOutcome::Conflict { .. }));
                    {
                        let mut state = entry.state.lock();
                        if state.cred_gen != hook_commit.cred_gen
                            || entry.driver.identity_gen() != hook_commit.identity_gen
                        {
                            return Err(Error::new(
                                ErrorCode::AuthCancelled,
                                "interactive authentication was superseded",
                            ));
                        }
                        match reconcile {
                            Ok(
                                PersistOutcome::Written { generation }
                                | PersistOutcome::Unchanged { generation },
                            ) => {
                                state.stored = StoredLineage::Held(generation);
                                state.sign_in_generation = sign_in_generation.or(Some(generation));
                                state.pending_sign_in = false;
                                state.pending_interactive_sign_in = None;
                                state.persist_debt = false;
                                entry.durable_secret_deleted.store(false, Ordering::SeqCst);
                            }
                            Ok(PersistOutcome::NotPersistable) => {}
                            Ok(PersistOutcome::Conflict { .. }) => {
                                // Stop dispatch before releasing the guards. The
                                // losing live cell cannot serve new requests while
                                // a later wake establishes the peer's session.
                                state.pending_sign_in = false;
                                state.pending_interactive_sign_in = None;
                                state.persist_debt = false;
                                state.interactive_superseded = true;
                                state.stored = StoredLineage::Lost;
                                state.sign_in_generation = None;
                                state.cred_gen = state.cred_gen.wrapping_add(1);
                                ConnectionSet::<D>::park_awaiting_state(
                                    &mut state,
                                    AuthReason::ManuallyRequested,
                                );
                            }
                            Err(error) => {
                                // An acquired write that fails retains its original
                                // CAS observation. Only a contended deferral may
                                // follow rotations of the predecessor lineage.
                                state.pending_interactive_sign_in = None;
                                state.persist_debt = true;
                                tracing::warn!(target: "ovstorage.connection", %error, "interactive credential reconciliation failed");
                            }
                        }
                    }
                    if !set.is_registered(id) {
                        if !conflicted {
                            let _ = set
                                .purge_durable_credential(entry, DurablePurge::Delete, lock, || {
                                    !set.is_registered(id)
                                        && entry.purge_on_removal.load(Ordering::SeqCst)
                                })
                                .await;
                        }
                        return Err(Error::new(
                            ErrorCode::AuthCancelled,
                            "connection removed during interactive authentication",
                        ));
                    }
                    if conflicted {
                        return Err(Error::new(
                            ErrorCode::AuthCancelled,
                            "interactive authentication was superseded by a peer",
                        ));
                    }
                }
                Ok(hook_commit)
            }
        };
        // A lock error before the transaction runs still belongs to the
        // interactive attempt. A superseded commit handles its own update.
        let mut commit_started = false;
        let hook_commit = match set
            .try_under_store_lock(&entry, |lock| {
                commit_started = true;
                commit(Some(lock))
            })
            .await
        {
            Ok(LockedRefresh::Ran(committed)) => Ok(committed),
            Ok(LockedRefresh::Contended) => {
                commit_started = true;
                commit(None).await
            }
            Ok(LockedRefresh::Skipped) => Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "store lock skipped a zero-window transaction",
            )),
            Err(error) => Err(error),
        }
        .map_err(|error| {
            establishing.finish();
            let publication = if entry.state.lock().interactive_superseded {
                set.rearm_parked_refresh(&entry);
                set.emit_updated_if_live(&entry);
                FailurePublication::Handled
            } else if !commit_started {
                let identity_gen = entry.driver.identity_gen();
                let current = match credentials.as_ref() {
                    Some(bundle) => entry.driver.credentials_are_current(bundle),
                    None => identity_gen == expected_identity_gen,
                };
                if current {
                    FailurePublication::StoreLock { identity_gen }
                } else {
                    FailurePublication::Handled
                }
            } else {
                FailurePublication::Handled
            };
            InteractiveTransitionFailure { error, publication }
        })?;

        if let Err(error) = set
            .run_on_authenticated(
                &entry,
                hook_commit,
                &establishing,
                Some(entry.cancel.clone()),
            )
            .await
        {
            // `run_on_authenticated` parks + emits exactly once IFF the entry is
            // still registered and owns the current commit; removed entries and
            // newer commits remain untouched. The failure is handled there.
            set.commit(|entries, _| {
                if !ConnectionSet::<D>::is_live(entries, &entry) {
                    return;
                }
                let state = entry.state.lock();
                if state
                    .pending_access_only_cleanup
                    .is_some_and(|pending| pending.committed == hook_commit)
                    && state.cred_gen == hook_commit.cred_gen
                    && entry.driver.identity_gen() == hook_commit.identity_gen
                {
                    set.spawn_refresh(
                        &entry,
                        Some(SystemTime::now() + set.config.min_refresh_delay),
                    );
                }
            });
            return Err(InteractiveTransitionFailure {
                error,
                publication: FailurePublication::Handled,
            });
        }
        if !set.is_registered(&id) {
            return Err(InteractiveTransitionFailure {
                error: Error::new(
                    ErrorCode::AuthCancelled,
                    "connection removed during interactive authentication",
                ),
                publication: FailurePublication::Handled,
            });
        }
        set.spawn_refresh(&entry, expires_at);
        set.emit_updated_if_live(&entry);
        Ok(())
    };

    // Drive the commit on a dedicated, process-owned runtime that progresses on
    // its own worker threads — INDEPENDENTLY of the consumer's drain runtime.
    // This is what lets a completed sign-in commit whether the stream is drained
    // on a multi-thread runtime, a current-thread runtime, or a plain blocking
    // thread with no runtime at all: blocking this thread on the result cannot
    // deadlock the drain runtime (the commit runs elsewhere) nor hang on an idle
    // one. Driver tasks the hook spawns (e.g. session keepalive) land on this
    // persistent runtime and outlive the terminal event.
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    auth_commit_runtime().spawn(async move {
        let _ = tx.send(transition.await);
    });
    let receive = || {
        rx.recv().map_err(|_| InteractiveTransitionFailure {
            error: Error::new(
                ErrorCode::Internal,
                "interactive authentication transition task ended without a result",
            ),
            publication: FailurePublication::WorkerLost,
        })?
    };
    // Yield the worker rather than block it when the drain itself runs on a
    // multi-thread runtime; a current-thread or runtime-less drain blocks the
    // calling thread, which is fine — the commit progresses on its own runtime.
    if matches!(
        tokio::runtime::Handle::try_current().map(|current| current.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    ) {
        tokio::task::block_in_place(receive)
    } else {
        receive()
    }
}

/// The process-wide runtime that drives interactive-auth commits (persist + the
/// `on_authenticated` hook + refresh re-arm). It is multi-thread so the commit
/// progresses on its own workers regardless of the consumer's drain runtime, and
/// persistent so hook-spawned tasks (session keepalives) outlive the terminal
/// event. It also drives deferred removal independently of the caller's runtime.
/// Lazily built on the first commit or removal that needs it.
fn auth_commit_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("ovs-auth-commit")
            .on_thread_start(crate::runtime_thread::mark_runtime_thread)
            .build()
            .expect("build the interactive-auth commit runtime")
    })
}

/// An expiry-less bearer remains usable until the backend rejects it.
fn oauth_access_is_usable(bundle: &SecretBundle, skew: Duration) -> bool {
    matches!(bundle.fields.get("oauth"), Some(SecretValue::OAuthToken { token, expires_at, .. })
        if !token.0.is_empty() && expires_at.is_none_or(|at|
            at.duration_since(SystemTime::now()).is_ok_and(|ttl| ttl > skew)))
}

/// The expiry the set reports for, and schedules the background refresh
/// against, a credential `driver` handed it: `expires_at` when the driver can
/// renew `credentials` ([`ConnectionAuthDriver::can_renew`]), otherwise `None`.
///
/// This governs the expiry the set reports and schedules on, which a driver
/// hands over beside the bundle: an `obtain` bearer, a `refresh` result, an
/// interactive sign-in's bundle and an adopted stored pair all pass through
/// here or through [`bundle_expiry`]. The bundle itself is held as
/// [`HeldCredentials`], which applies the same rule, so neither copy of an
/// unrenewable credential's expiry survives in the set. A timer armed for such
/// a credential would fire a refresh that cannot succeed and park a connection
/// whose token still works.
fn renewal_expiry<D: ConnectionAuthDriver>(
    driver: &D,
    credentials: &SecretBundle,
    expires_at: Option<SystemTime>,
) -> Option<SystemTime> {
    expires_at.filter(|_| driver.can_renew(credentials))
}

/// [`renewal_expiry`] for an expiry carried inside the bundle itself.
fn bundle_expiry<D: ConnectionAuthDriver>(driver: &D, bundle: &SecretBundle) -> Option<SystemTime> {
    renewal_expiry(driver, bundle, oauth_expiry(bundle))
}

/// Extract an OAuth bundle's `expires_at`, if present. Production paths read a
/// credential's expiry through [`bundle_expiry`], which applies the driver's
/// renewability rule.
fn oauth_expiry(bundle: &SecretBundle) -> Option<SystemTime> {
    match bundle.fields.get("oauth") {
        Some(SecretValue::OAuthToken { expires_at, .. }) => *expires_at,
        _ => None,
    }
}

#[cfg(test)]
mod tests;

mod token_state;
use token_state::StateCell;

#[cfg(test)]
mod stored_lineage_tests {
    use super::super::driver::{AuthErrorClass, default_classify};
    use super::*;
    use crate::{Capabilities, ConnectionSource, SecretBytes, UserMetadata};
    use async_trait::async_trait;
    use futures::StreamExt;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    #[derive(Default)]
    struct PairDriver {
        store: Mutex<Option<StoredCredentials>>,
        live: Mutex<Option<SecretBundle>>,
        obtain_inputs: Mutex<Vec<SecretBundle>>,
        obtain_error: Mutex<Option<Error>>,
        delete_calls: AtomicUsize,
        delete_locked: Mutex<Vec<bool>>,
        delete_error: Mutex<Option<Error>>,
        delete_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
        refresh_inputs: Mutex<Vec<SecretBundle>>,
        refresh_error: Mutex<Option<(Error, AuthErrorClass)>>,
        refresh_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
        refresh_installs_live: AtomicBool,
        refresh_uses_cached_token: AtomicBool,
        activation_error: Mutex<Option<Error>>,
        not_persistable: AtomicBool,
        load_error: Mutex<Option<Error>>,
        load_calls: AtomicUsize,
        require_lock: AtomicBool,
        expectations: Mutex<Vec<Expect>>,
        persist_outcomes: Mutex<VecDeque<Result<PersistOutcome>>>,
        new_sign_in_requests: AtomicUsize,
        replace_on_obtain: Mutex<Option<Option<StoredCredentials>>>,
        replace_on_refresh: Mutex<Option<Option<StoredCredentials>>>,
        minted: Mutex<Option<SecretBundle>>,
        identity: AtomicU64,
        supersede_on_current_check: AtomicBool,
        verifications: AtomicUsize,
        replacements: AtomicUsize,
        hooks: AtomicUsize,
        lock_held: Arc<AtomicBool>,
        /// A peer publishes this pair right after the next store read returns.
        publish_after_load: Mutex<Option<StoredCredentials>>,
        /// Whether the host lock was held at each persist.
        persist_locked: Mutex<Vec<bool>>,
    }

    #[async_trait]
    impl ConnectionAuthDriver for PairDriver {
        fn backend_kind(&self) -> &str {
            "stored-lineage-test"
        }

        fn stable_id(&self) -> Option<ConnectionId> {
            Some(ConnectionId("stored-lineage".into()))
        }

        fn identity_gen(&self) -> u64 {
            self.identity.load(Ordering::SeqCst)
        }

        fn credentials_are_current(&self, _: &SecretBundle) -> bool {
            if self
                .supersede_on_current_check
                .swap(false, Ordering::SeqCst)
            {
                self.identity.fetch_add(1, Ordering::SeqCst);
            }
            true
        }

        async fn obtain(
            &self,
            credentials: &SecretBundle,
            _policy: GrantPolicy,
            _cancel: Option<CancellationToken>,
        ) -> Result<Obtained> {
            assert!(
                !self.require_lock.load(Ordering::SeqCst) || self.lock_held.load(Ordering::SeqCst)
            );
            self.obtain_inputs.lock().push(credentials.clone());
            if let Some(error) = self.obtain_error.lock().clone() {
                return Err(error);
            }
            if let Some(peer) = self.replace_on_obtain.lock().take() {
                *self.store.lock() = peer;
            }
            let credentials = self
                .minted
                .lock()
                .clone()
                .unwrap_or_else(|| credentials.clone());
            Ok(Obtained::Bearer {
                expires_at: oauth_expiry(&credentials),
                credentials,
            })
        }

        async fn verify(&self, _: &SecretBundle, _: Option<CancellationToken>) -> Result<()> {
            assert!(!self.lock_held.load(Ordering::SeqCst));
            self.verifications.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn activate(&self, credentials: &SecretBundle, expected: u64) -> Result<bool> {
            assert!(!self.lock_held.load(Ordering::SeqCst));
            if self.identity_gen() != expected {
                return Ok(false);
            }
            if let Some(error) = self.activation_error.lock().clone() {
                return Err(error);
            }
            *self.live.lock() = Some(credentials.clone());
            Ok(true)
        }

        async fn activate_replacing(
            &self,
            credentials: &SecretBundle,
            expected: u64,
        ) -> Result<bool> {
            self.replacements.fetch_add(1, Ordering::SeqCst);
            self.activate(credentials, expected).await
        }

        async fn refresh(
            &self,
            current: &SecretBundle,
            _: Option<CancellationToken>,
            _: u64,
        ) -> Result<Refreshed> {
            assert!(
                !self.require_lock.load(Ordering::SeqCst) || self.lock_held.load(Ordering::SeqCst)
            );
            self.refresh_inputs.lock().push(current.clone());
            let gate = self.refresh_gate.lock().clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            if let Some((error, _)) = self.refresh_error.lock().as_ref() {
                return Err(error.clone());
            }
            if let Some(peer) = self.replace_on_refresh.lock().take() {
                *self.store.lock() = peer;
            }
            let credentials = self.minted.lock().clone().unwrap_or_else(|| {
                if self.refresh_uses_cached_token.load(Ordering::SeqCst)
                    && !current.fields.contains_key("oauth")
                {
                    self.live.lock().clone().unwrap()
                } else {
                    current.clone()
                }
            });
            if self.refresh_installs_live.load(Ordering::SeqCst) {
                *self.live.lock() = Some(credentials.clone());
            }
            Ok(Refreshed {
                expires_at: oauth_expiry(&credentials),
                credentials,
            })
        }

        fn classify(&self, error: &Error) -> AuthErrorClass {
            if let Some((failure, class)) = self.refresh_error.lock().as_ref()
                && error == failure
            {
                return *class;
            }
            default_classify(error)
        }

        async fn interactive(
            &self,
            _: Connection,
            _: InteractiveAuthCapability,
            _: Option<CancellationToken>,
        ) -> Result<AuthEventStream> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "test driver has no flow",
            ))
        }

        async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
            assert!(
                !self.require_lock.load(Ordering::SeqCst) || self.lock_held.load(Ordering::SeqCst)
            );
            self.load_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(error) = self.load_error.lock().clone() {
                return Err(error);
            }
            let read = self.store.lock().clone();
            if let Some(peer) = self.publish_after_load.lock().take() {
                *self.store.lock() = Some(peer);
            }
            Ok(read)
        }

        async fn persist_stored_credentials(
            &self,
            credentials: &SecretBundle,
            expected: Expect,
            kind: WriteKind,
            _expected_identity_gen: u64,
        ) -> Result<PersistOutcome> {
            assert!(
                !self.require_lock.load(Ordering::SeqCst) || self.lock_held.load(Ordering::SeqCst)
            );
            self.expectations.lock().push(expected);
            self.persist_locked
                .lock()
                .push(self.lock_held.load(Ordering::SeqCst));
            if kind == WriteKind::SignIn {
                self.new_sign_in_requests.fetch_add(1, Ordering::SeqCst);
            }
            if self.not_persistable.load(Ordering::SeqCst) {
                return Ok(PersistOutcome::NotPersistable);
            }
            if let Some(outcome) = self.persist_outcomes.lock().pop_front() {
                return outcome;
            }
            let mut store = self.store.lock();
            let matches = match expected {
                Expect::Absent => store.is_none(),
                Expect::Generation(generation) => {
                    store.as_ref().is_some_and(|s| s.generation == generation)
                }
                Expect::Any => true,
            };
            if !matches {
                return Ok(PersistOutcome::Conflict {
                    stored: store.clone(),
                });
            }
            let new_sign_in = kind == WriteKind::SignIn;
            let credentials = credentials.clone();
            if let Some(stored) = store.as_ref()
                && !new_sign_in
                && expected != Expect::Any
                && stored.credentials == credentials
            {
                return Ok(PersistOutcome::Unchanged {
                    generation: stored.generation,
                });
            }
            let generation = store.as_ref().map_or(1, |s| s.generation + 1);
            *store = Some(StoredCredentials {
                credentials,
                generation,
            });
            Ok(PersistOutcome::Written { generation })
        }

        async fn delete_credentials(&self) -> Result<()> {
            assert!(
                !self.require_lock.load(Ordering::SeqCst) || self.lock_held.load(Ordering::SeqCst)
            );
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            self.delete_locked
                .lock()
                .push(self.lock_held.load(Ordering::SeqCst));
            let gate = self.delete_gate.lock().clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            if let Some(error) = self.delete_error.lock().clone() {
                return Err(error);
            }
            *self.store.lock() = None;
            Ok(())
        }

        async fn on_authenticated(
            &self,
            _: &Connection,
            _: Option<CancellationToken>,
        ) -> Result<()> {
            assert!(!self.lock_held.load(Ordering::SeqCst));
            self.hooks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct TestLock(Arc<AtomicBool>);

    impl CrossProcessRefreshLock for TestLock {
        fn with_lock(
            &self,
            _: &str,
            _: &ConnectionId,
            _: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            assert!(!self.0.swap(true, Ordering::SeqCst));
            let result = run();
            self.0.store(false, Ordering::SeqCst);
            result.map(|()| RefreshLockOutcome::Ran)
        }
    }

    fn pair(name: &str, generation: u64) -> StoredCredentials {
        StoredCredentials {
            generation,
            credentials: SecretBundle {
                fields: HashMap::from([(
                    "oauth".into(),
                    SecretValue::OAuthToken {
                        token: SecretBytes(format!("{name}-access").into_bytes()),
                        refresh: Some(SecretBytes(format!("{name}-refresh").into_bytes())),
                        expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
                    },
                )]),
            },
        }
    }

    async fn register(
        driver: Arc<PairDriver>,
        supplied: SecretBundle,
    ) -> (Arc<ConnectionSet<PairDriver>>, Arc<ConnEntry<PairDriver>>) {
        let lock = Arc::new(TestLock(driver.lock_held.clone()));
        register_with_lock(driver, supplied, lock).await
    }

    async fn register_with_lock(
        driver: Arc<PairDriver>,
        supplied: SecretBundle,
        lock: Arc<dyn CrossProcessRefreshLock>,
    ) -> (Arc<ConnectionSet<PairDriver>>, Arc<ConnEntry<PairDriver>>) {
        register_with_config(driver, supplied, lock, ConnectionSetConfig::default()).await
    }

    async fn register_with_config(
        driver: Arc<PairDriver>,
        supplied: SecretBundle,
        lock: Arc<dyn CrossProcessRefreshLock>,
        config: ConnectionSetConfig,
    ) -> (Arc<ConnectionSet<PairDriver>>, Arc<ConnEntry<PairDriver>>) {
        let set = Arc::new(ConnectionSet::new_with_refresh_lock(config, lock));
        register_in_set(driver, supplied, set).await
    }

    async fn register_in_set(
        driver: Arc<PairDriver>,
        supplied: SecretBundle,
        set: Arc<ConnectionSet<PairDriver>>,
    ) -> (Arc<ConnectionSet<PairDriver>>, Arc<ConnEntry<PairDriver>>) {
        let id = ConnectionId("lineage-test".into());
        let connection = Connection {
            id: id.clone(),
            backend_kind: driver.backend_kind().into(),
            display_name: "lineage test".into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        };
        set.add_connection(connection, driver, supplied, None)
            .await
            .unwrap();
        let entry = set.entry(&id).unwrap();
        (set, entry)
    }

    fn assert_adopted(entry: &ConnEntry<PairDriver>, expected: &StoredCredentials) {
        let state = entry.state.lock();
        assert_eq!(state.credentials, expected.credentials);
        assert_eq!(state.stored, StoredLineage::Held(expected.generation));
        assert!(!state.persist_debt);
        assert_eq!(state.attempts, 0);
        assert!(matches!(state.connection.auth_state,
            ConnectionAuthState::Authenticated { expires_at, .. }
                if expires_at == oauth_expiry(&expected.credentials)));
        assert_eq!(
            entry.driver.live.lock().as_ref(),
            Some(&expected.credentials)
        );
        assert!(entry.refresh_task.lock().is_some());
    }

    #[tokio::test]
    async fn lazy_empty_bundle_bearer_bringup_grants_once() {
        let driver = Arc::new(PairDriver::default());
        let minted = pair("minted", 0).credentials;
        *driver.minted.lock() = Some(minted.clone());
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig::default()));
        let (_set, entry) = register_in_set(driver.clone(), SecretBundle::default(), set).await;
        assert_eq!(*driver.obtain_inputs.lock(), vec![SecretBundle::default()]);
        assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
        assert_eq!(driver.verifications.load(Ordering::SeqCst), 1);
        assert_eq!(entry.state.lock().credentials, minted);
        assert_eq!(*driver.live.lock(), Some(minted.clone()));
        assert_eq!(driver.store.lock().as_ref().unwrap().credentials, minted);
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lazy_empty_bundle_bearer_reuses_the_grant_in_the_locked_commit() {
        for lineage in [Lineage::Fresh, Lineage::Stored] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), SecretBundle::default()).await;
            make_anonymous(&entry);
            set.lazy_store_seam.store(true, Ordering::SeqCst);
            driver.obtain_inputs.lock().clear();
            driver.expectations.lock().clear();
            driver.persist_locked.lock().clear();
            let minted = pair("minted", 0).credentials;
            *driver.minted.lock() = Some(minted.clone());
            let commit = set
                .obtain_under_lock(&entry, &SecretBundle::default(), lineage, false, None)
                .await
                .unwrap();
            assert!(
                matches!(commit.outcome, GrantOutcome::Obtained(Obtained::Bearer {
                credentials, ..
            }) if credentials == minted)
            );
            assert_eq!(*driver.obtain_inputs.lock(), vec![SecretBundle::default()]);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
            assert_eq!(*driver.persist_locked.lock(), vec![true]);
            assert_eq!(entry.state.lock().credentials, minted);
            assert_eq!(driver.store.lock().as_ref().unwrap().credentials, minted);
            entry.cancel.cancel();
        }
    }

    #[tokio::test]
    async fn lazy_empty_bundle_bringup_adopts_a_peer_without_a_second_grant() {
        for lineage in [Lineage::Fresh, Lineage::Stored] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), SecretBundle::default()).await;
            make_anonymous(&entry);
            set.lazy_store_seam.store(true, Ordering::SeqCst);
            let peer = expired_pair("peer", 7);
            if lineage == Lineage::Fresh {
                *driver.replace_on_obtain.lock() = Some(Some(peer.clone()));
            } else {
                *driver.publish_after_load.lock() = Some(peer.clone());
            }
            driver.obtain_inputs.lock().clear();
            driver.load_calls.store(0, Ordering::SeqCst);
            driver.expectations.lock().clear();
            driver.persist_locked.lock().clear();
            let commit = set
                .obtain_under_lock(&entry, &SecretBundle::default(), lineage, false, None)
                .await
                .unwrap();
            assert!(matches!(commit.outcome, GrantOutcome::Adopted(stored)
                if stored.generation == peer.generation && stored.credentials == peer.credentials));
            assert_eq!(*driver.obtain_inputs.lock(), vec![SecretBundle::default()]);
            assert_eq!(
                driver.load_calls.load(Ordering::SeqCst),
                usize::from(lineage == Lineage::Stored)
            );
            assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
            assert_eq!(*driver.persist_locked.lock(), vec![true]);
            assert_eq!(
                driver.store.lock().as_ref().unwrap().credentials,
                peer.credentials
            );
            entry.cancel.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stored_bringup_passes_the_full_fresh_pair_and_holds_its_generation() {
        let stored = pair("stored", 41);
        let driver = Arc::new(PairDriver::default());
        *driver.store.lock() = Some(stored.clone());
        let (_set, entry) = register(driver.clone(), SecretBundle::default()).await;
        assert_eq!(
            *driver.obtain_inputs.lock(),
            vec![stored.credentials.clone()]
        );
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(41)]);
        assert_eq!(driver.replacements.load(Ordering::SeqCst), 0);
        assert_adopted(&entry, &stored);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stored_bringup_does_not_recreate_a_pair_deleted_before_the_locked_reread() {
        struct DeleteBeforeLock {
            driver: Arc<PairDriver>,
            deleted: AtomicBool,
        }

        impl CrossProcessRefreshLock for DeleteBeforeLock {
            fn with_lock(
                &self,
                backend: &str,
                stable: &ConnectionId,
                window: Duration,
                run: &mut dyn FnMut() -> Result<()>,
            ) -> Result<RefreshLockOutcome> {
                if !self.deleted.swap(true, Ordering::SeqCst) {
                    // The unlocked warm-continue read saw the pair. The peer's
                    // deletion completes before this transaction takes the lock.
                    assert_eq!(self.driver.load_calls.load(Ordering::SeqCst), 1);
                    assert!(self.driver.store.lock().take().is_some());
                }
                TestLock(self.driver.lock_held.clone()).with_lock(backend, stable, window, run)
            }
        }

        let driver = Arc::new(PairDriver::default());
        *driver.store.lock() = Some(pair("stored", 41));
        let lock = Arc::new(DeleteBeforeLock {
            driver: driver.clone(),
            deleted: AtomicBool::new(false),
        });
        let (set, entry) = register_with_lock(driver.clone(), SecretBundle::default(), lock).await;
        assert_eq!(driver.load_calls.load(Ordering::SeqCst), 2);
        assert!(entry.refresh_task.lock().is_some());
        let id = entry.state.lock().connection.id.clone();
        // A forced retry must also respect the missing durable lineage.
        assert_eq!(
            set.bring_up(&id, true, None).await.unwrap_err().code(),
            ErrorCode::AuthRequired
        );
        assert!(driver.obtain_inputs.lock().is_empty());
        assert!(driver.refresh_inputs.lock().is_empty());
        assert!(driver.expectations.lock().is_empty());
        assert_eq!(driver.verifications.load(Ordering::SeqCst), 0);
        assert_eq!(driver.hooks.load(Ordering::SeqCst), 0);
        assert!(driver.live.lock().is_none());
        assert!(driver.store.lock().is_none());
        let state = entry.state.lock();
        assert_eq!(state.stored, StoredLineage::Lost);
        assert!(!state.persist_debt);
        assert_eq!(state.attempts, 0);
        assert!(matches!(
            state.connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::RefreshTokenExpired,
                ..
            }
        ));
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grant_conflict_adopts_a_peer_pair_without_verifying_the_minted_bundle() {
        let driver = Arc::new(PairDriver::default());
        let peer = pair("other-identity", 52);
        *driver.store.lock() = Some(pair("loaded", 41));
        *driver.replace_on_obtain.lock() = Some(Some(peer.clone()));
        *driver.minted.lock() = Some(pair("discarded", 0).credentials);
        let (_set, entry) = register(driver.clone(), SecretBundle::default()).await;
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(41)]);
        assert_eq!(driver.verifications.load(Ordering::SeqCst), 0);
        assert_eq!(driver.hooks.load(Ordering::SeqCst), 1);
        assert_adopted(&entry, &peer);
        assert_eq!(driver.store.lock().as_ref().unwrap().generation, 52);
    }

    #[tokio::test]
    async fn never_and_lost_use_absent_and_adopt_without_clobbering_or_debt() {
        for lineage in [StoredLineage::Never, StoredLineage::Lost] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let peer = pair("peer", 8);
            *driver.store.lock() = Some(peer.clone());
            {
                let mut state = entry.state.lock();
                state.stored = lineage;
                state.persist_debt = true;
                state.attempts = 4;
            }
            driver.expectations.lock().clear();
            let replacements = driver.replacements.load(Ordering::SeqCst);
            let id = entry.state.lock().connection.id.clone();
            set.update_credentials(&id, pair("offered", 0).credentials, None)
                .await
                .unwrap();
            assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
            assert_eq!(driver.replacements.load(Ordering::SeqCst), replacements);
            assert_adopted(&entry, &peer);
            assert_eq!(
                driver.store.lock().as_ref().unwrap().credentials,
                peer.credentials
            );
        }
    }

    #[tokio::test]
    async fn a_missing_pair_marks_lost_and_does_not_retry_or_create_debt() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        *driver.store.lock() = None;
        entry.state.lock().persist_debt = true;
        driver.expectations.lock().clear();
        let result = set
            .persist_with_debt_policy(
                &entry,
                &pair("offered", 0).credentials,
                Expect::Generation(1),
                0,
            )
            .await;
        assert!(matches!(
            result.outcome,
            Some(PersistOutcome::Conflict { stored: None })
        ));
        assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
        assert!(!entry.state.lock().persist_debt);
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
        assert!(driver.store.lock().is_none());
    }

    #[tokio::test]
    async fn persist_outcomes_preserve_nonpersistable_state_and_retry_only_errors() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        entry.state.lock().persist_debt = true;
        driver
            .persist_outcomes
            .lock()
            .push_back(Ok(PersistOutcome::NotPersistable));
        let offered = pair("offered", 0).credentials;
        let result = set
            .persist_with_debt_policy(&entry, &offered, Expect::Generation(1), 0)
            .await;
        assert!(matches!(
            result.outcome,
            Some(PersistOutcome::NotPersistable)
        ));
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
        assert!(entry.state.lock().persist_debt);

        entry.state.lock().persist_debt = false;
        driver.expectations.lock().clear();
        driver.persist_outcomes.lock().extend((0..3).map(|_| {
            Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "store unavailable",
            ))
        }));
        assert!(
            set.persist_with_debt_policy(&entry, &offered, Expect::Generation(1), 0)
                .await
                .outcome
                .is_none()
        );
        assert!(entry.state.lock().persist_debt);
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1); 3]);
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));

        let result = set
            .persist_with_debt_policy(&entry, &offered, Expect::Generation(1), 0)
            .await;
        assert!(matches!(
            result.outcome,
            Some(PersistOutcome::Written { generation: 2 })
        ));
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(2));
        assert!(!entry.state.lock().persist_debt);
        entry.state.lock().persist_debt = true;
        let result = set
            .persist_with_debt_policy(&entry, &offered, Expect::Generation(2), 0)
            .await;
        assert!(matches!(
            result.outcome,
            Some(PersistOutcome::Unchanged { generation: 2 })
        ));
        assert!(!entry.state.lock().persist_debt);
    }

    #[tokio::test]
    async fn adoption_is_fenced_by_both_local_generations_and_emits_an_update() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let peer = pair("peer", 4);
        let initial = entry.state.lock().credentials.clone();
        let generation = entry.state.lock().cred_gen;
        let mut updates = set.subscribe();
        set.record_adopted(&entry, peer.clone(), generation.wrapping_sub(1), 0)
            .await;
        driver.identity.store(1, Ordering::SeqCst);
        set.record_adopted(&entry, peer.clone(), generation, 0)
            .await;
        assert_eq!(entry.state.lock().cred_gen, generation);
        assert_eq!(entry.state.lock().credentials, initial);
        assert_eq!(driver.live.lock().as_ref(), Some(&*initial));
        assert_eq!(driver.hooks.load(Ordering::SeqCst), 1);
        assert!(futures::FutureExt::now_or_never(updates.next()).is_none());

        entry.state.lock().attempts = 4;
        entry.state.lock().persist_debt = true;
        set.record_adopted(&entry, peer.clone(), generation, 1)
            .await;
        assert_adopted(&entry, &peer);
        assert_eq!(entry.state.lock().cred_gen, generation + 1);
        assert!(matches!(
            futures::FutureExt::now_or_never(updates.next()),
            Some(Some(Ok(ConnectionChange::Updated(_))))
        ));
    }

    #[tokio::test]
    async fn rejected_adoption_does_not_publish_authentication() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
        let old_state = entry.state.lock().connection.auth_state.clone();
        let old_credentials = entry.state.lock().credentials.clone();
        let generation = entry.state.lock().cred_gen;
        let hooks = driver.hooks.load(Ordering::SeqCst);
        *driver.activation_error.lock() =
            Some(Error::new(ErrorCode::Internal, "activation rejected"));
        let mut updates = set.subscribe();
        set.record_adopted(&entry, pair("peer", 9), generation, 0)
            .await;
        assert_eq!(entry.state.lock().connection.auth_state, old_state);
        assert_eq!(entry.state.lock().credentials, old_credentials);
        assert_eq!(entry.state.lock().cred_gen, generation);
        assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks);
        assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
        entry.cancel.cancel();
    }

    async fn wake(
        set: &Arc<ConnectionSet<PairDriver>>,
        entry: &Arc<ConnEntry<PairDriver>>,
        locked: bool,
    ) -> WakeOutcome {
        let (credentials, generation) = {
            let state = entry.state.lock();
            (state.credentials.clone(), state.cred_gen)
        };
        entry.driver.require_lock.store(locked, Ordering::SeqCst);
        entry.driver.load_calls.store(0, Ordering::SeqCst);
        entry.driver.expectations.lock().clear();
        if locked {
            set.coalesced_refresh(
                entry,
                &credentials,
                generation,
                entry.driver.identity_gen(),
                RefreshIntent::Required,
            )
            .await
        } else {
            set.refresh_from_head(
                entry,
                &credentials,
                generation,
                entry.driver.identity_gen(),
                StoreLock::Acquire,
                RefreshIntent::Required,
            )
            .await
        }
    }

    /// Return a registered entry to the never-persisted anonymous state with
    /// an empty store, as an anonymous stack's connection is.
    fn make_anonymous(entry: &ConnEntry<PairDriver>) {
        *entry.driver.store.lock() = None;
        let mut state = entry.state.lock();
        state.stored = StoredLineage::Never;
        state.persist_debt = false;
        state.pending_stored_seed = false;
        state.pending_access_only_cleanup = None;
        state.pending_interactive_sign_in = None;
        state.credentials = HeldCredentials::admit(&*entry.driver, SecretBundle::default());
    }

    fn expired_pair(name: &str, generation: u64) -> StoredCredentials {
        let mut pair = pair(name, generation);
        if let Some(SecretValue::OAuthToken { expires_at, .. }) =
            pair.credentials.fields.get_mut("oauth")
        {
            *expires_at = Some(SystemTime::now() - Duration::from_secs(60));
        }
        pair
    }

    /// An anonymous removal that observes an empty store skips the store lock,
    /// so a peer pair published after that observation must survive: the
    /// absence read never authorizes an unlocked delete.
    #[tokio::test]
    async fn lazy_removal_does_not_delete_a_pair_a_peer_publishes_after_the_absence_read() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), SecretBundle::default()).await;
        make_anonymous(&entry);
        assert!(entry.state.lock().credentials.fields.is_empty());
        set.lazy_store_seam.store(true, Ordering::SeqCst);
        let peer = pair("peer", 7);
        *driver.publish_after_load.lock() = Some(peer.clone());
        driver.load_calls.store(0, Ordering::SeqCst);
        let id = entry.state.lock().connection.id.clone();
        drop(entry);
        set.remove_connection(&id).await.unwrap();
        assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 0);
        let stored = driver.store.lock().clone().unwrap();
        assert_eq!(
            (stored.generation, stored.credentials),
            (peer.generation, peer.credentials)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lazy_removal_locks_the_delete_when_the_store_is_present_or_unreadable() {
        for load_fails in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), SecretBundle::default()).await;
            make_anonymous(&entry);
            set.lazy_store_seam.store(true, Ordering::SeqCst);
            *driver.store.lock() = Some(pair("stored", 7));
            if load_fails {
                *driver.load_error.lock() =
                    Some(Error::new(ErrorCode::CredentialUnavailable, "read failed"));
            }
            driver.load_calls.store(0, Ordering::SeqCst);
            driver.delete_locked.lock().clear();
            let id = entry.state.lock().connection.id.clone();
            set.remove_connection(&id).await.unwrap();
            assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
            assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*driver.delete_locked.lock(), vec![true]);
            assert!(driver.store.lock().is_none());
            assert!(!driver.lock_held.load(Ordering::SeqCst));
        }
    }

    /// An anonymous refresh that observes an empty store grants from memory
    /// without re-reading, so a peer's rotating pair published after that
    /// observation is never redeemed outside the lock; the locked conditional
    /// persist discovers it and returns it for adoption.
    #[tokio::test]
    async fn lazy_refresh_does_not_redeem_a_pair_a_peer_publishes_after_the_absence_read() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), SecretBundle::default()).await;
        make_anonymous(&entry);
        let held = entry.state.lock().credentials.clone().into_bundle();
        assert!(held.fields.is_empty());
        set.lazy_store_seam.store(true, Ordering::SeqCst);
        let peer = expired_pair("peer", 7);
        *driver.publish_after_load.lock() = Some(peer.clone());
        driver.load_calls.store(0, Ordering::SeqCst);
        driver.expectations.lock().clear();
        driver.persist_locked.lock().clear();
        let generation = entry.state.lock().cred_gen;
        let outcome = set
            .coalesced_refresh(&entry, &held, generation, 0, RefreshIntent::Required)
            .await;
        assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
        assert!(
            driver
                .refresh_inputs
                .lock()
                .iter()
                .all(|input| *input != peer.credentials),
            "the peer's refresh token was redeemed outside the store lock"
        );
        assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
        assert_eq!(*driver.persist_locked.lock(), vec![true]);
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(&outcome, WakeOutcome::Adopted(pair)
            if pair.generation == peer.generation && pair.credentials == peer.credentials));
        let stored = driver.store.lock().clone().unwrap();
        assert_eq!(
            (stored.generation, stored.credentials),
            (peer.generation, peer.credentials)
        );
        entry.cancel.cancel();
    }

    #[test]
    fn store_classification_distinguishes_every_lineage() {
        for lineage in [
            StoredLineage::Never,
            StoredLineage::Held(7),
            StoredLineage::Lost,
        ] {
            let view = classify_store(Ok(None), &lineage);
            if lineage == StoredLineage::Never {
                assert!(matches!(view, StoreView::NoLineage));
            } else {
                assert!(matches!(view, StoreView::Gone));
            }
            for generation in [6, 7, 8] {
                let view = classify_store(Ok(Some(pair("stored", generation))), &lineage);
                if lineage == StoredLineage::Held(generation) {
                    assert!(matches!(view, StoreView::Unchanged(s) if s.generation == generation));
                } else {
                    assert!(matches!(view, StoreView::Changed(s) if s.generation == generation));
                }
            }
            let error = Error::new(ErrorCode::CredentialUnavailable, "store read failed");
            assert!(matches!(
                classify_store(Err(error), &lineage),
                StoreView::ReadFailed(e) if e.code() == ErrorCode::CredentialUnavailable
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn changed_usable_pair_is_adopted_without_a_grant_or_write() {
        for locked in [false, true] {
            for lineage in [
                StoredLineage::Never,
                StoredLineage::Held(1),
                StoredLineage::Lost,
            ] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
                let peer = pair("peer", 5);
                *driver.store.lock() = Some(peer.clone());
                entry.state.lock().stored = lineage;
                entry.state.lock().attempts = 4;
                let generation = entry.state.lock().cred_gen;
                let hooks = driver.hooks.load(Ordering::SeqCst);
                let WakeOutcome::Adopted(adopted) = wake(&set, &entry, locked).await else {
                    panic!("a usable changed pair must be adopted");
                };
                assert_eq!(adopted.credentials, peer.credentials);
                assert_eq!(adopted.generation, peer.generation);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert!(driver.expectations.lock().is_empty());
                assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
                assert_eq!(entry.state.lock().cred_gen, generation);
                set.record_adopted(&entry, adopted, generation, 0).await;
                assert_adopted(&entry, &peer);
                assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks + 1);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unchanged_generation_grants_from_the_store_and_cas_writes_once() {
        for locked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let stored = driver.store.lock().clone().unwrap();
            let successor = pair("successor", 0).credentials;
            *driver.minted.lock() = Some(successor.clone());
            // The durable record supplies the input even if memory is stale.
            entry.state.lock().credentials = HeldCredentials(pair("stale", 0).credentials);
            let generation = entry.state.lock().cred_gen;
            let WakeOutcome::Refreshed(refreshed, persisted) = wake(&set, &entry, locked).await
            else {
                panic!("an unchanged generation must refresh even with usable access");
            };
            assert!(persisted);
            assert_eq!(*driver.refresh_inputs.lock(), vec![stored.credentials]);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
            assert_eq!(entry.state.lock().credentials, successor);
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(2));
            assert_eq!(driver.store.lock().as_ref().unwrap().credentials, successor);
            assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
            set.record_refreshed(&entry, refreshed, generation, 0, persisted)
                .await;
            assert_eq!(driver.expectations.lock().len(), 1);
            assert_eq!(entry.state.lock().cred_gen, generation + 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn changed_access_is_adopted_if_usable_and_otherwise_granted_with_its_generation() {
        for locked in [false, true] {
            for shape in ["empty", "expired", "within-skew", "no-expiry", "no-oauth"] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
                let mut peer = pair("peer", 8);
                if shape == "no-oauth" {
                    peer.credentials = SecretBundle::default();
                } else if let Some(SecretValue::OAuthToken {
                    token, expires_at, ..
                }) = peer.credentials.fields.get_mut("oauth")
                {
                    match shape {
                        "empty" => token.0.clear(),
                        "expired" => *expires_at = Some(SystemTime::now() - Duration::from_secs(1)),
                        "within-skew" => {
                            *expires_at = Some(SystemTime::now() + set.config.refresh_skew)
                        }
                        "no-expiry" => *expires_at = None,
                        _ => unreachable!(),
                    }
                }
                *driver.store.lock() = Some(peer.clone());
                let successor = pair("successor", 0).credentials;
                *driver.minted.lock() = Some(successor.clone());
                if shape == "no-expiry" {
                    assert!(matches!(wake(&set, &entry, locked).await,
                        WakeOutcome::Adopted(adopted) if adopted.credentials == peer.credentials));
                    assert!(driver.refresh_inputs.lock().is_empty());
                    assert!(driver.expectations.lock().is_empty());
                    assert_eq!(driver.store.lock().as_ref().unwrap().generation, 8);
                    continue;
                }
                assert!(matches!(
                    wake(&set, &entry, locked).await,
                    WakeOutcome::Refreshed(_, true)
                ));
                assert_eq!(*driver.refresh_inputs.lock(), vec![peer.credentials]);
                assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(8)]);
                assert_eq!(entry.state.lock().stored, StoredLineage::Held(9));
                assert_eq!(entry.state.lock().credentials, successor);
                assert_eq!(driver.store.lock().as_ref().unwrap().credentials, successor);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_held_or_lost_pair_keeps_serving_without_a_grant() {
        for locked in [false, true] {
            for lineage in [StoredLineage::Held(1), StoredLineage::Lost] {
                let driver = Arc::new(PairDriver::default());
                let initial = pair("initial", 0).credentials;
                let (set, entry) = register(driver.clone(), initial.clone()).await;
                *driver.store.lock() = None;
                entry.state.lock().stored = lineage;
                let generation = entry.state.lock().cred_gen;
                let auth_state = entry.state.lock().connection.auth_state.clone();
                assert!(matches!(
                    wake(&set, &entry, locked).await,
                    WakeOutcome::KeepServing(KeepReason::Gone)
                ));
                assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
                assert_eq!(entry.state.lock().credentials, initial);
                assert_eq!(entry.state.lock().cred_gen, generation);
                assert_eq!(entry.state.lock().connection.auth_state, auth_state);
                assert_eq!(entry.state.lock().attempts, 0);
                assert!(!entry.state.lock().persist_debt);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert!(driver.expectations.lock().is_empty());
                assert!(driver.store.lock().is_none());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn never_persisted_empty_store_grants_once_from_memory() {
        for locked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let initial = pair("initial", 0).credentials;
            driver
                .persist_outcomes
                .lock()
                .push_back(Ok(PersistOutcome::NotPersistable));
            let (set, entry) = register(driver.clone(), initial.clone()).await;
            assert_eq!(entry.state.lock().stored, StoredLineage::Never);
            assert!(driver.store.lock().is_none());
            let successor = pair("successor", 0).credentials;
            *driver.minted.lock() = Some(successor.clone());
            assert!(matches!(
                wake(&set, &entry, locked).await,
                WakeOutcome::Refreshed(_, true)
            ));
            assert_eq!(*driver.refresh_inputs.lock(), vec![initial]);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Absent]);
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
            assert_eq!(driver.store.lock().as_ref().unwrap().credentials, successor);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_failure_keeps_lineage_and_never_grants_or_writes() {
        for locked in [false, true] {
            for lineage in [
                StoredLineage::Never,
                StoredLineage::Held(1),
                StoredLineage::Lost,
            ] {
                let driver = Arc::new(PairDriver::default());
                let initial = pair("initial", 0).credentials;
                let (set, entry) = register(driver.clone(), initial.clone()).await;
                entry.state.lock().stored = lineage;
                *driver.load_error.lock() =
                    Some(Error::new(ErrorCode::CredentialUnavailable, "read failed"));
                assert!(matches!(wake(&set, &entry, locked).await,
                    WakeOutcome::KeepServing(KeepReason::ReadFailed(e))
                        if e.code() == ErrorCode::CredentialUnavailable));
                assert_eq!(entry.state.lock().stored, lineage);
                assert_eq!(entry.state.lock().credentials, initial);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert!(driver.expectations.lock().is_empty());
                assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn recovery_adopts_under_the_current_thread_host_lock_then_retries() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let peer = pair("peer", 5);
        *driver.store.lock() = Some(peer.clone());
        driver.expectations.lock().clear();
        let id = entry.state.lock().connection.id.clone();
        let calls = AtomicUsize::new(0);
        set.with_recovery(&id, || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            let driver = &driver;
            let peer = &peer;
            async move {
                if first {
                    Err(Error::new(ErrorCode::AuthExpired, "access expired"))
                } else {
                    assert_eq!(driver.live.lock().as_ref(), Some(&peer.credentials));
                    Ok(())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(driver.refresh_inputs.lock().is_empty());
        assert!(driver.expectations.lock().is_empty());
        assert_adopted(&entry, &peer);
    }

    #[tokio::test]
    async fn recovery_surfaces_the_operation_error_without_parking_on_a_store_problem() {
        for read_failed in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            if read_failed {
                *driver.load_error.lock() = Some(Error::new(
                    ErrorCode::CredentialUnavailable,
                    "store unavailable",
                ));
            } else {
                *driver.store.lock() = None;
            }
            driver.expectations.lock().clear();
            let id = entry.state.lock().connection.id.clone();
            let state_before = entry.state.lock().connection.auth_state.clone();
            let error = set
                .with_recovery(&id, || async {
                    Err::<(), _>(Error::new(ErrorCode::AuthExpired, "access expired"))
                })
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthExpired);
            assert_eq!(entry.state.lock().connection.auth_state, state_before);
            assert_eq!(entry.state.lock().attempts, 0);
            assert!(driver.refresh_inputs.lock().is_empty());
            assert!(driver.expectations.lock().is_empty());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn locked_and_fallback_refresh_conflicts_adopt_the_peer_pair() {
        for locked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let peer = pair("peer", 5);
            // The peer replaces the record after the read, before our CAS write.
            *driver.replace_on_refresh.lock() = Some(Some(peer.clone()));
            *driver.minted.lock() = Some(pair("discarded", 0).credentials);
            let generation = entry.state.lock().cred_gen;
            let hooks = driver.hooks.load(Ordering::SeqCst);
            let WakeOutcome::Adopted(adopted) = wake(&set, &entry, locked).await else {
                panic!("a CAS conflict must adopt the peer pair");
            };
            set.record_adopted(&entry, adopted, generation, 0).await;
            assert_adopted(&entry, &peer);
            assert_eq!(driver.refresh_inputs.lock().len(), 1);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
            assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks + 1);
            assert_eq!(
                driver.store.lock().as_ref().unwrap().generation,
                peer.generation
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deleted_pair_at_cas_keeps_serving_and_marks_lost() {
        for locked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            *driver.replace_on_refresh.lock() = Some(None);
            *driver.minted.lock() = Some(pair("successor", 0).credentials);
            assert!(matches!(
                wake(&set, &entry, locked).await,
                WakeOutcome::KeepServing(KeepReason::Gone)
            ));
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
            assert!(!entry.state.lock().persist_debt);
            assert!(driver.store.lock().is_none());
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persistence_debt_keeps_the_successor_and_skips_the_store_read() {
        for locked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let initial = pair("initial", 0).credentials;
            let (set, entry) = register(driver.clone(), initial.clone()).await;
            let successor = pair("successor", 0).credentials;
            *driver.minted.lock() = Some(successor.clone());
            driver.persist_outcomes.lock().extend(
                (0..3).map(|_| Err(Error::new(ErrorCode::CredentialUnavailable, "write failed"))),
            );
            assert!(matches!(
                wake(&set, &entry, locked).await,
                WakeOutcome::Refreshed(_, true)
            ));
            assert_eq!(entry.state.lock().credentials, successor);
            assert!(entry.state.lock().persist_debt);
            assert_eq!(driver.store.lock().as_ref().unwrap().credentials, initial);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1); 3]);
            *driver.load_error.lock() =
                Some(Error::new(ErrorCode::CredentialUnavailable, "read failed"));
            assert!(matches!(
                wake(&set, &entry, locked).await,
                WakeOutcome::Refreshed(_, true)
            ));
            assert_eq!(driver.load_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                *driver.refresh_inputs.lock(),
                vec![initial, successor.clone()]
            );
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
            assert_eq!(driver.store.lock().as_ref().unwrap().credentials, successor);
            assert!(!entry.state.lock().persist_debt);
        }
    }

    struct SkippingLock {
        held: Arc<AtomicBool>,
        windows: Mutex<Vec<Duration>>,
        skip_zero: bool,
    }

    impl CrossProcessRefreshLock for SkippingLock {
        fn with_lock(
            &self,
            kind: &str,
            stable: &ConnectionId,
            window: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            self.windows.lock().push(window);
            if !window.is_zero() || self.skip_zero {
                Ok(RefreshLockOutcome::Skipped)
            } else {
                TestLock(self.held.clone()).with_lock(kind, stable, window, run)
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn freshness_skip_reenters_with_zero_and_adopts_without_a_grant() {
        for skip_zero in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let lock = Arc::new(SkippingLock {
                held: driver.lock_held.clone(),
                windows: Mutex::new(Vec::new()),
                skip_zero,
            });
            let (set, entry) =
                register_with_lock(driver.clone(), pair("initial", 0).credentials, lock.clone())
                    .await;
            lock.windows.lock().clear();
            driver.load_calls.store(0, Ordering::SeqCst);
            driver.expectations.lock().clear();
            driver.require_lock.store(true, Ordering::SeqCst);
            let peer = pair("peer", 9);
            *driver.store.lock() = Some(peer.clone());
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &SecretBundle::default(),
                    generation,
                    0,
                    RefreshIntent::Required,
                )
                .await;
            if skip_zero {
                assert!(matches!(outcome, WakeOutcome::Failed(error)
                    if error.code() == ErrorCode::CredentialUnavailable));
            } else {
                assert!(matches!(outcome, WakeOutcome::Adopted(s)
                    if s.generation == peer.generation && s.credentials == peer.credentials));
            }
            assert_eq!(
                *lock.windows.lock(),
                vec![set.config.refresh_freshness_window, Duration::ZERO]
            );
            assert!(driver.refresh_inputs.lock().is_empty());
            assert!(driver.expectations.lock().is_empty());
            assert_eq!(
                driver.load_calls.load(Ordering::SeqCst),
                usize::from(!skip_zero)
            );
        }
    }

    #[tokio::test]
    async fn refresh_only_cas_adoption_uses_the_store_despite_debt_and_held_generation() {
        for parked in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("losing", 0).credentials).await;
            if parked {
                set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
            }
            let mut winner = pair("winner", 9);
            if let Some(SecretValue::OAuthToken {
                token, expires_at, ..
            }) = winner.credentials.fields.get_mut("oauth")
            {
                token.0.clear();
                *expires_at = None;
            }
            *driver.store.lock() = Some(winner.clone());
            let successor = pair("winner-successor", 10).credentials;
            *driver.minted.lock() = Some(successor.clone());
            driver.refresh_installs_live.store(true, Ordering::SeqCst);
            let generation = {
                let mut state = entry.state.lock();
                state.stored = StoredLineage::Held(9);
                state.persist_debt = true;
                state.cred_gen
            };
            set.record_adopted(&entry, winner.clone(), generation, 0)
                .await;
            assert_eq!(*driver.refresh_inputs.lock(), vec![winner.credentials]);
            assert_eq!(driver.live.lock().as_ref(), Some(&successor));
            assert_eq!(entry.state.lock().credentials, successor);
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(10));
            assert!(!entry.state.lock().persist_debt);
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ));
            entry.cancel.cancel();
        }
    }

    #[tokio::test]
    async fn interactive_candidate_cannot_borrow_a_concurrent_identity_generation() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let original = entry.state.lock().credentials.clone();
        let original_generation = entry.state.lock().cred_gen;
        driver
            .supersede_on_current_check
            .store(true, Ordering::SeqCst);
        assert!(
            set.commit_interactive_credentials(
                &entry,
                pair("stale", 0).credentials,
                None,
                None,
                &detached_cell()
            )
            .is_none()
        );
        assert_eq!(driver.identity_gen(), 1);
        assert_eq!(entry.state.lock().cred_gen, original_generation);
        assert_eq!(entry.state.lock().credentials, original);
        assert!(!entry.state.lock().pending_sign_in);
        assert!(entry.state.lock().pending_interactive_sign_in.is_none());
        assert!(!entry.state.lock().persist_debt);
    }

    #[tokio::test]
    async fn superseded_persistence_does_not_retry_or_latch_debt() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        driver.expectations.lock().clear();
        driver.persist_outcomes.lock().push_back(Err(Error::new(
            ErrorCode::AuthCancelled,
            "identity superseded",
        )));
        let result = set
            .persist_with_debt_policy(
                &entry,
                &pair("stale", 0).credentials,
                Expect::Generation(1),
                0,
            )
            .await;
        assert!(result.outcome.is_none());
        assert_eq!(driver.expectations.lock().len(), 1);
        assert!(!entry.state.lock().persist_debt);
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_reconcile_replaces_only_an_observed_predecessor_lineage() {
        for lineage in [
            StoredLineage::Never,
            StoredLineage::Held(1),
            StoredLineage::Lost,
        ] {
            let driver = Arc::new(PairDriver::default());
            driver.require_lock.store(true, Ordering::SeqCst);
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let id = entry.state.lock().connection.id.clone();
            let mut peer = pair("peer-rotation", 6);
            peer.credentials.fields.insert(
                "oauth_sign_in_generation".into(),
                SecretValue::Bytes(SecretBytes(b"1".to_vec())),
            );
            *driver.store.lock() = Some(peer.clone());
            entry.state.lock().stored = lineage;
            driver.expectations.lock().clear();
            driver.load_calls.store(0, Ordering::SeqCst);
            let generation = entry.state.lock().cred_gen;
            let offered = pair("signed-in", 0).credentials;
            let result = complete_interactive_transition(
                set.clone(),
                entry.clone(),
                Some(offered.clone()),
                oauth_expiry(&offered),
                generation,
                0,
            );
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
            if lineage == StoredLineage::Held(1) {
                assert!(result.is_ok());
                assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(6)]);
                assert_eq!(driver.store.lock().as_ref().unwrap().credentials, offered);
                assert_eq!(entry.state.lock().stored, StoredLineage::Held(7));
                assert!(!entry.state.lock().interactive_superseded);
                assert_eq!(set.credentials(&id), Some(offered.clone()));
            } else {
                let failure = result.expect_err("the peer supersedes this sign-in");
                assert_eq!(failure.error.code(), ErrorCode::AuthCancelled);
                assert!(driver.expectations.lock().is_empty());
                assert_eq!(
                    driver.store.lock().as_ref().unwrap().credentials,
                    peer.credentials
                );
                assert_eq!(
                    driver.store.lock().as_ref().unwrap().generation,
                    peer.generation
                );
                assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
                assert_eq!(entry.state.lock().sign_in_generation, None);
                assert!(entry.state.lock().interactive_superseded);
                assert!(matches!(
                    entry.state.lock().connection.auth_state,
                    ConnectionAuthState::AwaitingAuth { .. }
                ));
                assert_eq!(set.credentials(&id), None);
            }
            assert_eq!(entry.state.lock().credentials, offered);
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            entry.cancel.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_lineage_conflict_does_not_latch_persistence_debt() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let id = entry.state.lock().connection.id.clone();
        let peer = pair("peer", 6);
        *driver.store.lock() = Some(peer.clone());
        driver.expectations.lock().clear();
        let generation = entry.state.lock().cred_gen;
        let offered = pair("signed-in", 0).credentials;
        let result = complete_interactive_transition(
            set.clone(),
            entry.clone(),
            Some(offered.clone()),
            oauth_expiry(&offered),
            generation,
            0,
        );
        if let Some(task) = entry.refresh_task.lock().take() {
            task.abort();
        }
        let failure = result.expect_err("the peer supersedes this sign-in");
        assert_eq!(failure.error.code(), ErrorCode::AuthCancelled);
        assert!(driver.expectations.lock().is_empty());
        assert!(entry.state.lock().pending_interactive_sign_in.is_none());
        assert!(!entry.state.lock().pending_sign_in);
        assert!(!entry.state.lock().persist_debt);
        assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
        assert_eq!(entry.state.lock().sign_in_generation, None);
        assert!(entry.state.lock().interactive_superseded);
        assert!(matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert_eq!(set.credentials(&id), None);
        assert_eq!(
            driver.store.lock().as_ref().unwrap().credentials,
            peer.credentials
        );
        assert_eq!(
            driver.store.lock().as_ref().unwrap().generation,
            peer.generation
        );
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_peer_handoff_keeps_quarantine_until_activation_succeeds() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let id = entry.state.lock().connection.id.clone();
        let stale_generation = entry.state.lock().cred_gen;
        let identity = driver.identity_gen();
        let hooks = driver.hooks.load(Ordering::SeqCst);
        let peer = pair("peer", 6);
        *driver.store.lock() = Some(peer.clone());
        driver.expectations.lock().clear();
        let offered = pair("signed-in", 0).credentials;
        *driver.live.lock() = Some(offered.clone());
        let result = complete_interactive_transition(
            set.clone(),
            entry.clone(),
            Some(offered.clone()),
            oauth_expiry(&offered),
            stale_generation,
            identity,
        );
        if let Some(task) = entry.refresh_task.lock().take() {
            task.abort();
        }
        let failure = result.expect_err("the peer supersedes this sign-in");
        assert_eq!(failure.error.code(), ErrorCode::AuthCancelled);
        let generation = entry.state.lock().cred_gen;
        let parked = entry.state.lock().connection.auth_state.clone();
        assert!(matches!(parked, ConnectionAuthState::AwaitingAuth { .. }));
        assert!(entry.state.lock().interactive_superseded);
        assert_eq!(set.credentials(&id), None);

        *driver.activation_error.lock() =
            Some(Error::new(ErrorCode::Internal, "activation rejected"));
        set.record_adopted(&entry, peer.clone(), generation, identity)
            .await;
        assert!(entry.state.lock().interactive_superseded);
        assert_eq!(entry.state.lock().cred_gen, generation);
        assert_eq!(entry.state.lock().connection.auth_state, parked);
        assert_eq!(set.credentials(&id), None);
        assert_eq!(*driver.live.lock(), Some(offered.clone()));
        assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks);
        assert_eq!(
            driver.store.lock().as_ref().unwrap().credentials,
            peer.credentials
        );

        *driver.activation_error.lock() = None;
        set.record_refreshed(
            &entry,
            Refreshed {
                expires_at: oauth_expiry(&offered),
                credentials: offered,
            },
            stale_generation,
            identity,
            true,
        )
        .await;
        assert!(entry.state.lock().interactive_superseded);
        assert_eq!(entry.state.lock().cred_gen, generation);
        assert_eq!(set.credentials(&id), None);
        assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks);

        set.record_adopted(&entry, peer.clone(), generation, identity)
            .await;
        assert_adopted(&entry, &peer);
        assert!(!entry.state.lock().interactive_superseded);
        assert_eq!(set.credentials(&id), Some(peer.credentials.clone()));
        assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks + 1);
        assert!(driver.expectations.lock().is_empty());
        assert_eq!(
            driver.store.lock().as_ref().unwrap().credentials,
            peer.credentials
        );
        assert_eq!(
            driver.store.lock().as_ref().unwrap().generation,
            peer.generation
        );
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_interactive_handoff_stays_quarantined_until_the_peer_is_usable() {
        struct HandoffLock {
            held: Arc<AtomicBool>,
            contended: AtomicBool,
        }

        impl CrossProcessRefreshLock for HandoffLock {
            fn with_lock(
                &self,
                backend: &str,
                id: &ConnectionId,
                window: Duration,
                run: &mut dyn FnMut() -> Result<()>,
            ) -> Result<RefreshLockOutcome> {
                if self.contended.load(Ordering::SeqCst) {
                    Ok(RefreshLockOutcome::Contended)
                } else {
                    TestLock(self.held.clone()).with_lock(backend, id, window, run)
                }
            }
        }

        for refresh_only in [false, true] {
            let driver = Arc::new(PairDriver::default());
            let lock = Arc::new(HandoffLock {
                held: driver.lock_held.clone(),
                contended: AtomicBool::new(false),
            });
            let (set, entry) =
                register_with_lock(driver.clone(), pair("initial", 0).credentials, lock.clone())
                    .await;
            let id = entry.state.lock().connection.id.clone();
            let generation = entry.state.lock().cred_gen;
            let identity = driver.identity_gen();
            let offered = pair("local-interactive", 0).credentials;
            *driver.live.lock() = Some(offered.clone());
            lock.contended.store(true, Ordering::SeqCst);
            assert!(
                complete_interactive_transition(
                    set.clone(),
                    entry.clone(),
                    Some(offered.clone()),
                    oauth_expiry(&offered),
                    generation,
                    identity,
                )
                .is_ok()
            );
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            let committed_generation = entry.state.lock().cred_gen;
            assert!(entry.state.lock().pending_interactive_sign_in.is_some());
            let hooks = driver.hooks.load(Ordering::SeqCst);
            let replacements = driver.replacements.load(Ordering::SeqCst);
            driver.expectations.lock().clear();
            let mut peer = pair("peer", 9);
            if refresh_only
                && let Some(SecretValue::OAuthToken { token, .. }) =
                    peer.credentials.fields.get_mut("oauth")
            {
                token.0.clear();
            }
            *driver.store.lock() = Some(peer.clone());
            lock.contended.store(false, Ordering::SeqCst);

            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &offered,
                    committed_generation,
                    identity,
                    RefreshIntent::Required,
                )
                .await;
            let WakeOutcome::Superseded(winner, adoption_generation) = outcome else {
                panic!("the deferred sign-in must yield to the peer");
            };
            assert_eq!(adoption_generation, committed_generation + 1);
            assert_eq!(winner.credentials, peer.credentials);
            assert_eq!(winner.generation, peer.generation);
            assert!(entry.state.lock().interactive_superseded);
            assert_eq!(set.credentials(&id), None);
            assert!(matches!(
                set.auth_state(&id),
                Some(ConnectionAuthState::AwaitingAuth { .. })
            ));
            if refresh_only {
                lock.contended.store(true, Ordering::SeqCst);
            } else {
                *driver.activation_error.lock() =
                    Some(Error::new(ErrorCode::Internal, "activation rejected"));
            }
            set.record_adopted(&entry, winner, adoption_generation, identity)
                .await;
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            assert!(entry.state.lock().interactive_superseded);
            assert_eq!(entry.state.lock().cred_gen, adoption_generation);
            assert_eq!(set.credentials(&id), None);
            assert_eq!(*driver.live.lock(), Some(offered.clone()));
            assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks);
            assert_eq!(
                driver.replacements.load(Ordering::SeqCst),
                replacements + usize::from(!refresh_only)
            );
            assert!(driver.refresh_inputs.lock().is_empty());
            assert!(driver.expectations.lock().is_empty());
            assert_eq!(
                driver.store.lock().as_ref().unwrap().credentials,
                peer.credentials
            );
            assert_eq!(
                driver.store.lock().as_ref().unwrap().generation,
                peer.generation
            );

            // A completion from before quarantine cannot reopen the local identity.
            set.record_refreshed(
                &entry,
                Refreshed {
                    credentials: offered.clone(),
                    expires_at: oauth_expiry(&offered),
                },
                committed_generation,
                identity,
                true,
            )
            .await;
            let operations = AtomicUsize::new(0);
            let error = set
                .with_recovery(&id, || async {
                    operations.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthCancelled);
            assert_eq!(operations.load(Ordering::SeqCst), 0);
            assert_eq!(
                set.ensure_credential_dispatch_allowed(&id)
                    .unwrap_err()
                    .code(),
                ErrorCode::AuthCancelled
            );

            lock.contended.store(false, Ordering::SeqCst);
            *driver.activation_error.lock() = None;
            let expected = if refresh_only {
                let successor = pair("peer-successor", 10).credentials;
                *driver.minted.lock() = Some(successor.clone());
                driver.refresh_installs_live.store(true, Ordering::SeqCst);
                successor
            } else {
                peer.credentials.clone()
            };
            set.record_adopted(&entry, peer, adoption_generation, identity)
                .await;
            assert!(!entry.state.lock().interactive_superseded);
            assert_eq!(set.credentials(&id), Some(expected.clone()));
            assert_eq!(*driver.live.lock(), Some(expected));
            assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks + 1);
            set.ensure_credential_dispatch_allowed(&id).unwrap();
            entry.cancel.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recovery_does_not_retry_a_superseded_interactive_identity_after_activation_fails() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let id = entry.state.lock().connection.id.clone();
        let offered = pair("local-interactive", 0).credentials;
        *driver.live.lock() = Some(offered.clone());
        let committed = set
            .commit_interactive_credentials(&entry, offered.clone(), None, None, &detached_cell())
            .unwrap();
        let peer = pair("peer", 9);
        *driver.store.lock() = Some(peer.clone());
        *driver.activation_error.lock() =
            Some(Error::new(ErrorCode::Internal, "activation rejected"));
        let replacements = driver.replacements.load(Ordering::SeqCst);
        let operations = AtomicUsize::new(0);
        driver.expectations.lock().clear();
        let error = set
            .with_recovery(&id, || async {
                operations.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(Error::new(
                    ErrorCode::AuthExpired,
                    "backend rejected the local identity",
                ))
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthCancelled);
        assert_eq!(operations.load(Ordering::SeqCst), 1);
        assert_eq!(driver.replacements.load(Ordering::SeqCst), replacements + 1);
        assert_eq!(entry.state.lock().cred_gen, committed.cred_gen + 1);
        assert!(entry.state.lock().interactive_superseded);
        assert_eq!(set.credentials(&id), None);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));
        assert!(
            entry
                .refresh_task
                .lock()
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        );
        assert_eq!(*driver.live.lock(), Some(offered));
        assert_eq!(
            driver.store.lock().as_ref().unwrap().credentials,
            peer.credentials
        );
        assert_eq!(
            driver.store.lock().as_ref().unwrap().generation,
            peer.generation
        );
        assert!(driver.refresh_inputs.lock().is_empty());
        assert!(driver.expectations.lock().is_empty());
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_persistence_debt_retains_the_new_sign_in_without_bypassing_cas() {
        for peer_sign_in in [None, Some(1_u64), Some(6)] {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register(driver.clone(), pair("alice", 0).credentials).await;
            assert_eq!(driver.new_sign_in_requests.load(Ordering::SeqCst), 1);
            driver.persist_outcomes.lock().push_back(Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "store temporarily unavailable",
            )));
            let bob = pair("bob", 0).credentials;
            let generation = entry.state.lock().cred_gen;
            assert!(
                complete_interactive_transition(
                    set.clone(),
                    entry.clone(),
                    Some(bob.clone()),
                    oauth_expiry(&bob),
                    generation,
                    0,
                )
                .is_ok()
            );
            assert!(entry.state.lock().pending_sign_in);
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(entry.state.lock().persist_debt);
            assert_eq!(driver.new_sign_in_requests.swap(0, Ordering::SeqCst), 2);
            if let Some(marker) = peer_sign_in {
                let mut peer = pair("newer-peer", 6);
                peer.credentials.fields.insert(
                    "oauth_sign_in_generation".into(),
                    SecretValue::Bytes(SecretBytes(marker.to_string().into_bytes())),
                );
                *driver.store.lock() = Some(peer);
            }
            let durable = driver.store.lock().as_ref().unwrap().clone();
            driver.expectations.lock().clear();
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(&entry, &bob, generation, 0, RefreshIntent::Required)
                .await;
            assert!(!entry.state.lock().pending_sign_in);
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
            assert_eq!(*driver.refresh_inputs.lock(), vec![bob.clone()]);
            assert_eq!(driver.new_sign_in_requests.load(Ordering::SeqCst), 1);
            if peer_sign_in.is_some() {
                let WakeOutcome::Adopted(adopted) = outcome else {
                    panic!("a conditional write conflict returns the peer for adoption");
                };
                assert_eq!(adopted.generation, durable.generation);
                assert_eq!(adopted.credentials, durable.credentials);
                assert_eq!(driver.store.lock().as_ref().unwrap().generation, 6);
                assert_eq!(
                    driver.store.lock().as_ref().unwrap().credentials,
                    durable.credentials
                );
            } else {
                assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
                assert_eq!(entry.state.lock().sign_in_generation, Some(2));
                assert_eq!(driver.store.lock().as_ref().unwrap().generation, 2);
                assert_eq!(driver.store.lock().as_ref().unwrap().credentials, bob);
            }
            assert_eq!(entry.state.lock().credentials, bob);
            entry.cancel.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_sign_in_with_identical_credentials_advances_its_marker() {
        let driver = Arc::new(PairDriver::default());
        let (set, entry) = register(driver.clone(), pair("alice", 0).credentials).await;
        let mut credentials = entry.state.lock().credentials.clone().into_bundle();
        credentials.fields.insert(
            "oauth_sign_in_generation".into(),
            SecretValue::Bytes(SecretBytes(b"1".to_vec())),
        );
        driver.store.lock().as_mut().unwrap().credentials = credentials.clone();
        driver.expectations.lock().clear();
        let generation = entry.state.lock().cred_gen;
        assert!(
            complete_interactive_transition(
                set,
                entry.clone(),
                Some(credentials.clone()),
                oauth_expiry(&credentials),
                generation,
                0,
            )
            .is_ok()
        );
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
        assert_eq!(entry.state.lock().sign_in_generation, Some(2));
        entry.cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_reconcile_skips_only_an_identical_complete_pair() {
        for changed_field in [None, Some("access"), Some("expiry")] {
            let driver = Arc::new(PairDriver::default());
            driver.require_lock.store(true, Ordering::SeqCst);
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let id = entry.state.lock().connection.id.clone();
            let offered = pair("signed-in", 0).credentials;
            let mut flow_written = StoredCredentials {
                credentials: offered.clone(),
                generation: 8,
            };
            flow_written.credentials.fields.insert(
                "oauth_sign_in_generation".into(),
                SecretValue::Bytes(SecretBytes(b"8".to_vec())),
            );
            // A provider may reuse the refresh token while issuing new access.
            if let Some(SecretValue::OAuthToken {
                token, expires_at, ..
            }) = flow_written.credentials.fields.get_mut("oauth")
            {
                match changed_field {
                    Some("access") => *token = SecretBytes(b"flow-access".to_vec()),
                    Some("expiry") => *expires_at = None,
                    None => {}
                    _ => unreachable!(),
                }
            }
            *driver.store.lock() = Some(flow_written.clone());
            driver.expectations.lock().clear();
            entry.state.lock().persist_debt = true;
            let generation = entry.state.lock().cred_gen;
            let result = complete_interactive_transition(
                set.clone(),
                entry.clone(),
                Some(offered.clone()),
                oauth_expiry(&offered),
                generation,
                0,
            );
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            assert!(driver.expectations.lock().is_empty());
            assert_eq!(driver.store.lock().as_ref().unwrap().generation, 8);
            assert_eq!(
                driver.store.lock().as_ref().unwrap().credentials,
                flow_written.credentials
            );
            assert_eq!(entry.state.lock().credentials, offered);
            if changed_field.is_none() {
                assert!(result.is_ok());
                assert_eq!(entry.state.lock().stored, StoredLineage::Held(8));
                assert_eq!(entry.state.lock().sign_in_generation, Some(8));
                assert!(!entry.state.lock().interactive_superseded);
                assert_eq!(set.credentials(&id), Some(offered.clone()));
            } else {
                let failure = result.expect_err("the peer supersedes this sign-in");
                assert_eq!(failure.error.code(), ErrorCode::AuthCancelled);
                // A different complete pair can be a peer's newer successor.
                // Preserve it without lending its sign-in marker to our token.
                assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
                assert_eq!(entry.state.lock().sign_in_generation, None);
                assert!(entry.state.lock().interactive_superseded);
                assert!(matches!(
                    entry.state.lock().connection.auth_state,
                    ConnectionAuthState::AwaitingAuth { .. }
                ));
                assert_eq!(set.credentials(&id), None);
            }
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            entry.cancel.cancel();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_stored_obtain_purges_without_reacquiring_the_host_lock() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let initial = pair("initial", 0).credentials;
        let (set, entry) = register(driver.clone(), initial.clone()).await;
        *driver.obtain_error.lock() = Some(Error::new(ErrorCode::AuthRequired, "grant rejected"));
        // TestLock rejects a nested acquisition immediately instead of hanging.
        let result = set
            .obtain_under_lock(&entry, &initial, Lineage::Stored, false, None)
            .await;
        assert!(matches!(result, Err(error) if error.code() == ErrorCode::AuthRequired));
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
        assert!(driver.store.lock().is_none());
        assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
        assert!(!entry.state.lock().credentials.fields.contains_key("oauth"));
        assert!(!driver.lock_held.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_removal_retires_and_announces_before_secret_cleanup_is_polled() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let id = entry.state.lock().connection.id.clone();
        let mut updates = set.subscribe();

        let cleanup = set.remove_connection_deferred(&id).unwrap();
        assert!(set.connection(&id).is_none());
        assert!(entry.cancel.is_cancelled());
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 0);
        assert!(driver.store.lock().is_some());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), updates.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            ConnectionChange::Removed { id: id.clone() }
        );
        assert!(matches!(
            set.remove_connection_deferred(&id),
            Err(error) if error.code() == ErrorCode::NotFound
        ));

        cleanup.await;
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
        assert!(driver.store.lock().is_none());
        assert!(entry.durable_secret_deleted.load(Ordering::SeqCst));
        assert!(!driver.lock_held.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn deferred_removal_purges_the_secret_after_its_caller_is_dropped() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        let id = entry.state.lock().connection.id.clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.delete_gate.lock() = Some(gate.clone());
        let cleanup = set.remove_connection_deferred(&id).unwrap();
        let caller = tokio::spawn(cleanup);
        tokio::time::timeout(Duration::from_secs(5), async {
            while driver.delete_calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(set.connection(&id).is_none());
        assert!(driver.store.lock().is_some());

        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(driver.lock_held.load(Ordering::SeqCst));
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !entry.durable_secret_deleted.load(Ordering::SeqCst)
                || driver.lock_held.load(Ordering::SeqCst)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
        assert!(driver.store.lock().is_none());
    }

    #[test]
    fn deferred_removal_purges_after_the_callers_runtime_shuts_down() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) =
            runtime.block_on(register(driver.clone(), pair("initial", 0).credentials));
        let id = entry.state.lock().connection.id.clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.delete_gate.lock() = Some(gate.clone());
        let cleanup = set.remove_connection_deferred(&id).unwrap();
        runtime.block_on(async {
            let caller = tokio::spawn(cleanup);
            tokio::time::timeout(Duration::from_secs(5), async {
                while driver.delete_calls.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
        });
        drop(runtime);
        assert!(set.connection(&id).is_none());
        assert!(driver.store.lock().is_some());
        assert!(driver.lock_held.load(Ordering::SeqCst));
        gate.notify_one();
        let started = Instant::now();
        while !entry.durable_secret_deleted.load(Ordering::SeqCst)
            || driver.lock_held.load(Ordering::SeqCst)
        {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "purge must finish after the caller runtime shuts down"
            );
            std::thread::yield_now();
        }
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
        assert!(driver.store.lock().is_none());
        assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
    }

    #[test]
    fn deferred_removal_without_a_runtime_purges_even_if_the_caller_is_dropped() {
        for drop_caller in [false, true] {
            let driver = Arc::new(PairDriver::default());
            driver.require_lock.store(true, Ordering::SeqCst);
            // Registration arms a refresh task; retirement and cleanup run
            // after this setup runtime has been dropped.
            let (set, entry) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(register(driver.clone(), pair("initial", 0).credentials));
            assert!(tokio::runtime::Handle::try_current().is_err());
            let id = entry.state.lock().connection.id.clone();
            let gate = Arc::new(tokio::sync::Notify::new());
            *driver.delete_gate.lock() = Some(gate.clone());
            let mut updates = set.subscribe();
            let mut cleanup = Box::pin(set.remove_connection_deferred(&id).unwrap());
            assert!(set.connection(&id).is_none());
            assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                futures::executor::block_on(updates.next())
                    .unwrap()
                    .unwrap(),
                ConnectionChange::Removed { id }
            );
            futures::executor::block_on(async {
                assert!(futures::poll!(&mut cleanup).is_pending());
            });
            let started = Instant::now();
            while driver.delete_calls.load(Ordering::SeqCst) == 0 {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "purge must start"
                );
                std::thread::yield_now();
            }
            assert!(driver.store.lock().is_some());
            assert!(driver.lock_held.load(Ordering::SeqCst));
            if drop_caller {
                drop(cleanup);
                gate.notify_one();
            } else {
                gate.notify_one();
                futures::executor::block_on(cleanup);
            }
            let started = Instant::now();
            while !entry.durable_secret_deleted.load(Ordering::SeqCst)
                || driver.lock_held.load(Ordering::SeqCst)
            {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "purge must finish without a caller runtime"
                );
                std::thread::yield_now();
            }
            assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
            assert!(driver.store.lock().is_none());
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_deletes_hold_the_host_lock_and_mark_the_stored_lineage_lost() {
        for remove in [false, true] {
            let driver = Arc::new(PairDriver::default());
            driver.require_lock.store(true, Ordering::SeqCst);
            let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
            let id = entry.state.lock().connection.id.clone();
            assert!(matches!(entry.state.lock().stored, StoredLineage::Held(_)));
            if remove {
                set.remove_connection(&id).await.unwrap();
            } else {
                set.purge_persisted_credentials(&id).await.unwrap();
            }
            assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
            assert!(driver.store.lock().is_none());
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
            assert!(entry.durable_secret_deleted.load(Ordering::SeqCst));
            assert!(!driver.lock_held.load(Ordering::SeqCst));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_delete_preserves_the_stored_lineage() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        *driver.delete_error.lock() = Some(Error::new(
            ErrorCode::CredentialUnavailable,
            "delete failed",
        ));
        let id = entry.state.lock().connection.id.clone();
        let result = set.purge_persisted_credentials(&id).await;
        assert!(matches!(result, Err(error) if error.code() == ErrorCode::CredentialUnavailable));
        assert!(driver.store.lock().is_some());
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
        assert!(!entry.durable_secret_deleted.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn record_refreshed_fallback_locks_its_conditional_write() {
        let driver = Arc::new(PairDriver::default());
        driver.require_lock.store(true, Ordering::SeqCst);
        let (set, entry) = register(driver.clone(), pair("initial", 0).credentials).await;
        driver.expectations.lock().clear();
        let successor = pair("successor", 0).credentials;
        let generation = entry.state.lock().cred_gen;
        set.record_refreshed(
            &entry,
            Refreshed {
                expires_at: oauth_expiry(&successor),
                credentials: successor.clone(),
            },
            generation,
            0,
            false,
        )
        .await;
        assert_eq!(*driver.expectations.lock(), vec![Expect::Generation(1)]);
        assert_eq!(driver.store.lock().as_ref().unwrap().credentials, successor);
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(2));
        assert!(!driver.lock_held.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn current_thread_rejected_obtain_and_explicit_delete_hold_the_host_lock() {
        for remove in [false, true] {
            let driver = Arc::new(PairDriver::default());
            driver.require_lock.store(true, Ordering::SeqCst);
            let initial = pair("initial", 0).credentials;
            let (set, entry) = register(driver.clone(), initial.clone()).await;
            if remove {
                let id = entry.state.lock().connection.id.clone();
                set.remove_connection(&id).await.unwrap();
            } else {
                *driver.obtain_error.lock() =
                    Some(Error::new(ErrorCode::AuthRequired, "grant rejected"));
                let result = set
                    .obtain_under_lock(&entry, &initial, Lineage::Stored, false, None)
                    .await;
                assert!(matches!(result, Err(error) if error.code() == ErrorCode::AuthRequired));
            }
            assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 1);
            assert!(driver.store.lock().is_none());
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
            assert!(!driver.lock_held.load(Ordering::SeqCst));
        }
    }

    /// Records whether the host lock ran on a marked runtime thread.
    struct MarkerProbeLock(std::sync::Mutex<Option<bool>>);

    impl CrossProcessRefreshLock for MarkerProbeLock {
        fn with_lock(
            &self,
            _: &str,
            _: &ConnectionId,
            _: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            *self.0.lock().unwrap() = Some(crate::runtime_thread::is_runtime_thread());
            run().map(|()| RefreshLockOutcome::Ran)
        }
    }

    #[tokio::test]
    async fn the_store_lock_thread_and_the_auth_commit_runtime_are_marked() {
        let lock = Arc::new(MarkerProbeLock(std::sync::Mutex::new(None)));
        let outcome = with_async_refresh_lock(
            lock.clone(),
            "test".into(),
            ConnectionId("marked".into()),
            Duration::ZERO,
            || async { Ok(()) },
        )
        .await
        .unwrap();
        assert_eq!(outcome, LockedRefresh::Ran(()));
        assert_eq!(*lock.0.lock().unwrap(), Some(true));
        let on_commit = auth_commit_runtime()
            .spawn(async { crate::runtime_thread::is_runtime_thread() })
            .await
            .unwrap();
        assert!(on_commit);
        assert!(!crate::runtime_thread::is_runtime_thread());
    }

    #[tokio::test]
    async fn cancelling_a_current_thread_transaction_releases_the_host_lock() {
        let held = Arc::new(AtomicBool::new(false));
        let lock = Arc::new(TestLock(held.clone()));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(with_async_refresh_lock(
            lock.clone(),
            "test".into(),
            ConnectionId("cancelled".into()),
            Duration::ZERO,
            || async {
                let _ = started_tx.send(());
                std::future::pending::<Result<()>>().await
            },
        ));
        started_rx.await.unwrap();
        assert!(held.load(Ordering::SeqCst));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(5), async {
            while held.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled store transaction released its lock");
        assert_eq!(
            with_async_refresh_lock(
                lock,
                "test".into(),
                ConnectionId("cancelled".into()),
                Duration::ZERO,
                || async { Ok(()) },
            )
            .await
            .unwrap(),
            LockedRefresh::Ran(())
        );
        assert!(!held.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn skipped_zero_window_never_falls_back_to_unlocked_mutation() {
        let driver = Arc::new(PairDriver::default());
        let lock = Arc::new(SkippingLock {
            held: driver.lock_held.clone(),
            windows: Mutex::new(Vec::new()),
            skip_zero: true,
        });
        let (set, entry) =
            register_with_lock(driver.clone(), pair("initial", 0).credentials, lock).await;
        assert!(driver.obtain_inputs.lock().is_empty());
        assert!(driver.expectations.lock().is_empty());
        let id = entry.state.lock().connection.id.clone();
        let result = set.purge_persisted_credentials(&id).await;
        assert!(matches!(result, Err(error) if error.code() == ErrorCode::CredentialUnavailable));
        assert_eq!(driver.delete_calls.load(Ordering::SeqCst), 0);
    }

    mod timer_tests {
        use super::*;

        async fn wait_until(mut ready: impl FnMut() -> bool) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !ready() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("refresh timer made progress");
        }

        async fn setup(
            driver: Arc<PairDriver>,
        ) -> (Arc<ConnectionSet<PairDriver>>, Arc<ConnEntry<PairDriver>>) {
            let lock = Arc::new(TestLock(driver.lock_held.clone()));
            register_with_config(
                driver,
                pair("initial", 0).credentials,
                lock,
                ConnectionSetConfig {
                    refresh_skew: Duration::ZERO,
                    min_refresh_delay: Duration::from_millis(3),
                    max_auth_attempts: 1,
                    ..ConnectionSetConfig::default()
                },
            )
            .await
        }

        fn arm(set: &Arc<ConnectionSet<PairDriver>>, entry: &Arc<ConnEntry<PairDriver>>) {
            set.spawn_refresh(entry, Some(SystemTime::now()));
        }

        fn expire(entry: &ConnEntry<PairDriver>) {
            let mut state = entry.state.lock();
            let ConnectionAuthState::Authenticated { expires_at, .. } =
                &mut state.connection.auth_state
            else {
                panic!("expected an authenticated connection");
            };
            *expires_at = Some(SystemTime::now() - Duration::from_secs(1));
        }

        fn snapshot(
            entry: &ConnEntry<PairDriver>,
        ) -> (
            ConnectionAuthState,
            u32,
            Vec<AuthAttempt>,
            Option<SystemTime>,
        ) {
            let state = entry.state.lock();
            (
                state.connection.auth_state.clone(),
                state.attempts,
                state.history.clone(),
                state.connection.last_probed,
            )
        }

        async fn more_wakes(set: &ConnectionSet<PairDriver>, entry: &ConnEntry<PairDriver>) {
            let id = entry.state.lock().connection.id.clone();
            let count = u64::from(set.config.max_auth_attempts) + 3;
            let reads = entry.driver.load_calls.load(Ordering::SeqCst) + count as usize;
            let attempts = set.refresh_gen(&id) + count;
            // Observations read without completing a grant; lock failures
            // complete an attempt without reaching the store.
            wait_until(|| {
                entry.driver.load_calls.load(Ordering::SeqCst) >= reads
                    || set.refresh_gen(&id) >= attempts
            })
            .await;
        }

        fn fail(driver: &PairDriver, class: AuthErrorClass) {
            *driver.refresh_error.lock() =
                Some((Error::new(ErrorCode::Internal, "refresh failed"), class));
        }

        #[tokio::test]
        async fn failed_initial_warm_continuation_observes_and_adopts_a_peer_sign_in() {
            let driver = Arc::new(PairDriver::default());
            *driver.store.lock() = Some(pair("initial", 1));
            *driver.obtain_error.lock() =
                Some(Error::new(ErrorCode::Transient, "temporary obtain failure"));
            let lock = Arc::new(TestLock(driver.lock_held.clone()));
            let (set, entry) = register_with_config(
                driver.clone(),
                SecretBundle::default(),
                lock,
                ConnectionSetConfig {
                    refresh_skew: Duration::ZERO,
                    min_refresh_delay: Duration::from_millis(3),
                    ..ConnectionSetConfig::default()
                },
            )
            .await;
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ));
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
            assert!(entry.refresh_task.lock().is_some());
            let parked = snapshot(&entry);
            let reads = driver.load_calls.load(Ordering::SeqCst);
            wait_until(|| driver.load_calls.load(Ordering::SeqCst) > reads).await;
            assert_eq!(snapshot(&entry), parked);
            assert_eq!(driver.obtain_inputs.lock().len(), 1);
            assert!(driver.refresh_inputs.lock().is_empty());

            let peer = pair("peer-sign-in", 2);
            *driver.store.lock() = Some(peer.clone());
            wait_until(|| entry.state.lock().stored == StoredLineage::Held(2)).await;
            assert_adopted(&entry, &peer);
            assert_eq!(entry.state.lock().attempts, 0);
            assert_eq!(driver.obtain_inputs.lock().len(), 1);
            assert!(driver.refresh_inputs.lock().is_empty());
            assert!(set.is_registered(&entry.state.lock().connection.id));
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn purge_keeps_a_cached_refresh_token_from_recreating_the_deleted_pair() {
            let driver = Arc::new(PairDriver::default());
            driver
                .refresh_uses_cached_token
                .store(true, Ordering::SeqCst);
            let (set, entry) = setup(driver.clone()).await;
            let id = entry.state.lock().connection.id.clone();
            set.purge_persisted_credentials(&id).await.unwrap();
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
            assert!(!entry.state.lock().credentials.fields.contains_key("oauth"));
            // Model the real drivers' cached-token fallback even after the set
            // has removed OAuth credentials from its own bundle.
            let cached = driver
                .refresh(&SecretBundle::default(), None, 0)
                .await
                .unwrap();
            assert_eq!(Some(cached.credentials), *driver.live.lock());
            driver.refresh_inputs.lock().clear();
            driver.expectations.lock().clear();

            expire(&entry);
            arm(&set, &entry);
            more_wakes(&set, &entry).await;
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::RefreshTokenExpired,
                    ..
                }
            ));
            assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
            assert!(driver.store.lock().is_none());
            assert!(driver.refresh_inputs.lock().is_empty());
            assert!(driver.expectations.lock().is_empty());
            let peer = pair("new-sign-in", 9);
            *driver.store.lock() = Some(peer.clone());
            wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
            assert_adopted(&entry, &peer);
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn empty_store_serves_then_parks_once_and_adopts_in_both_peer_orderings() {
            for peer_before_expiry in [true, false] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = setup(driver.clone()).await;
                let mut updates = set.subscribe();
                let serving = snapshot(&entry);
                *driver.store.lock() = None;
                arm(&set, &entry);
                wait_until(|| entry.state.lock().stored == StoredLineage::Lost).await;
                assert_eq!(snapshot(&entry), serving);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert!(futures::FutureExt::now_or_never(updates.next()).is_none());

                let peer = pair("peer-sign-in", 17);
                if peer_before_expiry {
                    *driver.store.lock() = Some(peer.clone());
                    expire(&entry);
                    arm(&set, &entry);
                } else {
                    expire(&entry);
                    arm(&set, &entry);
                    wait_until(|| {
                        matches!(
                            entry.state.lock().connection.auth_state,
                            ConnectionAuthState::AwaitingAuth { .. }
                        )
                    })
                    .await;
                    let parked = snapshot(&entry);
                    assert!(matches!(
                        parked.0,
                        ConnectionAuthState::AwaitingAuth {
                            reason: AuthReason::RefreshTokenExpired,
                            last_attempt: None,
                        }
                    ));
                    assert_eq!(parked.1, 0);
                    assert!(parked.2.is_empty());
                    assert!(matches!(
                        updates.next().await,
                        Some(Ok(ConnectionChange::Updated(_)))
                    ));
                    more_wakes(&set, &entry).await;
                    assert_eq!(snapshot(&entry), parked);
                    assert!(futures::FutureExt::now_or_never(updates.next()).is_none());

                    *driver.load_error.lock() = Some(Error::new(
                        ErrorCode::CredentialUnavailable,
                        "store unavailable",
                    ));
                    more_wakes(&set, &entry).await;
                    assert_eq!(snapshot(&entry), parked);
                    assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
                    *driver.load_error.lock() = None;
                    *driver.store.lock() = Some(peer.clone());
                }
                wait_until(|| entry.state.lock().stored == StoredLineage::Held(17)).await;
                assert_adopted(&entry, &peer);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert!(matches!(
                    updates.next().await,
                    Some(Ok(ConnectionChange::Updated(_)))
                ));
                assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
                entry.cancel.cancel();
            }
        }

        #[tokio::test]
        async fn gone_without_expiry_and_read_failures_keep_serving_at_the_floor() {
            for read_failed in [false, true] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = setup(driver.clone()).await;
                if read_failed {
                    expire(&entry);
                    *driver.load_error.lock() = Some(Error::new(
                        ErrorCode::CredentialUnavailable,
                        "store unavailable",
                    ));
                } else {
                    let mut state = entry.state.lock();
                    if let ConnectionAuthState::Authenticated { expires_at, .. } =
                        &mut state.connection.auth_state
                    {
                        *expires_at = None;
                    }
                    *driver.store.lock() = None;
                }
                let serving = snapshot(&entry);
                arm(&set, &entry);
                more_wakes(&set, &entry).await;
                assert_eq!(snapshot(&entry), serving);
                assert!(driver.refresh_inputs.lock().is_empty());
                let peer = pair("peer", 9);
                *driver.load_error.lock() = None;
                *driver.store.lock() = Some(peer.clone());
                wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
                assert_adopted(&entry, &peer);
                entry.cancel.cancel();
            }
        }

        #[tokio::test]
        async fn durable_failures_park_once_then_only_read_even_during_401_recovery() {
            for class in [
                AuthErrorClass::RecoverableCredential,
                AuthErrorClass::Revoked,
                AuthErrorClass::NeedsInteractive,
                AuthErrorClass::PermissionDenied,
            ] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = setup(driver.clone()).await;
                fail(&driver, class);
                expire(&entry);
                arm(&set, &entry);
                wait_until(|| entry.state.lock().attempts == 1).await;
                let parked = snapshot(&entry);
                assert!(matches!(parked.0, ConnectionAuthState::AwaitingAuth { .. }));
                assert_eq!(parked.2.len(), 1);
                more_wakes(&set, &entry).await;
                assert_eq!(snapshot(&entry), parked);
                let id = entry.state.lock().connection.id.clone();
                for _ in 0..set.config.max_auth_attempts + 3 {
                    let result: Result<()> = set
                        .with_recovery(&id, || async {
                            Err(Error::new(ErrorCode::AuthExpired, "401"))
                        })
                        .await;
                    assert_eq!(result.unwrap_err().code(), ErrorCode::AuthExpired);
                }
                assert_eq!(snapshot(&entry), parked);
                assert_eq!(driver.refresh_inputs.lock().len(), 1);
                assert!(!entry.refresh_task.lock().as_ref().unwrap().is_finished());
                let peer = pair("peer", 9);
                *driver.store.lock() = Some(peer.clone());
                wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
                assert_adopted(&entry, &peer);
                assert_eq!(driver.refresh_inputs.lock().len(), 1);
                entry.cancel.cancel();
            }
        }

        #[tokio::test]
        async fn a_never_stored_key_without_expiry_observes_only_while_parked() {
            let driver = Arc::new(PairDriver::default());
            driver.not_persistable.store(true, Ordering::SeqCst);
            let (set, entry) = setup(driver.clone()).await;
            assert_eq!(entry.state.lock().stored, StoredLineage::Never);
            for state in [
                ConnectionAuthState::Anonymous,
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: SystemTime::now(),
                    expires_at: None,
                },
            ] {
                entry.state.lock().connection.auth_state = state;
                set.spawn_refresh(&entry, None);
                assert!(entry.refresh_task.lock().is_none());
            }
            // A timer already armed before an anonymous transition also exits.
            entry.state.lock().connection.auth_state = ConnectionAuthState::Anonymous;
            let reads = driver.load_calls.load(Ordering::SeqCst);
            arm(&set, &entry);
            wait_until(|| entry.refresh_task.lock().as_ref().unwrap().is_finished()).await;
            assert_eq!(driver.load_calls.load(Ordering::SeqCst), reads);
            set.park_awaiting(&entry, AuthReason::NeverAuthenticated);
            set.spawn_refresh(&entry, None);
            let parked = snapshot(&entry);
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            assert!(driver.refresh_inputs.lock().is_empty());
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn never_persisted_timer_preserves_every_failure_class() {
            for class in [
                AuthErrorClass::RecoverableCredential,
                AuthErrorClass::Revoked,
                AuthErrorClass::NeedsInteractive,
                AuthErrorClass::PermissionDenied,
                AuthErrorClass::NotAuth,
            ] {
                let driver = Arc::new(PairDriver::default());
                driver.not_persistable.store(true, Ordering::SeqCst);
                let (set, entry) = setup(driver.clone()).await;
                assert_eq!(entry.state.lock().stored, StoredLineage::Never);
                fail(&driver, class);
                arm(&set, &entry);
                if class == AuthErrorClass::NotAuth {
                    wait_until(|| driver.refresh_inputs.lock().len() >= 3).await;
                    assert!(matches!(
                        entry.state.lock().connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    ));
                    assert_eq!(entry.state.lock().attempts, 0);
                    assert!(entry.state.lock().history.is_empty());
                } else {
                    wait_until(|| entry.state.lock().attempts == 1).await;
                    assert_eq!(driver.refresh_inputs.lock().len(), 1);
                    assert_eq!(entry.state.lock().attempts, 1);
                    let reason = match class {
                        AuthErrorClass::Revoked => AuthReason::RefreshTokenRevoked,
                        AuthErrorClass::PermissionDenied => AuthReason::BackendUnreachable,
                        _ => AuthReason::RefreshTokenExpired,
                    };
                    assert!(matches!(entry.state.lock().connection.auth_state,
                        ConnectionAuthState::AwaitingAuth { reason: ref actual, .. } if *actual == reason));
                    let parked = snapshot(&entry);
                    more_wakes(&set, &entry).await;
                    assert_eq!(snapshot(&entry), parked);
                    assert_eq!(driver.refresh_inputs.lock().len(), 1);
                    assert!(!entry.refresh_task.lock().as_ref().unwrap().is_finished());
                }
                entry.cancel.cancel();
            }
        }

        #[tokio::test]
        async fn recovery_adopts_a_peers_pair_without_granting_the_dead_token() {
            for parked in [false, true] {
                let driver = Arc::new(PairDriver::default());
                let (set, entry) = setup(driver.clone()).await;
                if parked {
                    set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
                }
                let peer = pair("peer", 9);
                *driver.store.lock() = Some(peer.clone());
                let id = entry.state.lock().connection.id.clone();
                let calls = AtomicUsize::new(0);
                let result = set
                    .with_recovery(&id, || async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if driver.live.lock().as_ref() == Some(&peer.credentials) {
                            Ok("served peer access token")
                        } else {
                            Err(Error::new(ErrorCode::AuthExpired, "401"))
                        }
                    })
                    .await;
                assert_eq!(result.unwrap(), "served peer access token");
                assert_eq!(calls.load(Ordering::SeqCst), 2);
                assert_adopted(&entry, &peer);
                assert!(driver.refresh_inputs.lock().is_empty());
                entry.cancel.cancel();
            }
        }

        #[tokio::test]
        async fn recovery_of_gone_lineage_parks_only_expired_access_and_arms_a_timer() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            let id = entry.state.lock().connection.id.clone();
            let denied = || async { Err::<(), _>(Error::new(ErrorCode::AuthExpired, "401")) };
            *driver.store.lock() = None;
            let serving = snapshot(&entry);
            assert!(set.with_recovery(&id, denied).await.is_err());
            assert_eq!(snapshot(&entry), serving);
            entry.refresh_task.lock().take().unwrap().abort();
            expire(&entry);
            assert!(set.with_recovery(&id, denied).await.is_err());
            let parked = snapshot(&entry);
            assert!(matches!(
                parked.0,
                ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::RefreshTokenExpired,
                    last_attempt: None,
                }
            ));
            for _ in 0..set.config.max_auth_attempts + 3 {
                assert!(set.with_recovery(&id, denied).await.is_err());
            }
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            assert_eq!(parked.1, 0);
            assert!(driver.refresh_inputs.lock().is_empty());
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn recovery_failure_rearms_parked_stable_keys_with_or_without_a_lineage() {
            for never in [false, true] {
                for class in [
                    AuthErrorClass::RecoverableCredential,
                    AuthErrorClass::Revoked,
                    AuthErrorClass::NeedsInteractive,
                    AuthErrorClass::PermissionDenied,
                    AuthErrorClass::NotAuth,
                ] {
                    let driver = Arc::new(PairDriver::default());
                    driver.not_persistable.store(never, Ordering::SeqCst);
                    let (set, entry) = setup(driver.clone()).await;
                    entry.refresh_task.lock().take().unwrap().abort();
                    fail(&driver, class);
                    let id = entry.state.lock().connection.id.clone();
                    let result: Result<()> = set
                        .with_recovery(&id, || async {
                            Err(Error::new(ErrorCode::AuthExpired, "401"))
                        })
                        .await;
                    assert_eq!(result.unwrap_err().code(), ErrorCode::AuthExpired);
                    let parks = class != AuthErrorClass::NotAuth
                        && (!never || class != AuthErrorClass::PermissionDenied);
                    assert_eq!(entry.state.lock().attempts, u32::from(parks));
                    assert_eq!(
                        matches!(
                            entry.state.lock().connection.auth_state,
                            ConnectionAuthState::AwaitingAuth { .. }
                        ),
                        parks
                    );
                    if parks {
                        let parked = snapshot(&entry);
                        more_wakes(&set, &entry).await;
                        assert_eq!(snapshot(&entry), parked);
                    } else {
                        assert!(entry.refresh_task.lock().is_none());
                    }
                    assert_eq!(driver.refresh_inputs.lock().len(), 1);
                    entry.cancel.cancel();
                }
            }
        }

        #[tokio::test]
        async fn parked_debt_reads_without_replaying_the_predecessor() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            let successor = pair("unpersisted-successor", 2).credentials;
            {
                let mut state = entry.state.lock();
                state.credentials = HeldCredentials(successor.clone());
                state.persist_debt = true;
            }
            set.park_awaiting(&entry, AuthReason::RefreshTokenRevoked);
            let parked = snapshot(&entry);
            arm(&set, &entry);
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            assert_eq!(entry.state.lock().credentials, successor);
            assert!(entry.state.lock().persist_debt);
            assert!(driver.refresh_inputs.lock().is_empty());
            let peer = pair("peer", 9);
            *driver.store.lock() = Some(peer.clone());
            wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
            assert_adopted(&entry, &peer);
            entry.cancel.cancel();
        }

        struct RejectableLock {
            held: Arc<AtomicBool>,
            reject: AtomicBool,
        }

        impl CrossProcessRefreshLock for RejectableLock {
            fn with_lock(
                &self,
                kind: &str,
                stable: &ConnectionId,
                window: Duration,
                run: &mut dyn FnMut() -> Result<()>,
            ) -> Result<RefreshLockOutcome> {
                if self.reject.load(Ordering::SeqCst) {
                    return Err(Error::new(
                        ErrorCode::CredentialUnavailable,
                        "lock unavailable",
                    ));
                }
                TestLock(self.held.clone()).with_lock(kind, stable, window, run)
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn parked_lock_failures_do_not_count_and_removal_stops_the_timer() {
            let driver = Arc::new(PairDriver::default());
            let lock = Arc::new(RejectableLock {
                held: driver.lock_held.clone(),
                reject: AtomicBool::new(false),
            });
            let (set, entry) = register_with_config(
                driver.clone(),
                pair("initial", 0).credentials,
                lock.clone(),
                ConnectionSetConfig {
                    refresh_skew: Duration::ZERO,
                    min_refresh_delay: Duration::from_millis(3),
                    max_auth_attempts: 1,
                    ..ConnectionSetConfig::default()
                },
            )
            .await;
            driver.require_lock.store(true, Ordering::SeqCst);
            set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
            let parked = snapshot(&entry);
            lock.reject.store(true, Ordering::SeqCst);
            arm(&set, &entry);
            more_wakes(&set, &entry).await;
            let id = entry.state.lock().connection.id.clone();
            let result: Result<()> = set
                .with_recovery(&id, || async {
                    Err(Error::new(ErrorCode::AuthExpired, "401"))
                })
                .await;
            assert!(result.is_err());
            assert_eq!(snapshot(&entry), parked);
            lock.reject.store(false, Ordering::SeqCst);
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            assert!(driver.refresh_inputs.lock().is_empty());
            let mut updates = set.subscribe();
            set.unregister_connection(&id).await.unwrap();
            assert!(entry.cancel.is_cancelled());
            assert!(entry.refresh_task.lock().is_none());
            assert!(matches!(
                updates.next().await,
                Some(Ok(ConnectionChange::Removed { .. }))
            ));
            assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
        }

        fn refresh_only_pair(name: &str, generation: u64) -> StoredCredentials {
            let mut stored = pair(name, generation);
            if let Some(SecretValue::OAuthToken {
                token, expires_at, ..
            }) = stored.credentials.fields.get_mut("oauth")
            {
                *token = SecretBytes(Vec::new());
                *expires_at = None;
            }
            stored
        }

        #[tokio::test]
        async fn parked_refresh_only_pair_is_granted_before_authentication() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
            let parked = snapshot(&entry);
            let old_credentials = entry.state.lock().credentials.clone();
            let peer = refresh_only_pair("refresh-only", 9);
            *driver.store.lock() = Some(peer.clone());
            let successor = refresh_only_pair("session-successor", 10).credentials;
            *driver.minted.lock() = Some(successor.clone());
            driver.refresh_installs_live.store(true, Ordering::SeqCst);
            *driver.activation_error.lock() = Some(Error::new(
                ErrorCode::Internal,
                "no staged, verified session",
            ));
            let gate = Arc::new(tokio::sync::Notify::new());
            *driver.refresh_gate.lock() = Some(gate.clone());
            let hooks = driver.hooks.load(Ordering::SeqCst);
            let mut updates = set.subscribe();
            arm(&set, &entry);
            wait_until(|| {
                !driver.refresh_inputs.lock().is_empty()
                    || matches!(
                        entry.state.lock().connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    )
            })
            .await;
            assert_eq!(
                snapshot(&entry),
                parked,
                "grant must finish before authentication"
            );
            assert_eq!(entry.state.lock().credentials, old_credentials);
            assert_eq!(*driver.refresh_inputs.lock(), vec![peer.credentials]);
            assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks);
            assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
            gate.notify_one();
            wait_until(|| {
                matches!(
                    entry.state.lock().connection.auth_state,
                    ConnectionAuthState::Authenticated { .. }
                )
            })
            .await;
            assert_eq!(entry.state.lock().credentials, successor);
            assert_eq!(driver.live.lock().as_ref(), Some(&successor));
            assert_eq!(driver.hooks.load(Ordering::SeqCst), hooks + 1);
            assert_eq!(entry.state.lock().attempts, 0);
            more_wakes(&set, &entry).await;
            assert_eq!(driver.refresh_inputs.lock().len(), 1);
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn observation_keeps_unexpired_access_and_imports_only_refresh_metadata() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            let serving = snapshot(&entry);
            let held = entry.state.lock().credentials.clone();
            let generation = entry.state.lock().cred_gen;
            entry.state.lock().sign_in_generation = Some(1);
            let mut peer = refresh_only_pair("next-refresh", 9);
            peer.credentials.fields.insert(
                "oauth_sign_in_generation".into(),
                SecretValue::Bytes(SecretBytes(b"1".to_vec())),
            );
            peer.credentials.fields.insert(
                "refresh_expires_at".into(),
                SecretValue::Bytes(SecretBytes(b"123000000000".to_vec())),
            );
            *driver.store.lock() = Some(peer.clone());
            let outcome = set
                .coalesced_refresh(&entry, &held, generation, 0, RefreshIntent::Observe)
                .await;
            assert!(matches!(
                outcome,
                WakeOutcome::KeepServing(KeepReason::Unchanged)
            ));
            let mut expected = held.clone().into_bundle();
            if let Some(SecretValue::OAuthToken { refresh, .. }) = expected.fields.get_mut("oauth")
            {
                *refresh = Some(SecretBytes(b"next-refresh-refresh".to_vec()));
            }
            expected.fields.insert(
                "refresh_expires_at".into(),
                peer.credentials.fields["refresh_expires_at"].clone(),
            );
            assert_eq!(entry.state.lock().credentials, expected);
            assert_eq!(entry.state.lock().cred_gen, generation);
            assert_eq!(snapshot(&entry), serving);
            assert_eq!(driver.live.lock().as_ref(), Some(&*held));
            assert!(driver.refresh_inputs.lock().is_empty());
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(9));
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn changed_refresh_only_pair_retries_transient_failure_while_parked() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
            let serving = snapshot(&entry);
            let previous = entry.state.lock().stored;
            let peer = refresh_only_pair("pending-peer", 9);
            *driver.store.lock() = Some(peer.clone());
            let successor = refresh_only_pair("granted-peer", 10).credentials;
            *driver.minted.lock() = Some(successor.clone());
            driver.refresh_installs_live.store(true, Ordering::SeqCst);
            *driver.refresh_error.lock() = Some((
                Error::new(ErrorCode::Transient, "temporary grant failure"),
                AuthErrorClass::NotAuth,
            ));
            let gate = Arc::new(tokio::sync::Notify::new());
            *driver.refresh_gate.lock() = Some(gate.clone());
            let id = entry.state.lock().connection.id.clone();
            let completed = set.refresh_gen(&id);
            arm(&set, &entry);
            wait_until(|| driver.refresh_inputs.lock().len() == 1).await;
            gate.notify_one();
            wait_until(|| set.refresh_gen(&id) > completed).await;
            assert_eq!(entry.state.lock().stored, previous);
            assert_eq!(snapshot(&entry), serving);
            *driver.refresh_error.lock() = None;
            wait_until(|| driver.refresh_inputs.lock().len() == 2).await;
            assert_eq!(entry.state.lock().stored, previous);
            assert_eq!(snapshot(&entry), serving);
            gate.notify_one();
            wait_until(|| {
                let state = entry.state.lock();
                state.credentials == successor
                    && matches!(
                        state.connection.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    )
            })
            .await;
            assert_eq!(*driver.refresh_inputs.lock(), vec![peer.credentials; 2]);
            assert_eq!(entry.state.lock().stored, StoredLineage::Held(10));
            assert_eq!(driver.live.lock().as_ref(), Some(&successor));
            assert!(!entry.state.lock().persist_debt);
            assert_eq!(entry.state.lock().attempts, 0);
            more_wakes(&set, &entry).await;
            assert_eq!(driver.refresh_inputs.lock().len(), 2);
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn changed_refresh_only_pair_does_not_replay_a_definitive_rejection() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            set.park_awaiting(&entry, AuthReason::RefreshTokenExpired);
            let parked = snapshot(&entry);
            *driver.store.lock() = Some(refresh_only_pair("rejected-peer", 9));
            fail(&driver, AuthErrorClass::Revoked);
            arm(&set, &entry);
            wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            assert_eq!(driver.refresh_inputs.lock().len(), 1);
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn durable_session_without_expiry_keeps_observing_after_refresh() {
            let driver = Arc::new(PairDriver::default());
            let initial = refresh_only_pair("initial-session", 0).credentials;
            let (set, entry) = register_with_config(
                driver.clone(),
                initial,
                Arc::new(TestLock(driver.lock_held.clone())),
                ConnectionSetConfig {
                    refresh_skew: Duration::ZERO,
                    min_refresh_delay: Duration::from_millis(3),
                    ..ConnectionSetConfig::default()
                },
            )
            .await;
            assert!(
                entry.refresh_task.lock().is_some(),
                "bring-up arms observation"
            );
            more_wakes(&set, &entry).await;
            assert!(
                driver.refresh_inputs.lock().is_empty(),
                "unchanged sessions only read"
            );
            let mut peer = refresh_only_pair("peer-session", 9);
            peer.credentials.fields.insert(
                "oauth_sign_in_generation".into(),
                SecretValue::Bytes(SecretBytes(b"1".to_vec())),
            );
            let successor = refresh_only_pair("peer-successor", 10).credentials;
            *driver.store.lock() = Some(peer.clone());
            *driver.minted.lock() = Some(successor.clone());
            driver.refresh_installs_live.store(true, Ordering::SeqCst);
            wait_until(|| entry.state.lock().stored == StoredLineage::Held(9)).await;
            assert_eq!(
                crate::oauth_binding::refresh_token_of(&entry.state.lock().credentials),
                crate::oauth_binding::refresh_token_of(&peer.credentials),
            );
            more_wakes(&set, &entry).await;
            assert_eq!(
                driver.refresh_inputs.lock().len(),
                0,
                "a rotation within the same sign-in does not refresh a working session"
            );
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ));
            // Reactive recovery still grants even though timer wakes only observe.
            let id = entry.state.lock().connection.id.clone();
            let calls = AtomicUsize::new(0);
            set.with_recovery(&id, || {
                let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        Err(Error::new(ErrorCode::AuthExpired, "401"))
                    } else {
                        Ok(())
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(driver.refresh_inputs.lock().len(), 1);
            assert_eq!(entry.state.lock().credentials, successor);
            assert_eq!(*driver.refresh_inputs.lock(), vec![peer.credentials]);
            *driver.store.lock() = None;
            wait_until(|| entry.state.lock().stored == StoredLineage::Lost).await;
            more_wakes(&set, &entry).await;
            assert_eq!(driver.refresh_inputs.lock().len(), 1);
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ));
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn missing_store_keeps_access_valid_inside_refresh_skew() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = register_with_config(
                driver.clone(),
                pair("initial", 0).credentials,
                Arc::new(TestLock(driver.lock_held.clone())),
                ConnectionSetConfig {
                    refresh_skew: Duration::from_secs(60),
                    min_refresh_delay: Duration::from_millis(3),
                    ..ConnectionSetConfig::default()
                },
            )
            .await;
            if let ConnectionAuthState::Authenticated { expires_at, .. } =
                &mut entry.state.lock().connection.auth_state
            {
                *expires_at = Some(SystemTime::now() + Duration::from_secs(30));
            }
            *driver.store.lock() = None;
            let serving = snapshot(&entry);
            arm(&set, &entry);
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), serving);
            assert!(driver.refresh_inputs.lock().is_empty());
            expire(&entry);
            wait_until(|| {
                matches!(
                    entry.state.lock().connection.auth_state,
                    ConnectionAuthState::AwaitingAuth { .. }
                )
            })
            .await;
            assert_eq!(entry.state.lock().attempts, 0);
            let parked = snapshot(&entry);
            more_wakes(&set, &entry).await;
            assert_eq!(snapshot(&entry), parked);
            entry.cancel.cancel();
        }

        #[tokio::test]
        async fn late_failure_cannot_park_a_newer_local_commit() {
            let driver = Arc::new(PairDriver::default());
            let (set, entry) = setup(driver.clone()).await;
            expire(&entry);
            let generation = entry.state.lock().cred_gen;
            let serving = snapshot(&entry);
            let error = Error::new(ErrorCode::AuthExpired, "late failure");
            for (cred_gen, identity_gen) in [(generation - 1, 0), (generation, 1)] {
                assert!(!set.park_refresh_failure(&entry, &error, cred_gen, identity_gen));
                assert!(!set.park_missing_refresh_token(&entry, cred_gen, identity_gen));
                assert_eq!(snapshot(&entry), serving);
            }
            entry.state.lock().stored = StoredLineage::Lost;
            fail(&driver, AuthErrorClass::Revoked);
            let error = driver.refresh_error.lock().as_ref().unwrap().0.clone();
            assert!(set.park_refresh_failure(&entry, &error, generation, 0));
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::RefreshTokenExpired,
                    ..
                }
            ));
            entry.cancel.cancel();
        }
    }
}
