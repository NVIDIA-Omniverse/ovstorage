// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Unit tests over a programmable mock [`ConnectionAuthDriver`], covering the
//! full `ConnectionSet` lifecycle: state transitions, single-flight bring-up
//! coalescing, cooldown, background refresh, and the data-path recovery
//! loop.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures::StreamExt;
use parking_lot::Mutex;

use super::*;
use crate::connection::credential_conformance::{
    CredentialSnapshot, CredentialTransactionSubject, activation_bundle,
    assert_credential_transaction_conformance, assert_delegated_replacement_conformance,
};
use crate::connection::driver::{
    AuthErrorClass, ConnectionAuthDriver, GrantPolicy, Obtained, PersistOutcome, ProbeOutcome,
    Refreshed, StoredCredentials,
};

/// Test stand-in for the deleted `Validated` enum: `push_validate` still queues
/// one of these so the ~30 lifecycle tests read unchanged; `MockDriver::obtain`
/// maps it onto an [`Obtained`] (and `verify` defaults to `Ok`), so a queued
/// `Authenticated`/`Anonymous`/`AwaitingInteractive` produces the same lifecycle
/// disposition the old `validate` did, and a queued `Err` is an `obtain` error.
#[derive(Clone, Debug)]
enum MockValidated {
    Authenticated {
        credentials: Option<SecretBundle>,
        expires_at: Option<SystemTime>,
    },
    Anonymous,
    AwaitingInteractive {
        reason: AuthReason,
    },
}
use crate::{
    AuthEvent, AuthEventStream, AuthReason, Capabilities, Connection, ConnectionAuthState,
    ConnectionChange, ConnectionId, ConnectionSource, Error, ErrorCode, InteractiveAuthCapability,
    Result, SecretBundle, SecretBytes, SecretValue, UserMetadata,
};

mod live_cell {
    use super::{SecretBundle, SecretBytes, SecretValue};
    use crate::connection::credential_conformance::CredentialSnapshot;
    use crate::oauth_secret_store::{EpochView, IdentityEpoch, LeaseVerdict, fingerprint};
    use parking_lot::{Mutex, MutexGuard};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::SystemTime;

    /// How a write treats the refresh slot, mirroring the broker's
    /// `RefreshPolicy`.
    pub(super) enum RefreshPolicy {
        /// A response that omits the refresh preserves the slot (RFC 6749 §6).
        Merge,
        /// The slot is overwritten, CLEARED when the write carries no refresh.
        Replace,
    }

    /// What a write does to the cached M2M pair, mirroring the broker's
    /// `ClientCredentialsAction`.
    pub(super) enum ClientCredentialsAction {
        /// Leave the slot untouched (the guard is still held).
        Keep,
        /// Assign the slot — `Some` caches the pair, `None` clears it.
        Set(Option<(String, String)>),
    }

    /// One credential write, as [`LiveCellGuard::write`] performs it. The
    /// parameters are the broker `write_tokens` parameters, because this cell
    /// stands in for that transaction.
    pub(super) struct TokenWrite<'a> {
        pub(super) credentials: &'a SecretBundle,
        pub(super) refresh_policy: RefreshPolicy,
        pub(super) client_credentials: ClientCredentialsAction,
        pub(super) bump_identity: bool,
    }

    /// Everything one credential write moves, besides the identity generation:
    /// the installed bundle (the access / refresh / expiry triple), the cached
    /// M2M pair, the credential lineage, the write generation, the published
    /// credential — the dimensions
    /// [`CredentialSnapshot`] enumerates.
    #[derive(Default)]
    struct Cell {
        installed: Option<SecretBundle>,
        client_credentials: Option<(String, String)>,
        interactive_identity: bool,
        generation: u64,
        published_credential: Option<String>,
    }

    /// The [`super::MockDriver`]'s live cell: the installed bundle and the
    /// identity generation as ONE value, because that is what the real drivers
    /// are. The broker mutates both inside a single `write_tokens` core holding
    /// every credential write lock, so no observer sees a bundle beside a
    /// generation that disagrees with it.
    ///
    /// The two halves are reachable only through [`Self::lock`], which hands
    /// back a guard borrowing THIS cell's generation. There is no step at which
    /// a caller selects which generation to bump, so pairing one cell's lock
    /// with another cell's generation is not expressible — the guard is not a
    /// token that any `MutexGuard` can satisfy, it is the cell's own handle.
    ///
    /// Modelling the halves as independently writable is what produced the
    /// defect this guards: a
    /// bump landing between a fenced install's generation compare and its
    /// bundle store leaves the cell holding a bundle whose generation says it
    /// was fenced out — a state no real driver can reach, and one that makes
    /// `credentials_are_current` refuse an interactive winner's own bundle.
    #[derive(Default)]
    pub(super) struct LiveCell {
        cell: Mutex<Cell>,
        identity_gen: AtomicU64,
    }

    impl IdentityEpoch for LiveCell {
        fn with_identity_fence(
            &self,
            f: &mut dyn FnMut(EpochView<'_>) -> LeaseVerdict,
        ) -> LeaseVerdict {
            let cell = self.cell.lock();
            f(EpochView {
                generation: self.identity_gen.load(Ordering::SeqCst),
                published_credential: cell.published_credential.as_deref(),
            })
        }
    }

    impl LiveCell {
        /// Lock-free generation read. The set calls this while holding its own
        /// `entry.state` guard, so taking the cell here would invert lock
        /// order. Reads need no guard: a reader can straddle a completed write,
        /// which is a normal interleaving, but never observe a torn one.
        pub(super) fn identity_gen(&self) -> u64 {
            self.identity_gen.load(Ordering::SeqCst)
        }

        /// A snapshot of the installed bundle.
        pub(super) fn installed(&self) -> Option<SecretBundle> {
            self.cell.lock().installed.clone()
        }

        /// Every dimension of the cell, read as ONE observation — the reading
        /// half of the shared credential-transaction conformance expectation.
        pub(super) fn snapshot(&self) -> CredentialSnapshot {
            let cell = self.cell.lock();
            let (access_token, refresh_token, expires_at) = cell
                .installed
                .as_ref()
                .and_then(oauth_parts)
                .map_or((None, None, None), |(access, refresh, expires_at)| {
                    (Some(access), refresh, expires_at)
                });
            CredentialSnapshot {
                access_token,
                refresh_token,
                expires_at,
                client_credentials: cell.client_credentials.clone(),
                interactive_lineage: cell.interactive_identity,
                generation: cell.generation,
                identity_generation: self.identity_gen.load(Ordering::SeqCst),
                published_credential: cell.published_credential.clone(),
            }
        }

        /// Exclusive access to both halves, together.
        pub(super) fn lock(&self) -> LiveCellGuard<'_> {
            LiveCellGuard {
                cell: self.cell.lock(),
                identity_gen: &self.identity_gen,
            }
        }
    }

    /// The `(access, refresh, expires_at)` triple an `oauth` bundle carries.
    fn oauth_parts(bundle: &SecretBundle) -> Option<(String, Option<String>, Option<SystemTime>)> {
        let SecretValue::OAuthToken {
            token,
            refresh,
            expires_at,
        } = bundle.fields.get("oauth")?
        else {
            return None;
        };
        Some((
            String::from_utf8(token.0.clone()).ok()?,
            refresh
                .as_ref()
                .and_then(|rt| String::from_utf8(rt.0.clone()).ok()),
            *expires_at,
        ))
    }

    /// Exclusive access to one [`LiveCell`]. Every mutation of either half is a
    /// method here, so holding this guard is what it means to be allowed to
    /// write — and the generation it writes is necessarily the one belonging to
    /// the cell that produced it.
    pub(super) struct LiveCellGuard<'a> {
        cell: MutexGuard<'a, Cell>,
        identity_gen: &'a AtomicU64,
    }

    impl LiveCellGuard<'_> {
        pub(super) fn identity_gen(&self) -> u64 {
            self.identity_gen.load(Ordering::SeqCst)
        }

        /// The credential transaction, in the shape the broker's `write_tokens`
        /// performs it: the token triple, the M2M pair, the lineage, the write
        /// generation, the published credential and the identity
        /// generation all move here, under the one lock, or none of them do.
        ///
        /// Installing a bundle also republishes the credential it is serving on;
        /// an identity-changing write advances the identity generation in the
        /// same critical section.
        pub(super) fn write(&mut self, write: TokenWrite<'_>) {
            // A bundle carrying no `oauth` field installs no tokens, so it moves
            // NO dimension of the cell: `BrokerDriver::activate` and
            // `::activate_replacing` both parse the bundle first and return
            // `Ok(true)` without reaching `write_tokens` when the `oauth` field
            // is absent, so no slot, no lineage, and neither generation moves.
            // Storing the bundle here instead would leave the mock reporting a
            // write the drivers it stands for never perform.
            let Some((access, refresh, expires_at)) = oauth_parts(write.credentials) else {
                return;
            };
            let refresh = match write.refresh_policy {
                RefreshPolicy::Merge => refresh.or_else(|| self.refresh_slot()),
                RefreshPolicy::Replace => refresh,
            };
            let mut installed = write.credentials.clone();
            installed.fields.insert(
                "oauth".into(),
                SecretValue::OAuthToken {
                    token: SecretBytes(access.into_bytes()),
                    refresh: refresh
                        .as_ref()
                        .map(|rt| SecretBytes(rt.clone().into_bytes())),
                    expires_at,
                },
            );
            self.cell.installed = Some(installed);
            // The credential the connection is serving on RIGHT NOW,
            // republished by every write that leaves the slot assigned — a
            // same-identity rotation included.
            self.cell.published_credential = refresh.as_deref().map(fingerprint);
            if let ClientCredentialsAction::Set(pair) = write.client_credentials {
                // An identity-CHANGING write records the new identity's
                // lineage: clearing the pair is the interactive shape, setting
                // it is a service/M2M (re)establishment. Same-identity merges
                // leave the lineage untouched.
                if write.bump_identity {
                    self.cell.interactive_identity = pair.is_none();
                }
                self.cell.client_credentials = pair;
            }
            self.cell.generation += 1;
            if write.bump_identity {
                self.identity_gen.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// The refresh token the cell currently holds, which a `Merge` write
        /// preserves when it carries none of its own.
        fn refresh_slot(&self) -> Option<String> {
            self.cell
                .installed
                .as_ref()
                .and_then(oauth_parts)
                .and_then(|(_, refresh, _)| refresh)
        }

        /// A bump with no write of its own — the mock's stand-in for a
        /// CONCURRENT driver-external identity change landing in a test's chosen
        /// window. No real driver reaches this: every driver-side bump happens
        /// inside [`Self::write`], with the identity it installs.
        pub(super) fn bump_identity_gen(&mut self) {
            self.identity_gen.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The atomic credential record for one durable key.
#[derive(Default)]
struct MockStore {
    pair: Option<(SecretBundle, u64)>,
    // Keep generations distinct across delete/recreate, as durable pair records do.
    generation: u64,
}

impl MockStore {
    fn new(credentials: Option<SecretBundle>) -> Self {
        Self {
            generation: u64::from(credentials.is_some()),
            pair: credentials.map(|bundle| (bundle, 1)),
        }
    }

    fn credentials(&self) -> Option<&SecretBundle> {
        self.pair.as_ref().map(|(bundle, _)| bundle)
    }

    fn stored(&self) -> Option<StoredCredentials> {
        self.pair
            .as_ref()
            .map(|(credentials, generation)| StoredCredentials {
                credentials: credentials.clone(),
                generation: *generation,
            })
    }

    fn replace(&mut self, bundle: SecretBundle) -> u64 {
        self.generation += 1;
        self.pair = Some((bundle, self.generation));
        self.generation
    }
}

/// Programmable driver: each verb pops a queued outcome (or a default) and
/// counts its invocations so coalescing / retry-once are assertable.
struct MockDriver {
    kind: String,
    stable: Option<ConnectionId>,
    validate_calls: AtomicUsize,
    supplied_calls: AtomicUsize,
    supplied_notes: AtomicUsize,
    defer_supplied: std::sync::atomic::AtomicBool,
    /// Hold enrollment open while removal retires supplied updates.
    supplied_update_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    supplied_updates_retired: std::sync::atomic::AtomicBool,
    rejected_supplied: Mutex<Vec<SecretBundle>>,
    refresh_calls: AtomicUsize,
    persist_calls: AtomicUsize,
    load_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    on_authenticated_calls: AtomicUsize,
    validate_queue: Mutex<VecDeque<Result<MockValidated>>>,
    /// Queued `verify` outcomes (default `Ok`): a queued `Err` models a backend
    /// rejection of an already-obtained bearer (verify-vs-obtain-failure tests).
    verify_queue: Mutex<VecDeque<Result<()>>>,
    /// `activate` call count + the last bundle it installed on the "live cell".
    activate_calls: AtomicUsize,
    /// The "live cell": the last bundle installed on it, plus the driver's live
    /// identity generation (the verify→activate fence). Tests bump the
    /// generation to simulate a concurrent interactive success / cred
    /// replacement landing during the verify window, so `activate(expected_gen)`
    /// discards.
    live: live_cell::LiveCell,
    /// When true, `verify` bumps `identity_gen` before returning — deterministic
    /// simulation of a concurrent identity change committing DURING the verify
    /// window (so the subsequent `activate` sees a stale expected_gen).
    verify_bumps_identity: std::sync::atomic::AtomicBool,
    /// When true, `obtain` bumps `identity_gen` before returning its bearer —
    /// deterministic simulation of a concurrent interactive `Succeeded { None }`
    /// winner installing a NEW live-cell identity DURING the obtain grant window
    /// (bumping ONLY identity_gen, NOT cred_gen). The set captured the pre-grant
    /// `expected_identity_gen`, so `obtain_and_persist`'s dual-gen fence sees it
    /// advanced and discards the grant whole (no memory write, no persist, no
    /// persist_debt).
    obtain_bumps_identity: std::sync::atomic::AtomicBool,
    /// When true, `refresh` bumps `identity_gen` before returning — same
    /// identity-only supersession, but for the refresh grant window
    /// (`coalesced_refresh` / `record_refreshed` dual-gen fences).
    refresh_bumps_identity: std::sync::atomic::AtomicBool,
    /// When true, `activate_replacing` takes the TRAIT DEFAULT: delegate to
    /// `activate`, keeping same-identity merge semantics and bumping nothing.
    /// That is a real driver shape — a static-key backend whose live cell holds
    /// only the bearer being replaced has no auxiliary slot to strand, so merge
    /// and replace coincide — and
    /// `mock_driver_conforms_to_the_delegated_replacement` pins exactly what it
    /// is allowed to omit.
    ///
    /// DEFAULT (false): the shape every credential-owning driver implements — a
    /// fenced REPLACEMENT install that BUMPS `identity_gen` on a successful
    /// commit, because an explicit-cred `Lineage::Fresh` change is a NEW
    /// identity. The lifecycle tests run this shape, and
    /// `mock_driver_conforms_to_the_credential_transaction` certifies it, so
    /// they are the same transaction rather than a certified variant beside an
    /// uncertified one in service. It is also the shape that makes the
    /// post-activate identity_gen-recheck regression visible: the driver's own
    /// legitimate bump makes a post-activate `identity_gen()` re-read
    /// false-positive.
    activate_replacing_delegates_to_activate: std::sync::atomic::AtomicBool,
    /// When true, the plain merge `activate` (the `Lineage::Stored` arm) still
    /// installs its bundle on a matching `expected_gen`, but BUMPS `identity_gen`
    /// as it returns `Ok(true)` — a deterministic stand-in for a concurrent
    /// interactive `Succeeded { None }` winner that installs a new live-cell
    /// identity in the window between the driver's internal merge-commit and the
    /// SET's post-`activate` guard. It lets a test pin `commit_authenticated`'s
    /// secret store-arm `identity_gen` recheck — the arm that DISCARDS a merge whose
    /// identity advanced AFTER it committed `Ok(true)`. The plain supersession
    /// fence (a stale `expected_gen` → `Ok(false)`) cannot reach that recheck: it
    /// discards at the `activate` fence instead. Off by default (no behavior
    /// change); distinct from `activate_replacing_delegates_to_activate`, which models
    /// the `Fresh`/replace path's own legitimate self-bump.
    activate_bumps_identity: std::sync::atomic::AtomicBool,
    /// When true, `refresh` commits its freshly-minted successor onto the "live
    /// cell" (`installed`) fenced on the SET-captured `expected_gen` it was passed
    /// — mirroring the broker driver's `install_tokens_if_identity_unchanged`. If
    /// `refresh_bumps_identity` modeled a concurrent interactive winner installing
    /// its own identity + bumping `identity_gen` in the gap BEFORE this commit, the
    /// passed `expected_gen` is now stale and the fenced install is SKIPPED — the
    /// residual window the set-captured fence closes.
    refresh_commits_live: std::sync::atomic::AtomicBool,
    refresh_queue: Mutex<VecDeque<Result<Refreshed>>>,
    interactive: Mutex<Option<Vec<Result<AuthEvent>>>>,
    validate_delay: Duration,
    /// Overrides `classify` for every error when set (background-refresh tests).
    classify_override: Mutex<Option<AuthErrorClass>>,
    shares_token: std::sync::atomic::AtomicBool,
    /// Answer for `can_renew` (default true).
    renews: std::sync::atomic::AtomicBool,
    /// When set, `refresh` waits on this before resolving (concurrency tests).
    refresh_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When set, `persist_stored_credentials` waits on this BEFORE writing the secret store
    /// (removal-vs-in-lock-persist race tests).
    persist_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When set, `delete_credentials` waits on this before deleting, so a test
    /// can hold the durable purge open and observe what a removal has already
    /// reported to subscribers by that point.
    delete_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When set, `obtain` waits on this before granting, so a test can hold a
    /// credential update open across a concurrent removal.
    obtain_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Bumped immediately BEFORE `obtain` parks on `obtain_gate`, and again
    /// after it resumes. A test spins on `parked > released` to know the grant
    /// is genuinely held open — entering `obtain` is not the same as parking in
    /// it, and a test that only proves entry silently stops covering its race.
    obtain_parked: AtomicUsize,
    obtain_released: AtomicUsize,
    /// Same, for `delete_credentials`.
    delete_parked: AtomicUsize,
    delete_released: AtomicUsize,
    /// Fail the next N `persist_stored_credentials` calls (the secret NOT written) then
    /// succeed — models a transient durable-store outage for persist-debt tests.
    persist_fail_remaining: AtomicUsize,
    /// When true, `obtain` ROTATES the passed-in base (append "+" to its refresh
    /// token) and logs the consumed token to `shared_grant_log`, WITHOUT reloading
    /// the secret store or self-persisting — so the SET's `obtain_and_persist` is the
    /// sole secret-store writer (a programmed `persist_fail_remaining` there strands the
    /// stored secret, exercising persist-debt). Distinct from `validate_seed_grants`,
    /// which self-reloads + self-persists.
    rotate_grants: std::sync::atomic::AtomicBool,
    /// When true, `delete_credentials` fails and leaves the secret store untouched —
    /// a best-effort teardown purge whose durable delete did not take.
    delete_fails: std::sync::atomic::AtomicBool,
    /// When true, `load_stored_credentials` returns a secret-store READ error (fail-closed
    /// reload tests).
    load_error: std::sync::atomic::AtomicBool,
    /// When set, a store read waits while holding the caller's refresh lock.
    load_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// When true, `on_authenticated` returns an error (hook-failure tests).
    on_authenticated_fails: std::sync::atomic::AtomicBool,
    /// When true, `on_authenticated` caches a runtime-owned pending task. The
    /// task must remain live after the terminal interactive event is forwarded.
    on_authenticated_spawns_task: std::sync::atomic::AtomicBool,
    on_authenticated_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// When true, `on_authenticated` blocks on its cancellation token and, once
    /// cancelled (e.g. by a concurrent removal), returns an error — modelling a
    /// cancel-honoring session-establishment hook.
    on_authenticated_honors_cancel: std::sync::atomic::AtomicBool,
    /// Bumped when `on_authenticated` is entered, so a test can deterministically
    /// remove the connection only once the hook is in flight.
    on_authenticated_entered: AtomicUsize,
    /// When set, `on_authenticated` waits on it before it returns, as a hook
    /// still discovering and installing the connection's roots does.
    on_authenticated_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Every `current` bundle `refresh` was invoked with (rotation tests).
    refresh_inputs: Mutex<Vec<SecretBundle>>,
    /// When true, `refresh` derives its successor from `current` (appends "+"
    /// to the refresh token), simulating a rotating IdP.
    rotate_refresh: std::sync::atomic::AtomicBool,
    /// One durable key, shared explicitly by drivers with the same stable id
    /// to model peer processes without process-global test state.
    store: Arc<Mutex<MockStore>>,
    /// Store only the refresh credential, as a session-based driver does.
    store_refresh_only: std::sync::atomic::AtomicBool,
    last_expect: Mutex<Option<Expect>>,
    /// When true, `validate` simulates a services-style warm-continue SEED
    /// grant: reload the secret store head, record the consumed refresh token in
    /// `shared_grant_log`, persist the rotated successor, return `Authenticated`.
    /// Models the refresh-token grant `seed_connection_auth` drives inside
    /// `validate` (serialization tests).
    validate_seed_grants: std::sync::atomic::AtomicBool,
    /// Shared log of every refresh token a `validate` seed grant CONSUMED —
    /// across drivers, so a duplicate entry proves two grants ran on one token
    /// (IdP reuse-detection).
    shared_grant_log: Option<Arc<Mutex<Vec<String>>>>,
    /// `verify` call count (verify-vs-lock / cred_gen supersession tests).
    verify_calls: AtomicUsize,
    /// When set, `verify` waits on this before resolving — lets a test hold a
    /// grant in its verify window while a concurrent commit lands.
    verify_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Shared "is the cross-process lock held right now" flag, set by an
    /// instrumented [`CrossProcessRefreshLock`] around its critical section.
    /// `obtain` and `delete_credentials` sample it to prove they run under the
    /// lock; `verify` samples it to prove it runs outside the lock.
    lock_probe: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The lock state observed by each instrumented verb.
    obtain_saw_lock_held: Mutex<Option<bool>>,
    verify_saw_lock_held: Mutex<Option<bool>>,
    delete_saw_lock_held: Mutex<Option<bool>>,
}

impl MockDriver {
    /// A different process replaces the record without calling this driver.
    fn peer_replace(&self, bundle: SecretBundle) {
        self.store.lock().replace(bundle);
    }

    fn peer_delete(&self) {
        self.store.lock().pair = None;
    }

    fn store_generation(&self) -> Option<u64> {
        self.store
            .lock()
            .pair
            .as_ref()
            .map(|(_, generation)| *generation)
    }

    fn last_expect(&self) -> Option<Expect> {
        *self.last_expect.lock()
    }

    fn new() -> Self {
        Self {
            kind: "mock".into(),
            stable: None,
            validate_calls: AtomicUsize::new(0),
            supplied_calls: AtomicUsize::new(0),
            supplied_notes: AtomicUsize::new(0),
            defer_supplied: std::sync::atomic::AtomicBool::new(false),
            supplied_update_gate: Mutex::new(None),
            supplied_updates_retired: std::sync::atomic::AtomicBool::new(false),
            rejected_supplied: Mutex::new(Vec::new()),
            refresh_calls: AtomicUsize::new(0),
            persist_calls: AtomicUsize::new(0),
            load_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            on_authenticated_calls: AtomicUsize::new(0),
            validate_queue: Mutex::new(VecDeque::new()),
            verify_queue: Mutex::new(VecDeque::new()),
            activate_calls: AtomicUsize::new(0),
            live: live_cell::LiveCell::default(),
            verify_bumps_identity: std::sync::atomic::AtomicBool::new(false),
            obtain_bumps_identity: std::sync::atomic::AtomicBool::new(false),
            refresh_bumps_identity: std::sync::atomic::AtomicBool::new(false),
            activate_replacing_delegates_to_activate: std::sync::atomic::AtomicBool::new(false),
            activate_bumps_identity: std::sync::atomic::AtomicBool::new(false),
            refresh_commits_live: std::sync::atomic::AtomicBool::new(false),
            refresh_queue: Mutex::new(VecDeque::new()),
            interactive: Mutex::new(None),
            validate_delay: Duration::ZERO,
            classify_override: Mutex::new(None),
            shares_token: std::sync::atomic::AtomicBool::new(true),
            renews: std::sync::atomic::AtomicBool::new(true),
            refresh_gate: Mutex::new(None),
            persist_gate: Mutex::new(None),
            delete_gate: Mutex::new(None),
            obtain_gate: Mutex::new(None),
            obtain_parked: AtomicUsize::new(0),
            obtain_released: AtomicUsize::new(0),
            delete_parked: AtomicUsize::new(0),
            delete_released: AtomicUsize::new(0),
            persist_fail_remaining: AtomicUsize::new(0),
            rotate_grants: std::sync::atomic::AtomicBool::new(false),
            delete_fails: std::sync::atomic::AtomicBool::new(false),
            load_error: std::sync::atomic::AtomicBool::new(false),
            load_gate: Mutex::new(None),
            on_authenticated_fails: std::sync::atomic::AtomicBool::new(false),
            on_authenticated_spawns_task: std::sync::atomic::AtomicBool::new(false),
            on_authenticated_task: Mutex::new(None),
            on_authenticated_honors_cancel: std::sync::atomic::AtomicBool::new(false),
            on_authenticated_entered: AtomicUsize::new(0),
            on_authenticated_gate: Mutex::new(None),
            refresh_inputs: Mutex::new(Vec::new()),
            rotate_refresh: std::sync::atomic::AtomicBool::new(false),
            store: Arc::new(Mutex::new(MockStore::default())),
            store_refresh_only: std::sync::atomic::AtomicBool::new(false),
            last_expect: Mutex::new(None),
            validate_seed_grants: std::sync::atomic::AtomicBool::new(false),
            shared_grant_log: None,
            verify_calls: AtomicUsize::new(0),
            verify_gate: Mutex::new(None),
            lock_probe: None,
            obtain_saw_lock_held: Mutex::new(None),
            verify_saw_lock_held: Mutex::new(None),
            delete_saw_lock_held: Mutex::new(None),
        }
    }
    fn push_validate(&self, r: Result<MockValidated>) {
        self.validate_queue.lock().push_back(r);
    }
    fn push_verify(&self, r: Result<()>) {
        self.verify_queue.lock().push_back(r);
    }
    fn push_refresh(&self, r: Result<Refreshed>) {
        self.refresh_queue.lock().push_back(r);
    }
    /// Count of `obtain` calls — the grant half of a validate. Named `validates`
    /// so the lifecycle tests (which assert attempt counts) read unchanged.
    fn validates(&self) -> usize {
        self.validate_calls.load(Ordering::SeqCst)
    }
    fn activates(&self) -> usize {
        self.activate_calls.load(Ordering::SeqCst)
    }
    fn installed(&self) -> Option<SecretBundle> {
        self.live.installed()
    }
    /// Acquire the live cell and bump the generation.
    fn bump_identity_gen(&self) {
        self.live.lock().bump_identity_gen();
    }
    /// Fenced live-cell install — the `activate` primitive, with the same
    /// atomicity the real drivers guarantee: the broker's
    /// `install_tokens_if_identity_unchanged` compares `identity_gen` while
    /// holding every credential write lock, so check-then-install is ONE
    /// indivisible step. Returns whether the install committed.
    fn install_if_identity_unchanged(&self, credentials: &SecretBundle, expected_gen: u64) -> bool {
        let mut live = self.live.lock();
        if live.identity_gen() != expected_gen {
            return false;
        }
        live.write(merge_write(credentials));
        true
    }
    /// Fenced identity-REPLACING install — the `activate_replacing` primitive,
    /// mirroring the broker's `replace_tokens_if_identity_unchanged`: compare
    /// the fence, install, and bump `identity_gen`, all under ONE live-cell
    /// lock. Distinct from [`Self::install_if_identity_unchanged`] followed by
    /// [`Self::bump_identity_gen`] — that pair releases the lock in between,
    /// which is exactly the split this primitive exists to prevent. Returns
    /// whether the install committed.
    fn install_new_identity_if_identity_unchanged(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
    ) -> bool {
        let mut live = self.live.lock();
        if live.identity_gen() != expected_gen {
            return false;
        }
        live.write(replace_write(credentials));
        true
    }
    /// Unfenced SAME-identity live-cell store — a rotation of the identity the
    /// cell already holds, which by design does not move `identity_gen`.
    fn install_same_identity(&self, credentials: &SecretBundle) {
        self.live.lock().write(merge_write(credentials));
    }
    /// Unfenced identity-ESTABLISHING live-cell commit (an interactive success,
    /// which establishes a new identity unconditionally): install and bump under
    /// ONE lock, mirroring the real drivers' single `write_tokens` core.
    fn install_new_identity(&self, credentials: &SecretBundle) {
        self.live.lock().write(replace_write(credentials));
    }
    fn refreshes(&self) -> usize {
        self.refresh_calls.load(Ordering::SeqCst)
    }
    fn verifies(&self) -> usize {
        self.verify_calls.load(Ordering::SeqCst)
    }
    fn loads(&self) -> usize {
        self.load_calls.load(Ordering::SeqCst)
    }
    /// True while a call is parked on the gate (entered and not yet resumed).
    fn obtain_is_parked(&self) -> bool {
        self.obtain_parked.load(Ordering::SeqCst) > self.obtain_released.load(Ordering::SeqCst)
    }

    fn delete_is_parked(&self) -> bool {
        self.delete_parked.load(Ordering::SeqCst) > self.delete_released.load(Ordering::SeqCst)
    }

    fn deletes(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }
    fn on_authenticateds(&self) -> usize {
        self.on_authenticated_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ConnectionAuthDriver for MockDriver {
    fn backend_kind(&self) -> &str {
        &self.kind
    }
    fn stable_id(&self) -> Option<ConnectionId> {
        self.stable.clone()
    }
    fn shares_access_token(&self) -> bool {
        self.shares_token.load(Ordering::SeqCst)
    }
    fn can_renew(&self, _credentials: &SecretBundle) -> bool {
        self.renews.load(Ordering::SeqCst)
    }
    fn note_supplied(&self, credentials: &SecretBundle) {
        assert!(!credentials.fields.is_empty());
        self.supplied_notes.fetch_add(1, Ordering::SeqCst);
    }
    fn defer_supplied_credentials_until_verified(&self, _credentials: &SecretBundle) -> bool {
        self.defer_supplied.load(Ordering::SeqCst)
    }
    async fn begin_supplied_update(
        &self,
        _credentials: &SecretBundle,
    ) -> Result<Option<Box<dyn Send + Sync>>> {
        let gate = self.supplied_update_gate.lock().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        if self.supplied_updates_retired.load(Ordering::SeqCst) {
            return Err(cred_error(ErrorCode::Cancelled));
        }
        Ok(None)
    }
    async fn finish_supplied_updates(&self) {
        if self.supplied_update_gate.lock().is_some() {
            self.supplied_updates_retired.store(true, Ordering::SeqCst);
        }
    }
    fn note_supplied_rejected(
        &self,
        credentials: &SecretBundle,
        _expected_identity_gen: u64,
    ) -> bool {
        self.rejected_supplied.lock().push(credentials.clone());
        true
    }
    async fn obtain_supplied(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        cancel: Option<crate::CancellationToken>,
    ) -> Result<Obtained> {
        self.supplied_calls.fetch_add(1, Ordering::SeqCst);
        self.obtain(creds, policy, cancel).await
    }
    async fn obtain(
        &self,
        creds: &SecretBundle,
        policy: GrantPolicy,
        _cancel: Option<crate::CancellationToken>,
    ) -> Result<Obtained> {
        self.validate_calls.fetch_add(1, Ordering::SeqCst);
        let gate = self.obtain_gate.lock().clone();
        if let Some(gate) = gate {
            self.obtain_parked.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            self.obtain_released.fetch_add(1, Ordering::SeqCst);
        }
        // Sample the cross-process lock: obtain runs INSIDE it (held == true).
        if let Some(probe) = &self.lock_probe {
            *self.obtain_saw_lock_held.lock() = Some(probe.load(Ordering::SeqCst));
        }
        if !self.validate_delay.is_zero() {
            tokio::time::sleep(self.validate_delay).await;
        }
        // Simulate a concurrent interactive `Succeeded { None }` winner installing
        // a NEW live-cell identity DURING the obtain grant window: bump ONLY
        // identity_gen (not cred_gen). A `NonConsumingOnly` probe must stay
        // side-effect-free, so never bump for a probe.
        if policy != GrantPolicy::NonConsumingOnly
            && self.obtain_bumps_identity.load(Ordering::SeqCst)
        {
            self.bump_identity_gen();
        }
        if self.validate_seed_grants.load(Ordering::SeqCst) {
            // A probe (`NonConsumingOnly`) must never burn a refresh token.
            if policy == GrantPolicy::NonConsumingOnly {
                return Ok(Obtained::WouldConsume);
            }
            // Simulate `seed_connection_auth`'s warm-continue refresh grant, which
            // `obtain_under_lock` drives under the cross-process lock: reload the
            // stored head, CONSUME it (log it for reuse-detection), persist the
            // rotated successor. Serialization must ensure two peers never consume
            // the same token.
            let head = self
                .load_stored_credentials()
                .await
                .ok()
                .flatten()
                .and_then(|b| bundle_refresh(&b.credentials))
                .unwrap_or_default();
            if let Some(log) = &self.shared_grant_log {
                log.lock().push(head.clone());
            }
            let successor = format!("{head}+");
            let _ = self
                .persist_stored_credentials(
                    &named_bundle(&successor),
                    Expect::Any,
                    WriteKind::SignIn,
                    0,
                )
                .await;
            return Ok(Obtained::Bearer {
                credentials: named_bundle(&successor),
                expires_at: None,
            });
        }
        if self.rotate_grants.load(Ordering::SeqCst) {
            // A probe (`NonConsumingOnly`) must never burn a refresh token.
            if policy == GrantPolicy::NonConsumingOnly {
                return Ok(Obtained::WouldConsume);
            }
            // Rotate the PASSED-IN base (the set already chose the lineage: a
            // reloaded stored head, or — while persist-debted — the in-memory
            // successor). Log the consumed token so a duplicate proves a replay.
            // Do NOT reload the secret store or self-persist: the set's
            // `obtain_and_persist` is the sole secret-store writer, so a programmed
            // persist failure there strands the secret store (persist-debt).
            let head = bundle_refresh(creds).unwrap_or_default();
            if let Some(log) = &self.shared_grant_log {
                log.lock().push(head.clone());
            }
            let successor = format!("{head}+");
            return Ok(Obtained::Bearer {
                credentials: named_bundle(&successor),
                expires_at: None,
            });
        }
        match self.validate_queue.lock().pop_front() {
            Some(Ok(MockValidated::Authenticated {
                credentials,
                expires_at,
            })) => Ok(Obtained::Bearer {
                credentials: credentials.unwrap_or_else(|| creds.clone()),
                expires_at,
            }),
            Some(Ok(MockValidated::Anonymous)) => Ok(Obtained::Anonymous),
            Some(Ok(MockValidated::AwaitingInteractive { reason })) => {
                Ok(Obtained::AwaitingInteractive { reason })
            }
            Some(Err(error)) => Err(error),
            None => Ok(Obtained::Bearer {
                credentials: creds.clone(),
                expires_at: None,
            }),
        }
    }
    async fn verify(
        &self,
        _credentials: &SecretBundle,
        _cancel: Option<crate::CancellationToken>,
    ) -> Result<()> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        // Sample the cross-process lock: verify runs OUTSIDE it (held == false).
        if let Some(probe) = &self.lock_probe {
            *self.verify_saw_lock_held.lock() = Some(probe.load(Ordering::SeqCst));
        }
        // Simulate a concurrent identity change landing during the verify window.
        if self.verify_bumps_identity.load(Ordering::SeqCst) {
            self.bump_identity_gen();
        }
        // Hold the grant in its verify window so a concurrent commit can land.
        let gate = self.verify_gate.lock().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        self.verify_queue.lock().pop_front().unwrap_or(Ok(()))
    }
    async fn activate(&self, credentials: &SecretBundle, expected_gen: u64) -> Result<bool> {
        self.activate_calls.fetch_add(1, Ordering::SeqCst);
        // Supersession fence — MATCHES THE REAL DRIVER: a concurrent identity
        // change during the verify window bumped identity_gen, so the merge is
        // SKIPPED (nothing installed on the live cell) and `activate` reports
        // `Ok(false)` (NOT committed). The compare and the install are atomic,
        // as they are in the real drivers. The SET gates its set-side commit on
        // this flag; `activate` reserves `Err` for genuine failures.
        if !self.install_if_identity_unchanged(credentials, expected_gen) {
            return Ok(false);
        }
        // Model a concurrent interactive winner bumping identity_gen in the window
        // between this merge-commit and the set's post-activate guard, so the
        // secret store-arm identity_gen recheck in `commit_authenticated` is exercised.
        if self.activate_bumps_identity.load(Ordering::SeqCst) {
            self.bump_identity_gen();
        }
        Ok(true)
    }
    async fn activate_replacing(
        &self,
        credentials: &SecretBundle,
        expected_gen: u64,
    ) -> Result<bool> {
        if self
            .activate_replacing_delegates_to_activate
            .load(Ordering::SeqCst)
        {
            // The TRAIT DEFAULT shape: same-identity merge semantics, no
            // identity bump. What a driver taking it may omit
            // is pinned by `assert_delegated_replacement_conformance`.
            return self.activate(credentials, expected_gen).await;
        }
        // Broker-shaped REPLACE primitive: a fenced install that BUMPS
        // identity_gen on a successful commit. A stale `expected_gen` means a real
        // racing winner already superseded this grant — install nothing, report
        // NOT committed. On a match, install, BUMP identity_gen (the new identity),
        // and report committed. The set must gate on THIS flag: a post-activate
        // `identity_gen()` re-read would see this self-bump (G→G+1) and wrongly
        // discard the whole set-side write (the post-activate identity_gen-recheck regression).
        self.activate_calls.fetch_add(1, Ordering::SeqCst);
        if !self.install_new_identity_if_identity_unchanged(credentials, expected_gen) {
            return Ok(false);
        }
        Ok(true)
    }
    fn identity_gen(&self) -> u64 {
        self.live.identity_gen()
    }
    /// Answers from the live cell, the way the OAuth drivers answer from the
    /// credential their live identity published: a bundle whose refresh token
    /// is not the one installed belongs to a flow something has moved past.
    fn credentials_are_current(&self, credentials: &SecretBundle) -> bool {
        crate::oauth_secret_store::bundle_carries_published_credential(&self.live, credentials)
    }
    async fn refresh(
        &self,
        current: &SecretBundle,
        _cancel: Option<crate::CancellationToken>,
        expected_gen: u64,
    ) -> Result<Refreshed> {
        self.refresh_inputs.lock().push(current.clone());
        // Register the gate wait BEFORE bumping the counter is wrong for the
        // concurrency test (it must observe both ops in-flight); bump first so
        // `refreshes()` reflects entry, then park on the gate.
        let gate = self.refresh_gate.lock().clone();
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = gate {
            gate.notified().await;
        }
        // Simulate a concurrent interactive `Succeeded { None }` winner installing
        // a NEW live-cell identity DURING the refresh grant window: bump ONLY
        // identity_gen (not cred_gen), so the refresh's dual-gen fences discard it.
        if self.refresh_bumps_identity.load(Ordering::SeqCst) {
            // When modeling the driver-side live-cell commit, the winner FIRST
            // installs its own identity onto the live cell, THEN bumps
            // identity_gen (install-then-bump under one lock, as a real
            // interactive success does) — landing in the gap between the set's
            // identity capture and this driver's fenced commit below.
            if self.refresh_commits_live.load(Ordering::SeqCst) {
                self.install_new_identity(&named_bundle("interactive"));
            } else {
                self.bump_identity_gen();
            }
        }
        // Mint the successor bundle (rotating IdP appends "+"; else a fixed token).
        let minted = if self.rotate_refresh.load(Ordering::SeqCst) {
            named_bundle(&format!("{}+", bundle_refresh(current).unwrap_or_default()))
        } else {
            named_bundle("refresh-minted")
        };
        // Driver-side LIVE-cell commit, fenced on the SET-captured `expected_gen`
        // this method was PASSED (not one re-captured at entry) — mirrors the
        // broker's `install_tokens_if_identity_unchanged`. If a winner bumped
        // identity_gen above, `expected_gen` is stale and the install is SKIPPED,
        // so the live cell keeps the winner's identity (the residual set-captured-fence fix).
        if self.refresh_commits_live.load(Ordering::SeqCst) {
            self.install_if_identity_unchanged(&minted, expected_gen);
        }
        if self.rotate_refresh.load(Ordering::SeqCst) {
            return Ok(Refreshed {
                credentials: minted,
                expires_at: None,
            });
        }
        self.refresh_queue.lock().pop_front().unwrap_or_else(|| {
            Ok(Refreshed {
                credentials: oauth_bundle(None),
                expires_at: None,
            })
        })
    }
    async fn interactive(
        &self,
        connection: Connection,
        _capability: InteractiveAuthCapability,
        _cancel: Option<crate::CancellationToken>,
    ) -> Result<AuthEventStream> {
        let events = self.interactive.lock().take().unwrap_or_else(|| {
            vec![Ok(AuthEvent::Succeeded {
                connection: Box::new(connection),
                credentials: Some(oauth_bundle(None)),
            })]
        });
        // A real driver's flow lands its minted bearer on the live cell BEFORE
        // it emits the terminal event — that is what makes the bundle it hands
        // back the one the connection is serving on. Modelling that here is
        // what lets `credentials_are_current` tell a live bundle from one a
        // later commit has moved past. A `Succeeded { None }` installed nothing.
        for event in &events {
            if let Ok(AuthEvent::Succeeded {
                credentials: Some(bundle),
                ..
            }) = event
            {
                // An interactive success establishes a NEW identity, so it
                // installs and bumps the identity generation atomically, the
                // same way the real drivers' replace-commit does. That is what
                // fences a grant still in its verify window out of installing
                // over this one.
                self.install_new_identity(bundle);
            }
        }
        Ok(Box::new(events.into_iter()))
    }
    fn classify(&self, error: &Error) -> crate::connection::driver::AuthErrorClass {
        if let Some(class) = *self.classify_override.lock() {
            return class;
        }
        crate::connection::driver::default_classify(error)
    }
    async fn persist_stored_credentials(
        &self,
        creds: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
        _expected_identity_gen: u64,
    ) -> Result<PersistOutcome> {
        self.persist_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_expect.lock() = Some(expected);
        let Some(refresh) = bundle_refresh(creds).filter(|refresh| !refresh.is_empty()) else {
            return Ok(PersistOutcome::NotPersistable);
        };
        // Programmable failure: fail the next N calls (the secret NOT written), then
        // succeed — models a transient durable-store outage for persist-debt tests.
        if self.persist_fail_remaining.load(Ordering::SeqCst) > 0 {
            self.persist_fail_remaining.fetch_sub(1, Ordering::SeqCst);
            return Err(Error::new(ErrorCode::Transient, "secret persist failed"));
        }
        // Gate BEFORE the write so a test can remove the connection first, then
        // release — reproducing a persist that writes an ORPHAN after removal.
        let gate = self.persist_gate.lock().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        let mut store = self.store.lock();
        let conflicts = match expected {
            Expect::Absent => store.pair.is_some(),
            Expect::Generation(generation) => {
                store.pair.as_ref().map(|(_, g)| *g) != Some(generation)
            }
            Expect::Any => false,
        };
        if conflicts {
            return Ok(PersistOutcome::Conflict {
                stored: store.stored(),
            });
        }
        let new_sign_in = kind == WriteKind::SignIn;
        if let Some((current, generation)) = &store.pair
            && !new_sign_in
            && bundle_refresh(current).as_deref() == Some(refresh.as_str())
        {
            return Ok(PersistOutcome::Unchanged {
                generation: *generation,
            });
        }
        let mut durable = creds.clone();
        if let Some((current, _)) = &store.pair
            && let Some(marker) = current.fields.get("oauth_sign_in_generation")
        {
            durable.fields.insert(
                "oauth_sign_in_generation".into(),
                if new_sign_in {
                    SecretValue::Bytes(SecretBytes((store.generation + 1).to_string().into_bytes()))
                } else {
                    marker.clone()
                },
            );
        }
        if self.store_refresh_only.load(Ordering::SeqCst) {
            for value in durable.fields.values_mut() {
                if let SecretValue::OAuthToken {
                    token, expires_at, ..
                } = value
                {
                    token.0.clear();
                    *expires_at = None;
                }
            }
        }
        Ok(PersistOutcome::Written {
            generation: store.replace(durable),
        })
    }
    async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        let gate = self.load_gate.lock().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        if self.load_error.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorCode::Transient, "secret store read failed"));
        }
        Ok(self.store.lock().stored())
    }
    async fn delete_credentials(&self) -> Result<()> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(probe) = &self.lock_probe {
            *self.delete_saw_lock_held.lock() = Some(probe.load(Ordering::SeqCst));
        }
        let gate = self.delete_gate.lock().clone();
        if let Some(gate) = gate {
            self.delete_parked.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            self.delete_released.fetch_add(1, Ordering::SeqCst);
        }
        if self.delete_fails.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorCode::Transient, "store delete failed"));
        }
        self.store.lock().pair = None;
        Ok(())
    }
    async fn on_authenticated(
        &self,
        _connection: &Connection,
        cancel: Option<crate::CancellationToken>,
    ) -> Result<()> {
        self.on_authenticated_calls.fetch_add(1, Ordering::SeqCst);
        let honors_cancel = self.on_authenticated_honors_cancel.load(Ordering::SeqCst);
        // The gate is chosen before entry is counted, so a test that sees the
        // entry knows which gate this hook waits on.
        let gate = self.on_authenticated_gate.lock().clone();
        self.on_authenticated_entered.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = gate {
            gate.notified().await;
        }
        if honors_cancel {
            // Block until the lifecycle token cancels (a concurrent removal), then
            // fail the hook the way a cancel-honoring driver would.
            if let Some(cancel) = cancel {
                cancel.cancelled().await;
            }
            return Err(Error::new(
                ErrorCode::AuthCancelled,
                "on_authenticated cancelled",
            ));
        }
        if self.on_authenticated_fails.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorCode::Internal, "hook failed"));
        }
        if self.on_authenticated_spawns_task.load(Ordering::SeqCst) {
            *self.on_authenticated_task.lock() = Some(tokio::spawn(std::future::pending()));
        }
        Ok(())
    }
}

fn oauth_bundle(expires_at: Option<SystemTime>) -> SecretBundle {
    let mut b = SecretBundle::default();
    b.fields.insert(
        "oauth".into(),
        SecretValue::OAuthToken {
            token: SecretBytes(b"access".to_vec()),
            refresh: Some(SecretBytes(b"refresh".to_vec())),
            expires_at,
        },
    );
    b
}

/// An oauth bundle whose refresh token is `name` (distinguishable lineages).
fn named_bundle(name: &str) -> SecretBundle {
    let mut b = SecretBundle::default();
    b.fields.insert(
        "oauth".into(),
        SecretValue::OAuthToken {
            token: SecretBytes(b"access".to_vec()),
            refresh: Some(SecretBytes(name.as_bytes().to_vec())),
            expires_at: None,
        },
    );
    b
}

fn marked_bundle(name: &str, sign_in_generation: u64) -> SecretBundle {
    let mut bundle = named_bundle(name);
    bundle.fields.insert(
        "oauth_sign_in_generation".into(),
        SecretValue::Bytes(SecretBytes(sign_in_generation.to_string().into_bytes())),
    );
    bundle
}

fn assert_stored_sign_in(driver: &MockDriver, credentials: &SecretBundle) {
    let stored = driver.store.lock().stored().unwrap();
    let mut expected = credentials.clone();
    if sign_in_generation_of(&stored.credentials).is_some() {
        expected.fields.insert(
            "oauth_sign_in_generation".into(),
            SecretValue::Bytes(SecretBytes(stored.generation.to_string().into_bytes())),
        );
    }
    assert_eq!(stored.credentials, expected);
}

/// The refresh-token string of every bundle `driver.refresh` was invoked with,
/// in order — the lineage of tokens the refresh path consumed (rotation tests).
fn refresh_input_tokens(driver: &MockDriver) -> Vec<String> {
    driver
        .refresh_inputs
        .lock()
        .iter()
        .map(|b| bundle_refresh(b).unwrap_or_default())
        .collect()
}

/// The refresh-token string of an oauth bundle, if any.
fn bundle_refresh(bundle: &SecretBundle) -> Option<String> {
    match bundle.fields.get("oauth") {
        Some(SecretValue::OAuthToken {
            refresh: Some(r), ..
        }) => String::from_utf8(r.0.clone()).ok(),
        _ => None,
    }
}

/// The `(client_id, client_secret)` pair an effective bundle carries, if any —
/// parsed exactly as `BrokerDriver::parse_activation_bundle` parses it, because
/// the same bundle reaches both.
fn bundle_client_credentials(bundle: &SecretBundle) -> Option<(String, String)> {
    let (SecretValue::Bytes(id), SecretValue::Bytes(secret)) = (
        bundle.fields.get("client_id")?,
        bundle.fields.get("client_secret")?,
    ) else {
        return None;
    };
    let (id, secret) = (
        String::from_utf8(id.0.clone()).ok()?,
        String::from_utf8(secret.0.clone()).ok()?,
    );
    (!id.is_empty() && !secret.is_empty()).then_some((id, secret))
}

/// The SAME-identity merge write, as `BrokerDriver::activate` issues it: a
/// `None` refresh preserves the slot (RFC 6749 §6), the M2M pair is cached when
/// the effective bundle carries one, and the identity generation does not move.
fn merge_write(credentials: &SecretBundle) -> live_cell::TokenWrite<'_> {
    live_cell::TokenWrite {
        credentials,
        refresh_policy: live_cell::RefreshPolicy::Merge,
        client_credentials: match bundle_client_credentials(credentials) {
            Some(pair) => live_cell::ClientCredentialsAction::Set(Some(pair)),
            None => live_cell::ClientCredentialsAction::Keep,
        },
        bump_identity: false,
    }
}

/// The identity-CHANGING replacement write, as `BrokerDriver::activate_replacing`
/// issues it: the refresh slot is overwritten (CLEARED when the bundle carries
/// none), the M2M pair is replaced by whatever the bundle carries (cleared when
/// it carries none, which is the interactive shape), and the identity
/// generation moves.
fn replace_write(credentials: &SecretBundle) -> live_cell::TokenWrite<'_> {
    live_cell::TokenWrite {
        credentials,
        refresh_policy: live_cell::RefreshPolicy::Replace,
        client_credentials: live_cell::ClientCredentialsAction::Set(bundle_client_credentials(
            credentials,
        )),
        bump_identity: true,
    }
}

#[async_trait]
impl CredentialTransactionSubject for MockDriver {
    async fn credential_snapshot(&self) -> CredentialSnapshot {
        self.live.snapshot()
    }
}

#[tokio::test]
async fn mock_store_checks_expectation_before_recognizing_unchanged_tokens() {
    for expected in [Expect::Absent, Expect::Generation(1), Expect::Any] {
        for occupied in [false, true] {
            for same_token in [false, true] {
                let driver = MockDriver::new();
                if occupied {
                    driver.peer_replace(named_bundle("head"));
                }
                let offered = named_bundle(if same_token { "head" } else { "successor" });
                let kind = if expected == Expect::Any {
                    WriteKind::SignIn
                } else {
                    WriteKind::Rotation
                };
                let outcome = driver
                    .persist_stored_credentials(&offered, expected, kind, 0)
                    .await
                    .unwrap();
                let conflicts = match expected {
                    Expect::Absent => occupied,
                    Expect::Generation(_) => !occupied,
                    Expect::Any => false,
                };
                if conflicts {
                    let PersistOutcome::Conflict { stored } = outcome else {
                        panic!("{expected:?}, occupied={occupied}: expected conflict");
                    };
                    assert_eq!(stored.as_ref().map(|s| s.generation), occupied.then_some(1));
                    assert_eq!(
                        stored.as_ref().and_then(|s| bundle_refresh(&s.credentials)),
                        occupied.then(|| "head".to_owned()),
                    );
                } else if occupied && same_token && expected != Expect::Any {
                    assert!(matches!(
                        outcome,
                        PersistOutcome::Unchanged { generation: 1 }
                    ));
                } else {
                    let generation = if occupied { 2 } else { 1 };
                    assert!(
                        matches!(outcome, PersistOutcome::Written { generation: g } if g == generation)
                    );
                }
                assert_eq!(driver.last_expect(), Some(expected));
                assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 1);
                let stored = driver.load_stored_credentials().await.unwrap();
                let token = if conflicts || (occupied && same_token) {
                    occupied.then(|| "head".to_owned())
                } else {
                    bundle_refresh(&offered)
                };
                assert_eq!(
                    stored.as_ref().and_then(|s| bundle_refresh(&s.credentials)),
                    token
                );
                assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
            }
        }
    }
}

#[tokio::test]
async fn mock_store_peer_replacement_and_deletion_fence_stale_writes() {
    let mut driver = MockDriver::new();
    driver.stable = Some(ConnectionId("shared".into()));
    let mut peer = MockDriver::new();
    peer.stable = driver.stable.clone();
    peer.store = driver.store.clone();
    driver.peer_replace(named_bundle("initial"));
    let held = driver.load_stored_credentials().await.unwrap().unwrap();
    peer.peer_replace(named_bundle("peer"));
    assert_eq!(driver.store_generation(), Some(2));
    for offered in [named_bundle("loser"), named_bundle("peer")] {
        let outcome = driver
            .persist_stored_credentials(
                &offered,
                Expect::Generation(held.generation),
                WriteKind::Rotation,
                0,
            )
            .await
            .unwrap();
        let PersistOutcome::Conflict {
            stored: Some(stored),
        } = outcome
        else {
            panic!("a stale generation must conflict even with the same token");
        };
        assert_eq!(stored.generation, 2);
        assert_eq!(bundle_refresh(&stored.credentials).as_deref(), Some("peer"));
    }
    peer.peer_delete();
    assert_eq!(driver.store_generation(), None);
    assert!(driver.load_stored_credentials().await.unwrap().is_none());
    assert!(matches!(
        driver
            .persist_stored_credentials(
                &named_bundle("loser"),
                Expect::Generation(2),
                WriteKind::Rotation,
                0
            )
            .await
            .unwrap(),
        PersistOutcome::Conflict { stored: None },
    ));
    assert!(matches!(
        driver
            .persist_stored_credentials(&named_bundle("new"), Expect::Absent, WriteKind::SignIn, 0)
            .await
            .unwrap(),
        PersistOutcome::Written { generation: 3 },
    ));
    assert_eq!(peer.store_generation(), Some(3));
    assert_eq!(peer.persist_calls.load(Ordering::SeqCst), 0);
    assert_eq!(peer.load_calls.load(Ordering::SeqCst), 0);
    assert!(peer.last_expect().is_none());
}

#[tokio::test]
async fn mock_store_preserves_complete_bundle_and_injected_failures_do_not_write() {
    use crate::connection::credential_conformance::activation_bundle;

    let driver = MockDriver::new();
    let bundle = activation_bundle(
        "access",
        Some("refresh"),
        Some(Duration::from_secs(60)),
        None,
    );
    // A complete bundle survives persistence and each verb counts one call.
    driver
        .persist_stored_credentials(&bundle, Expect::Any, WriteKind::SignIn, 0)
        .await
        .unwrap();
    assert_eq!(driver.last_expect(), Some(Expect::Any));
    let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
    assert_eq!(loaded.credentials.fields, bundle.fields);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 1);
    assert_eq!(driver.load_calls.load(Ordering::SeqCst), 1);
    driver.load_error.store(true, Ordering::SeqCst);
    assert_eq!(
        driver.load_stored_credentials().await.unwrap_err().code(),
        ErrorCode::Transient
    );
    driver.load_error.store(false, Ordering::SeqCst);
    driver.persist_fail_remaining.store(1, Ordering::SeqCst);
    assert_eq!(
        driver
            .persist_stored_credentials(
                &named_bundle("next"),
                Expect::Generation(1),
                WriteKind::Rotation,
                0
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::Transient,
    );
    assert_eq!(driver.store_generation(), Some(1));
    assert_eq!(
        driver
            .load_stored_credentials()
            .await
            .unwrap()
            .unwrap()
            .credentials
            .fields,
        bundle.fields
    );
    for refresh in [None, Some("")] {
        for expected in [Expect::Absent, Expect::Generation(1), Expect::Any] {
            let access_only = activation_bundle("new-access", refresh, None, None);
            assert!(matches!(
                driver
                    .persist_stored_credentials(&access_only, expected, WriteKind::Rotation, 0)
                    .await
                    .unwrap(),
                PersistOutcome::NotPersistable
            ));
            assert_eq!(driver.store_generation(), Some(1));
        }
    }
    assert!(matches!(
        driver
            .persist_stored_credentials(
                &named_bundle("next"),
                Expect::Generation(1),
                WriteKind::Rotation,
                0
            )
            .await
            .unwrap(),
        PersistOutcome::Written { generation: 2 },
    ));
}

/// The mock stands the SAME credential-transaction expectation the real drivers
/// stand — `ovstorage-plugin-broker`'s
/// `broker_driver_conforms_to_the_credential_transaction` runs this very
/// harness against `BrokerDriver`.
///
/// This is what keeps the double honest without a hand-maintained list: the
/// harness enumerates the dimensions one credential write moves, so a mock that
/// models fewer of them than the real transaction fails here rather than
/// silently making every test that uses it vacuous.
#[tokio::test]
async fn mock_driver_conforms_to_the_credential_transaction() {
    // The mock's DEFAULT `activate_replacing` is the real replacement
    // primitive, which is also the shape the lifecycle tests below run, so what
    // this certifies and what they exercise are the same transaction.
    let driver = MockDriver::new();
    assert_credential_transaction_conformance(&driver).await;
}

/// The mock's OTHER `activate_replacing` shape — the trait default, which a
/// driver whose live cell holds only the bearer legitimately takes.
///
/// It is a weaker transaction, so certifying it against the harness above would
/// be false; pinning it here states what it may omit (clearing the cached M2M
/// pair, bumping the identity generation) and what it may
/// not (splitting the fenced write). The divergence between the two shapes is
/// then written down rather than living in a flag nothing checks.
#[tokio::test]
async fn mock_driver_conforms_to_the_delegated_replacement() {
    let driver = MockDriver::new();
    driver
        .activate_replacing_delegates_to_activate
        .store(true, Ordering::SeqCst);
    assert_delegated_replacement_conformance(&driver).await;
}

fn conn(id: &str) -> Connection {
    Connection {
        id: ConnectionId(id.into()),
        backend_kind: "mock".into(),
        display_name: id.into(),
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
    }
}

fn set() -> Arc<ConnectionSet<MockDriver>> {
    Arc::new(ConnectionSet::with_defaults())
}

fn cred_error(code: ErrorCode) -> Error {
    Error::new(code, "mock auth error")
}

use ovstorage_test_log::ThreadLogs;

#[tokio::test]
async fn caller_supplied_grants_route_through_obtain_supplied() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("supplied".into());
    let state = set
        .add_connection(conn("supplied"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), 1);
    let add_notes = driver.supplied_notes.load(Ordering::SeqCst);
    assert!(add_notes > 0);

    let state = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), 2);
    let update_notes = driver.supplied_notes.load(Ordering::SeqCst);
    assert!(update_notes > add_notes);

    let outcome = set
        .probe_connection(driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(outcome, ProbeOutcome::Authenticated { .. }));
    assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), 3);
    assert_eq!(driver.validates(), 3);
    assert_eq!(driver.supplied_notes.load(Ordering::SeqCst), update_notes);

    let stored_driver = stable_driver("stored-lineage");
    stored_driver.peer_replace(oauth_bundle(None));
    // Park after obtaining the stored pair so bring-up must validate it again.
    stored_driver.push_verify(Err(cred_error(ErrorCode::Transient)));
    let stored_id = ConnectionId("stored".into());
    let state = set
        .add_connection(
            conn("stored"),
            stored_driver.clone(),
            SecretBundle::default(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::AwaitingAuth { .. }));
    assert_eq!(stored_driver.supplied_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stored_driver.validates(), 1);
    assert_eq!(stored_driver.supplied_notes.load(Ordering::SeqCst), 0);

    set.bring_up(&stored_id, true, None).await.unwrap();
    assert!(matches!(
        set.auth_state(&stored_id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(stored_driver.supplied_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stored_driver.validates(), 2);
    assert_eq!(stored_driver.supplied_notes.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supplied_credentials_are_noted_before_registration_and_store_lock() {
    let store_lock = Arc::new(ContendedRefreshLock::default());
    store_lock.contended.store(true, Ordering::SeqCst);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        store_lock.clone(),
    ));
    let driver = stable_driver("supplied-contended");
    let id = ConnectionId("supplied-contended".into());
    let bringup_lock = set.bringup_lock_for(&id);
    let guard = bringup_lock.lock().await;
    let add = tokio::spawn({
        let set = set.clone();
        let driver = driver.clone();
        async move {
            set.add_connection(conn("supplied-contended"), driver, oauth_bundle(None), None)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while set.entry(&id).is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("registration precedes the initial validation lock");
    assert!(driver.supplied_notes.load(Ordering::SeqCst) > 0);
    assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), 0);
    assert_eq!(store_lock.attempts.load(Ordering::SeqCst), 0);

    drop(guard);
    let state = tokio::time::timeout(Duration::from_secs(10), add)
        .await
        .expect("contended registration returns within the bound")
        .unwrap()
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::AwaitingAuth { .. }));
    assert!(driver.supplied_notes.load(Ordering::SeqCst) > 0);
    assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), 0);
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    set.entry(&id).unwrap().cancel.cancel();
}

#[tokio::test]
async fn bring_up_success_is_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn anonymous_validation_parks_no_refresh() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::Anonymous));
    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Anonymous));
    // An anonymous connection carries no credentials — no background refresh is
    // ever scheduled or driven (3539858972).
    assert_eq!(
        driver.refreshes(),
        0,
        "anonymous connection drives no refresh"
    );
}

#[tokio::test]
async fn credential_failure_parks_never_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let state = set
        .add_connection(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(
        state,
        ConnectionAuthState::AwaitingAuth {
            reason: crate::AuthReason::NeverAuthenticated,
            ..
        }
    ));
}

#[tokio::test]
async fn backend_failure_parks_backend_unreachable() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::Transient)));
    let state = set
        .add_connection(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(
        state,
        ConnectionAuthState::AwaitingAuth {
            reason: crate::AuthReason::BackendUnreachable,
            ..
        }
    ));
}

/// Start `n` forced bring-ups of `id` and return them queued behind one winner.
///
/// The first caller takes the single-flight lock and parks its grant on the
/// driver's obtain gate. Every later caller reaches that lock without any other
/// await, so a pending first poll proves it captured the bring-up generation it
/// compares against and queued. The gate is cleared and released before this
/// returns, so the winner's grant proceeds once the callers are polled again.
async fn queue_bring_ups_behind_parked_winner<'a>(
    set: &'a Arc<ConnectionSet<MockDriver>>,
    driver: &MockDriver,
    id: &'a ConnectionId,
    n: usize,
) -> Vec<std::pin::Pin<Box<impl std::future::Future<Output = Result<()>> + 'a>>> {
    let validates = driver.validates();
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.obtain_gate.lock() = Some(gate.clone());
    let mut callers: Vec<_> = (0..n)
        .map(|_| Box::pin(set.bring_up(id, true, None)))
        .collect();
    for (index, caller) in callers.iter_mut().enumerate() {
        assert!(
            futures::poll!(caller.as_mut()).is_pending(),
            "bring-up {index} must wait: the winner on the gate, the rest on its lock"
        );
        assert!(driver.obtain_is_parked(), "the winner's grant is parked");
    }
    assert_eq!(
        driver.validates(),
        validates + 1,
        "only the winner reached its grant"
    );
    *driver.obtain_gate.lock() = None;
    gate.notify_one();
    callers
}

#[tokio::test]
async fn bring_up_coalesces_concurrent_callers_to_one_validate() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    // Park first (auth failure), then let the next validate succeed.
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert_eq!(driver.validates(), 1);

    // Fire N concurrent forced bring-ups; the single-flight lock + under-lock
    // re-check means exactly one more validate runs.
    let callers = queue_bring_ups_behind_parked_winner(&set, &driver, &id, 8).await;
    for result in futures::future::join_all(callers).await {
        result.unwrap();
    }
    assert_eq!(driver.validates(), 2, "concurrent bring-ups coalesced");
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

#[tokio::test]
async fn cooldown_blocks_unforced_retry_without_validating() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::Transient))); // add → BackendUnreachable + cooldown
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let before = driver.validates();
    let err = set.bring_up(&id, false, None).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    assert_eq!(driver.validates(), before, "cooldown skipped validate");
    // Forced retry bypasses cooldown and validates again.
    set.bring_up(&id, true, None).await.unwrap();
    assert_eq!(driver.validates(), before + 1);
}

#[tokio::test]
async fn update_credentials_success_and_rotation_park() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // initial park
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // Good creds → Authenticated.
    let state = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    // Bad creds → CredentialsRotated park + error.
    driver.push_validate(Err(cred_error(ErrorCode::AuthExpired)));
    let err = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthExpired);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth {
            reason: crate::AuthReason::CredentialsRotated,
            ..
        }
    ));
}

#[tokio::test]
async fn repeated_failures_latch_auth_failed() {
    let config = ConnectionSetConfig {
        max_auth_attempts: 3,
        ..ConnectionSetConfig::default()
    };
    let set = Arc::new(ConnectionSet::new(config));
    let driver = Arc::new(MockDriver::new());
    for _ in 0..5 {
        driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    }
    let id = ConnectionId("c1".into());
    // add = attempt 1 (→ AwaitingAuth), then force bring-ups until the threshold.
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let _ = set.bring_up(&id, true, None).await;
    let _ = set.bring_up(&id, true, None).await;
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AuthFailed { attempts: 3, .. }
    ));
}

#[tokio::test]
async fn with_recovery_refreshes_and_retries_once() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver.push_refresh(Ok(Refreshed {
        credentials: oauth_bundle(None),
        expires_at: None,
    }));
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                // Fail the first call with a recoverable credential error; succeed the retry.
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "op retried once");
    assert_eq!(driver.refreshes(), 1, "refresh ran before retry");
}

#[tokio::test]
async fn with_recovery_permission_denied_surfaces_without_retry() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                Err(cred_error(ErrorCode::PermissionDenied))
            }
        })
        .await;
    assert_eq!(result.unwrap_err().code(), ErrorCode::PermissionDenied);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "no retry on PermissionDenied"
    );
    assert_eq!(driver.refreshes(), 0);
}

#[tokio::test]
async fn with_recovery_interactive_surfaces_without_retry() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    // AuthRequired classifies NeedsInteractive → not recoverable on the data path.
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                Err(cred_error(ErrorCode::AuthRequired))
            }
        })
        .await;
    assert_eq!(result.unwrap_err().code(), ErrorCode::AuthRequired);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(driver.refreshes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticate_succeeded_swaps_to_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // start parked
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    // Drain the interactive stream; the adapter processes Succeeded.
    let events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded {
            credentials: None,
            ..
        })
    ));
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        1,
        "interactive persistence completes before Succeeded is observable"
    );
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_refresh_fires_before_expiry() {
    let config = ConnectionSetConfig {
        refresh_skew: Duration::from_millis(10),
        // Drop the bounded-rate floor so the 50 ms TTL drives a sub-second
        // wakeup (production defaults it to 30 s).
        min_refresh_delay: Duration::from_millis(5),
        ..ConnectionSetConfig::default()
    };
    let set = Arc::new(ConnectionSet::new(config));
    let driver = Arc::new(MockDriver::new());
    let soon = SystemTime::now() + Duration::from_millis(50);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: Some(soon),
    }));
    driver.push_refresh(Ok(Refreshed {
        credentials: oauth_bundle(Some(SystemTime::now() + Duration::from_secs(3600))),
        expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
    }));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    wait_for_background_refresh(|| driver.refreshes() >= 1).await;
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

/// A credential the driver cannot renew reports no expiry and arms no
/// background refresh, whatever expiry the driver handed the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrenewable_credential_reports_no_expiry_and_never_refreshes() {
    let min_refresh_delay = Duration::from_millis(5);
    let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
        refresh_skew: Duration::from_millis(10),
        min_refresh_delay,
        ..ConnectionSetConfig::default()
    }));
    let driver = Arc::new(MockDriver::new());
    driver.renews.store(false, Ordering::SeqCst);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: Some(SystemTime::now() + Duration::from_millis(20)),
    }));
    let id = ConnectionId("c1".into());
    let added = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(
        matches!(
            added,
            ConnectionAuthState::Authenticated {
                expires_at: None,
                ..
            }
        ),
        "got {added:?}"
    );
    tokio::time::sleep(Duration::from_millis(20) + 10 * min_refresh_delay).await;
    assert_eq!(driver.refreshes(), 0);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated {
            expires_at: None,
            ..
        }
    ));
}

#[tokio::test]
async fn remove_connection_emits_and_forgets() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    assert_eq!(set.list_connections().connections.len(), 1);
    set.remove_connection(&id).await.unwrap();
    assert!(set.list_connections().connections.is_empty());
    assert!(set.remove_connection(&id).await.is_err());
}

/// C11: `probe_connection` reports the validated auth state but is
/// side-effect-free — it must NOT persist credentials, register the connection,
/// spawn refresh, or emit any `ConnectionChange`. Uses a sentinel `Added` after
/// the probe to deterministically prove nothing was emitted before it.
#[tokio::test]
async fn probe_connection_is_side_effect_free() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(oauth_bundle(None)),
        expires_at: None,
    }));
    let mut updates = set.subscribe();

    let outcome = set
        .probe_connection(driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // The probe obtained a bearer (once) and reports the resulting verdict...
    assert_eq!(driver.validates(), 1);
    assert!(matches!(outcome, ProbeOutcome::Authenticated { .. }));
    // ...but wrote NOTHING durable: no persist, no refresh, no registration.
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        0,
        "probe must not persist credentials (no store write)"
    );
    assert_eq!(driver.refreshes(), 0, "probe must not drive refresh");
    assert!(
        set.connection(&ConnectionId("c1".into())).is_none(),
        "probe must not register the connection"
    );
    assert!(set.list_connections().connections.is_empty());

    // Emit a sentinel; if the probe had emitted a change it would arrive first.
    set.add_connection(
        conn("sentinel"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    match updates.next().await {
        Some(Ok(ConnectionChange::Added(c))) => assert_eq!(
            c.id,
            ConnectionId("sentinel".into()),
            "probe must emit no ConnectionChange before the sentinel Added"
        ),
        other => panic!("expected the sentinel Added first, got {other:?}"),
    }
}

/// C11 (cont.): a probe whose validation reports interactive sign-in is required
/// surfaces `AwaitingAuth` in the returned view — again without registering or
/// emitting anything.
#[tokio::test]
async fn probe_connection_reports_awaiting_without_registering() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    let outcome = set
        .probe_connection(driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(outcome, ProbeOutcome::NeedsInteractive { .. }));
    assert!(set.connection(&ConnectionId("c1".into())).is_none());
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
}

/// Merge gate (verify→activate supersession): `verify` runs OUTSIDE the
/// cross-process lock, so a concurrent interactive success / credential update
/// can commit a NEWER identity before `activate`. The REAL driver's `activate`
/// SKIPS the merge (identity_gen advanced) but returns `Ok(())`; the SET must then
/// perform the discard itself via its post-`activate` identity_gen recheck,
/// rather than `set_state`-ing the now-stale bundle onto the entry. This test
/// drives the mock the same way the real driver behaves (activate returns Ok on
/// mismatch, installs nothing) and asserts the set-side discard.
#[tokio::test]
async fn verify_to_activate_supersession_discards_stale_grant() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("stale")),
        expires_at: None,
    }));
    // A concurrent identity change lands DURING verify, bumping identity_gen
    // past the value captured at grant start.
    driver.verify_bumps_identity.store(true, Ordering::SeqCst);

    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // activate was ATTEMPTED (and returned Ok while skipping the install, like the
    // real driver); the SET's post-activate identity_gen recheck then DISCARDED
    // the grant, so nothing landed on the live cell and the entry did NOT commit
    // the stale bundle as Authenticated.
    assert_eq!(driver.activates(), 1, "activate is attempted after verify");
    assert!(
        driver.installed().is_none(),
        "a superseded activate installs nothing on the live cell (Ok, skipped)"
    );
    assert!(
        !matches!(state, ConnectionAuthState::Authenticated { .. }),
        "the set-side identity_gen recheck discards the stale grant — not Authenticated"
    );
    // NB: `entry.credentials` is not asserted here — in a REAL supersession the
    // winning concurrent interactive/credential-update commit bumps `cred_gen`,
    // so the in-grant memory commit is skipped and the winner's bundle stands.
    // This synthetic test bumps only `identity_gen` (via `verify_bumps_identity`)
    // with no real winner committing to the entry, so the set-side credential
    // slot is not a meaningful signal here — the live-cell + auth_state discard is.
}

/// REGRESSION GUARD: an explicit-cred `Lineage::Fresh` commit through a
/// driver whose `activate_replacing` BUMPS `identity_gen` on a successful
/// commit (the broker's shape) must still reach `Authenticated` set-side — bump
/// `cred_gen`, fire `on_authenticated`, and land the bundle on the live cell.
///
/// The prior fix gated the set-side write on a post-activate
/// `identity_gen() != expected` re-read. For the merge path that held, but the
/// replace path bumps `identity_gen` ITSELF, so the re-read saw G+1 != G and
/// early-returned — dropping the WHOLE set-side write on every `Fresh` broker
/// commit. No `ConnectionSet`-level test exercised a bumping `activate_replacing`,
/// so it hid. This drives exactly that shape; it FAILS on the pre-fix code (stays
/// `Anonymous`, `on_authenticated` never fires) and passes once the set gates on
/// the fenced-install committed-flag instead.
#[tokio::test]
async fn fresh_lineage_bumping_activate_replacing_reaches_authenticated_setside() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    // The driver replaces-and-bumps on an explicit-cred commit, like the broker's
    // `replace_tokens_and_client_credentials_if_identity_unchanged` — the mock's
    // default shape.
    let id = ConnectionId("c1".into());

    // Explicit creds → `Lineage::Fresh` → `activate_replacing`.
    let state = set
        .add_connection(conn("c1"), driver.clone(), named_bundle("explicit"), None)
        .await
        .unwrap();

    // The fenced install committed (identity_gen was uncontended), so the set-side
    // write must proceed IN FULL despite the driver's own G→G+1 bump.
    assert!(
        matches!(state, ConnectionAuthState::Authenticated { .. }),
        "a Fresh commit through a bumping activate_replacing must reach Authenticated"
    );
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ),
        "the entry is Authenticated set-side"
    );
    assert_eq!(
        driver.on_authenticateds(),
        1,
        "the on_authenticated hook fires on the authenticated commit"
    );
    assert!(
        driver.installed().is_some(),
        "the replacement bundle landed on the live cell"
    );
    // The driver bumped identity_gen itself (its legitimate self-bump).
    assert_eq!(
        driver.identity_gen(),
        1,
        "the replace commit bumped identity_gen"
    );
    // cred_gen advanced past its initial 0 — the set-side credential swap ran.
    assert_eq!(
        set.entry(&id).unwrap().state.lock().cred_gen,
        1,
        "the set-side credential swap bumped cred_gen"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("explicit"),
        "the entry holds the explicit bundle set-side"
    );
}

/// Companion to the regression guard above: a GENUINE racing winner (the fenced
/// install does NOT commit because a concurrent identity change already bumped
/// `identity_gen` past the grant's captured generation) must still DISCARD
/// set-side. Here `verify_bumps_identity` lands the winner's bump DURING the
/// verify window, so `activate_replacing`'s fence fails → reports NOT committed →
/// the set drops the write. This proves the committed-flag gate did not simply
/// disable the supersession fence.
#[tokio::test]
async fn fresh_lineage_racing_winner_still_discards_setside() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    // A concurrent identity change lands DURING verify, past the captured gen.
    driver.verify_bumps_identity.store(true, Ordering::SeqCst);
    let id = ConnectionId("c1".into());

    let state = set
        .add_connection(conn("c1"), driver.clone(), named_bundle("stale"), None)
        .await
        .unwrap();

    assert_eq!(driver.activates(), 1, "activate_replacing is attempted");
    assert!(
        driver.installed().is_none(),
        "a stale-fenced replace installs nothing on the live cell"
    );
    assert!(
        !matches!(state, ConnectionAuthState::Authenticated { .. }),
        "a genuinely superseded Fresh grant discards set-side — not Authenticated"
    );
    assert_eq!(
        driver.on_authenticateds(),
        0,
        "the hook never fires for a discarded grant"
    );
    assert_eq!(
        set.entry(&id).unwrap().state.lock().cred_gen,
        0,
        "no set-side credential swap ran for a discarded grant"
    );
}

/// secret store-arm `identity_gen` recheck asymmetry (`commit_authenticated` ~1182):
/// the post-`activate` recheck `matches!(lineage, Lineage::Stored) && identity_gen
/// != expected` fires on the MERGE (`Lineage::Stored`) arm but NOT on the REPLACE
/// (`Lineage::Fresh`) arm. The asymmetry is deliberate: `Fresh`'s `activate_replacing`
/// self-bumps `identity_gen` on its own successful commit, so rechecking it would
/// false-discard the driver's OWN legitimate bump; `secret store`'s `activate` merge does
/// NOT self-bump, so an advanced `identity_gen` after it committed `Ok(true)` can only
/// be a racing interactive winner — which the arm must discard rather than commit a
/// stale merge over the newer identity. Both arms are driven with the SAME condition —
/// `activate`/`activate_replacing` returns `Ok(true)` AND bumps `identity_gen` as it
/// commits — so only the lineage differs.
#[tokio::test]
async fn keyring_arm_identity_recheck_discards_while_fresh_self_bump_lands() {
    // ---- Arm K (secret store / merge): the recheck FIRES → the merge is DISCARDED. --
    {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        // A persisted stored head + EMPTY supplied creds → warm-continue
        // `Lineage::Stored` → `activate` (the merge arm).
        driver.peer_replace(named_bundle("head"));
        // The merge commits `Ok(true)` but bumps identity_gen as it returns —
        // modeling a racing interactive winner landing in the commit→guard window.
        driver.activate_bumps_identity.store(true, Ordering::SeqCst);
        let id = ConnectionId("c1".into());

        let state = set
            .add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();

        // The merge installed on the live cell and bumped identity_gen (proving it
        // returned `Ok(true)` — the discard came from the set-side recheck at ~1182,
        // NOT the `activate` supersession fence, which would have returned `Ok(false)`
        // and left identity_gen at 0).
        assert_eq!(
            driver.activates(),
            1,
            "the secret store merge activate is attempted"
        );
        assert_eq!(
            driver.identity_gen(),
            1,
            "the merge committed Ok(true) and bumped identity_gen (recheck path, not the activate fence)",
        );
        // Set-side: the secret store recheck saw identity_gen advanced and DISCARDED — no
        // authenticated commit, no cred_gen bump, hook never fired.
        assert!(
            !matches!(state, ConnectionAuthState::Authenticated { .. }),
            "the secret store-arm recheck discards a merge whose identity advanced — not Authenticated",
        );
        assert!(
            !matches!(
                set.auth_state(&id).unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ),
            "the entry is not Authenticated set-side",
        );
        assert_eq!(
            set.entry(&id).unwrap().state.lock().cred_gen,
            0,
            "no set-side credential swap ran for the discarded merge",
        );
        assert_eq!(
            driver.on_authenticateds(),
            0,
            "the on_authenticated hook never fires for a discarded merge",
        );
    }

    // ---- Arm F (Fresh / replace): the recheck MUST NOT fire → the commit LANDS. -
    {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        // Explicit supplied creds → `Lineage::Fresh` → `activate_replacing`, whose
        // successful commit self-bumps identity_gen (the broker replace shape,
        // and the mock's default).
        let id = ConnectionId("c1".into());

        let state = set
            .add_connection(conn("c1"), driver.clone(), named_bundle("explicit"), None)
            .await
            .unwrap();

        // Same "commit Ok(true) + bump identity_gen" condition as Arm K, but the
        // Fresh arm does NOT recheck — so the commit LANDS despite the self-bump.
        assert_eq!(
            driver.identity_gen(),
            1,
            "the replace commit self-bumped identity_gen",
        );
        assert!(
            matches!(state, ConnectionAuthState::Authenticated { .. }),
            "a Fresh commit whose activate self-bumps identity_gen must LAND (no Fresh recheck)",
        );
        assert_eq!(
            set.entry(&id).unwrap().state.lock().cred_gen,
            1,
            "the set-side credential swap ran (cred_gen advanced)",
        );
        assert_eq!(
            driver.on_authenticateds(),
            1,
            "the on_authenticated hook fires on the landed Fresh commit",
        );
    }
}

/// A backend `verify` REJECTION of an already-obtained bearer parks the
/// connection with no live-cell install — the rotated successor is already
/// durable (persisted under the lock in `obtain_and_persist`), so there is
/// nothing to roll back, and `activate` never runs.
#[tokio::test]
async fn verify_rejection_parks_without_installing() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("rotated")),
        expires_at: None,
    }));
    driver.push_verify(Err(cred_error(ErrorCode::AuthRequired)));

    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "a verify rejection parks the connection"
    );
    assert_eq!(
        driver.activates(),
        0,
        "a rejected bearer is never activated onto the live cell"
    );
    assert!(driver.installed().is_none());
}

/// A [`CrossProcessRefreshLock`] that flips a shared "held" flag around its
/// critical section, so a driver can observe whether the lock was held when a
/// given verb ran. Counts acquisitions and rejects a nested acquisition instead
/// of hanging on the non-reentrant mutex. Tests use one caller at a time.
struct HeldProbeLock {
    acquisitions: AtomicUsize,
    serial: std::sync::Mutex<()>,
    held: Arc<std::sync::atomic::AtomicBool>,
}

impl crate::connection::set::CrossProcessRefreshLock for HeldProbeLock {
    fn with_lock(
        &self,
        _backend_kind: &str,
        _stable: &ConnectionId,
        _freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome> {
        self.acquisitions.fetch_add(1, Ordering::SeqCst);
        let _guard = self
            .serial
            .try_lock()
            .expect("probe lock reacquired while held");
        self.held.store(true, Ordering::SeqCst);
        let outcome = run();
        self.held.store(false, Ordering::SeqCst);
        outcome.map(|()| RefreshLockOutcome::Ran)
    }
}

/// Hazard: `verify` runs OUTSIDE the stable-keyed cross-process lock. `obtain`
/// (the grant, which can rotate a one-time refresh token) is serialized under the
/// lock so peers never consume the same token; `verify` — potentially a slow
/// backend round-trip — must NOT hold the lock, or one process's probe stalls
/// every peer's grant. An instrumented lock exposes its held-state; the driver
/// samples it inside each verb.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_runs_outside_cross_process_lock() {
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lock = Arc::new(HeldProbeLock {
        acquisitions: AtomicUsize::new(0),
        serial: std::sync::Mutex::new(()),
        held: held.clone(),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-Z".into()));
    d.lock_probe = Some(held.clone());
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    // Default obtain → Bearer, default verify → Ok: bring-up reaches both verbs.
    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::Authenticated { .. }),
        "bring-up authenticates so both obtain and verify ran"
    );
    assert_eq!(
        *driver.obtain_saw_lock_held.lock(),
        Some(true),
        "obtain (the token-rotating grant) must run UNDER the cross-process lock"
    );
    assert_eq!(
        *driver.verify_saw_lock_held.lock(),
        Some(false),
        "verify must run OUTSIDE the cross-process lock — a slow probe cannot stall peers"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_initiated_delete_runs_under_the_cross_process_lock() {
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lock = Arc::new(HeldProbeLock {
        acquisitions: AtomicUsize::new(0),
        serial: std::sync::Mutex::new(()),
        held: held.clone(),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("locked-delete".into()));
    d.lock_probe = Some(held.clone());
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("stored"), None)
        .await
        .unwrap();
    assert!(driver.store.lock().pair.is_some());
    let before = lock.acquisitions.load(Ordering::SeqCst);

    set.remove_connection(&id).await.unwrap();

    assert_eq!(lock.acquisitions.load(Ordering::SeqCst), before + 1);
    assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
    assert!(!held.load(Ordering::SeqCst));
    assert_eq!(driver.deletes(), 1);
    assert!(driver.store.lock().pair.is_none());
    assert!(!set.is_registered(&id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_stored_lineage_obtain_purges_without_reacquiring_the_lock() {
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lock = Arc::new(HeldProbeLock {
        acquisitions: AtomicUsize::new(0),
        serial: std::sync::Mutex::new(()),
        held: held.clone(),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("locked-rejection".into()));
    d.lock_probe = Some(held.clone());
    let driver = Arc::new(d);
    driver.peer_replace(named_bundle("rejected"));
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("c1".into());

    let state = set
        .add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();

    assert!(matches!(state, ConnectionAuthState::AwaitingAuth { .. }));
    assert_eq!(lock.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(*driver.obtain_saw_lock_held.lock(), Some(true));
    assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
    assert!(!held.load(Ordering::SeqCst));
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.deletes(), 1);
    assert!(driver.store.lock().pair.is_none());
    assert!(bundle_refresh(&set.credentials(&id).unwrap()).is_none());
}

/// Merge gate, `cred_gen` path (Stage A covered the `identity_gen` path): `verify`
/// runs outside the cross-process lock, so a concurrent interactive `Succeeded`
/// commit can swap a NEWER lineage into the entry (bumping `cred_gen`) before the
/// grant's `activate`. `commit_authenticated` is fenced on the `cred_gen`
/// captured at grant start — a bump during the verify window makes it DISCARD the
/// stale grant rather than regress the entry to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_to_activate_cred_gen_supersession_discards_stale_grant() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Register parked (obtain reports interactive) so a forced bring_up drives a
    // fresh obtain→verify→commit we can hold in the verify window.
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // The forced bring_up obtains a "stale" bearer, then BLOCKS in verify.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.verify_gate.lock() = Some(gate.clone());
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("stale")),
        expires_at: None,
    }));
    // A concurrent interactive success commits a NEWER lineage (bumps cred_gen).
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("interactive")),
    })]);

    let s1 = set.clone();
    let id1 = id.clone();
    let bring = tokio::spawn(async move { s1.bring_up(&id1, true, None).await });
    // Wait until the bring_up grant is parked in its verify window.
    while driver.verifies() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Interactive success commits `interactive` (lock-free), bumping cred_gen past
    // the value the bring_up captured at grant start.
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "the interactive commit lands while the bring_up grant is still in verify"
    );
    // Release verify → the bring_up's commit sees cred_gen advanced and DISCARDS.
    gate.notify_one();
    let _ = bring.await.unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "a cred_gen-superseded grant must not overwrite the interactive commit"
    );
    assert_eq!(
        driver
            .installed()
            .as_ref()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("interactive"),
        "the stale bearer was discarded before activate — the live cell still \
         holds what the interactive winner installed",
    );
}

/// M2M set-side resurrection guard: a superseded M2M (client_credentials)
/// grant must NOT re-cache its client_credentials identity into `entry.credentials`
/// set-side — a `set_state` of the stale M2M bundle would durably resurrect the old
/// identity on the next persist. A concurrent interactive winner commits a newer
/// lineage while the M2M grant is held in verify; when released, the M2M grant's
/// atomic recheck sees cred_gen advanced and DISCARDS, so the set-side credentials
/// hold the winner's identity, never the M2M pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_m2m_grant_does_not_resurrect_client_credentials_setside() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Register parked so a forced bring_up drives a fresh M2M obtain→verify→commit.
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // The forced bring_up obtains the M2M (client_credentials) bearer, then BLOCKS
    // in verify.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.verify_gate.lock() = Some(gate.clone());
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("m2m-client-creds")),
        expires_at: None,
    }));
    // A concurrent interactive success commits a NEWER identity (bumps cred_gen).
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("interactive")),
    })]);

    let s1 = set.clone();
    let id1 = id.clone();
    let bring = tokio::spawn(async move { s1.bring_up(&id1, true, None).await });
    while driver.verifies() == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // The interactive winner commits `interactive` while the M2M grant is still in
    // verify — bumping cred_gen past the value the M2M grant captured at grant start.
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "the interactive commit lands while the M2M grant is still in verify"
    );

    // Release verify → the M2M grant's atomic recheck sees cred_gen advanced and
    // DISCARDS: it must NOT re-cache the client_credentials identity set-side.
    gate.notify_one();
    let _ = bring.await.unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "a superseded M2M grant must not resurrect the client_credentials identity set-side",
    );
}

/// Obtain-side durable resurrection guard: the SET-SIDE recheck in
/// `commit_authenticated` is not enough on its own — `obtain_and_persist` commits
/// the rotated successor to memory AND persists it to the secret store UNDER the
/// cross-process lock, BEFORE `verify`/`commit_authenticated` run. If that
/// in-lock commit is fenced on `cred_gen` alone, a concurrent interactive
/// `Succeeded { credentials: None }` winner — which installs a new live-cell
/// identity, bumping ONLY the driver's `identity_gen`, and hands back NO bundle so
/// nothing bumps `cred_gen` — slips through: the superseded M2M
/// `client_credentials` identity is durably resurrected in BOTH memory and the
/// store, and `commit_authenticated`'s later set-side discard cannot undo the
/// store write. The dual-generation fence makes `obtain_and_persist` discard the
/// grant WHOLE (no memory write, no persist) when identity_gen advanced mid-grant.
#[tokio::test]
async fn superseded_m2m_obtain_grant_no_durable_resurrection_in_memory_or_keyring() {
    // The store (and memory) start on the winner's lineage "winner"; the
    // superseded M2M grant must leave both untouched.
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("winner")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-M2M".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());

    // Register parked (obtain reports interactive), WITHOUT bumping identity, so a
    // forced bring-up drives a fresh M2M obtain we then supersede.
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    set.add_connection(conn("c1"), driver.clone(), named_bundle("winner"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();

    // The forced bring-up obtains the M2M client_credentials bearer; DURING the
    // obtain grant window a concurrent interactive `Succeeded { None }` winner
    // installs a new live-cell identity (bumps ONLY identity_gen, not cred_gen).
    driver.obtain_bumps_identity.store(true, Ordering::SeqCst);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("m2m-client-creds")),
        expires_at: None,
    }));
    let persist_before = driver.persist_calls.load(Ordering::SeqCst);

    // The grant is superseded (identity_gen advanced) → it stays parked; a parked
    // silent bring-up returns Err, which is expected here.
    let _ = set.bring_up(&id, true, None).await;

    // Discarded WHOLE: nothing re-cached the superseded M2M identity.
    assert_ne!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("m2m-client-creds"),
        "a superseded M2M obtain grant must not resurrect client_credentials in memory",
    );
    assert_ne!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("m2m-client-creds"),
        "a superseded M2M obtain grant must not persist client_credentials to the secret store",
    );
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persist_before,
        "the discarded grant performs NO store write (discarded before persist)",
    );
    assert!(
        !entry.state.lock().persist_debt,
        "a discarded grant never latches persist_debt",
    );
    // Memory and the secret store both still hold the winner's lineage — unregressed.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("winner"),
        "memory still holds the winner's lineage",
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("winner"),
        "the secret store still holds the winner's lineage",
    );
}

/// Locked-refresh identity-only supersession guard: a LOCKED cross-process
/// refresh whose secret persist FAILS must NOT latch `persist_debt` when the
/// grant was superseded by a concurrent interactive `Succeeded { None }` winner
/// (which bumps ONLY the driver's `identity_gen`, not `cred_gen`). With the in-lock
/// commit + persist fenced on `cred_gen` alone, that identity-only winner slips
/// through: the successor is committed to memory and the persist failure latches a
/// SPURIOUS `persist_debt`, pinning the entry to a divergent in-memory lineage and
/// skipping the coalesced keyring-head reload — a cross-process consumed-token
/// replay vector. The dual-generation fence discards the refresh WHOLE (no memory
/// write, no persist, no debt): memory == store == the winner's lineage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_locked_refresh_with_persist_failure_does_not_latch_debt() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-FA-id".into()));
    d.store = store.clone();
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("c1".into());

    // Clean bring-up: authenticate on "r0" (memory + store), NOT debted.
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("r0")),
        expires_at: None,
    }));
    set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert!(
        !entry.state.lock().persist_debt,
        "a clean bring-up is not debted"
    );
    let persist_before = driver.persist_calls.load(Ordering::SeqCst);

    // Arm a sustained keyring-persist failure AND an identity-only supersession
    // mid-refresh, then drive a data-path recovery: ONE locked refresh grant
    // reloads "r0", rotates to "r0+", and — because identity_gen advanced mid-grant
    // — the dual-gen fence DISCARDS it whole (no memory write, no persist attempt).
    driver.persist_fail_remaining.store(3, Ordering::SeqCst);
    driver.refresh_bumps_identity.store(true, Ordering::SeqCst);
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await;
    assert_eq!(
        result.unwrap(),
        "ok",
        "the recovery retried the op after the refresh"
    );

    // The superseded refresh is discarded WHOLE: NO spurious persist_debt.
    assert!(
        !entry.state.lock().persist_debt,
        "a superseded refresh whose persist fails must NOT latch persist_debt",
    );
    // Memory and store both still hold the winner's lineage "r0" — the divergent
    // successor "r0+" was never committed anywhere.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0"),
        "memory is not pinned to the divergent superseded successor",
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the secret store still holds the winner's lineage (no persist of the dead successor)",
    );
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persist_before,
        "the discarded refresh attempted NO store write",
    );
    assert_eq!(
        driver.persist_fail_remaining.load(Ordering::SeqCst),
        3,
        "the persist-failure budget is untouched — persist was never attempted",
    );
    assert_eq!(
        refresh_input_tokens(&driver),
        vec!["r0".to_string()],
        "the locked refresh consumed the reloaded head r0 exactly once",
    );
}

/// record_refreshed identity fence (unlocked path): on the unlocked refresh
/// fallback (`refresh_from_head`), `record_refreshed` is the site that commits the
/// successor to memory and persists it. It discards a result whose `cred_gen`
/// moved; it must ALSO discard one whose `identity_gen` moved — a concurrent
/// interactive `Succeeded { None }` winner (identity-only) must not let a refresh
/// successor clobber the winner's identity in memory or the secret store.
#[tokio::test]
async fn superseded_refresh_by_identity_gen_discarded_in_record_refreshed() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Clean bring-up on "r0" (default obtain returns the input bearer).
    set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    let persist_before = driver.persist_calls.load(Ordering::SeqCst);

    // A data-path recovery drives one refresh (hostless fallback →
    // `refresh_from_head`); the rotating IdP mints "r0+" but a concurrent
    // interactive `Succeeded { None }` winner bumps ONLY identity_gen mid-refresh.
    driver.rotate_refresh.store(true, Ordering::SeqCst);
    driver.refresh_bumps_identity.store(true, Ordering::SeqCst);
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert_eq!(driver.refreshes(), 1, "exactly one refresh ran");

    // `record_refreshed` saw identity_gen advanced → DISCARDED: no set_state, no
    // fallback persist. Memory stays on the winner's "r0"; auth_state unchanged.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0"),
        "an identity-superseded refresh must not clobber the winner's identity in memory",
    );
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persist_before,
        "record_refreshed performed NO fallback persist for the discarded successor",
    );
    assert!(
        matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "the connection is still Authenticated (the discard left state untouched)",
    );
}

/// Residual driver-side live-cell fence: a driver's `refresh` commits
/// its freshly-minted bearer onto the LIVE cell fenced on the identity generation
/// the `ConnectionSet` CAPTURED at grant start — the value the set THREADS into
/// `refresh(.., expected_gen)` — NOT one the driver re-captures at its own entry.
/// The residual window this closes: an interactive sign-in bumps `identity_gen` in
/// the gap between the set's capture and the driver's commit (widened by the set's
/// cross-process lock + keyring-head reload). A driver re-capturing its own gen at
/// entry would see the bump ALREADY folded in, so its `install_if_identity_unchanged`
/// fence would pass and clobber the live cell with the PRIOR identity's token — a
/// transient wrong-principal bearer. Threading the set's pre-grant capture makes the
/// fence see the gen advanced and DISCARD. Mirrors the broker's
/// `install_tokens_if_identity_unchanged` via the mock's `refresh_commits_live`.
#[tokio::test]
async fn refresh_live_cell_install_fenced_on_set_captured_identity_gen() {
    // ---- Arm A: the residual race — the fenced install MUST be skipped. -------
    {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        let id = ConnectionId("c1".into());
        // Clean bring-up on "r0"; `activate` seeds the live cell with the r0 bundle.
        set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
            .await
            .unwrap();

        // Model a driver that commits to the live cell fenced on the passed
        // `expected_gen`, AND a concurrent interactive winner that installs its
        // "interactive" identity and bumps `identity_gen` in the capture→commit
        // gap. The set captured the PRE-bump gen and threaded it into `refresh`,
        // so the driver's fenced install sees the gen advanced and SKIPS.
        driver.rotate_refresh.store(true, Ordering::SeqCst);
        driver.refresh_commits_live.store(true, Ordering::SeqCst);
        driver.refresh_bumps_identity.store(true, Ordering::SeqCst);
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = attempts.clone();
        let result: Result<&str> = set
            .with_recovery(&id, || {
                let a = a.clone();
                async move {
                    if a.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(cred_error(ErrorCode::AuthExpired))
                    } else {
                        Ok("ok")
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap(), "ok");
        assert_eq!(driver.refreshes(), 1, "exactly one refresh ran");
        // The live cell keeps the interactive winner's identity — the refresh's
        // stale-identity minted successor "r0+" was NOT installed.
        assert_eq!(
            bundle_refresh(&driver.installed().unwrap()).as_deref(),
            Some("interactive"),
            "the fenced live-cell install must be SKIPPED: an interactive winner that \
             bumped identity_gen in the capture→commit gap keeps the live cell",
        );
    }

    // ---- Arm B: positive control — with NO racing bump the fence PASSES. ------
    {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
            .await
            .unwrap();
        // Same live-cell-committing driver, but NO concurrent identity bump: the
        // set-captured gen still matches at commit, so the fence PASSES and the
        // freshly-minted successor lands on the live cell. Proves the fence is
        // gen-sensitive, not an unconditional skip.
        driver.rotate_refresh.store(true, Ordering::SeqCst);
        driver.refresh_commits_live.store(true, Ordering::SeqCst);
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = attempts.clone();
        let result: Result<&str> = set
            .with_recovery(&id, || {
                let a = a.clone();
                async move {
                    if a.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(cred_error(ErrorCode::AuthExpired))
                    } else {
                        Ok("ok")
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap(), "ok");
        assert_eq!(driver.refreshes(), 1, "exactly one refresh ran");
        assert_eq!(
            bundle_refresh(&driver.installed().unwrap()).as_deref(),
            Some("r0+"),
            "with no racing identity bump the set-captured fence passes and the \
             refresh-minted successor is installed on the live cell",
        );
    }
}

/// record_refreshed `!persisted` fallback guard: when the dual-generation
/// recheck FAILS — a concurrent interactive winner committed a newer lineage
/// set-side (its `set_state` bumped cred_gen) while the refresh grant was in
/// flight — `record_refreshed` must discard the superseded successor BEFORE the
/// unlocked fallback persist, so the dead successor is never written OVER the
/// winner's durable lineage. Here the winner is driven to COMPLETION while the
/// refresh is held in its gate, so the recheck deterministically sees cred_gen
/// advanced: the atomic guard's early return skips BOTH the set-side write and the
/// fallback persist. (Complements `superseded_refresh_by_identity_gen_discarded_in_record_refreshed`,
/// which drives the same discard via `identity_gen` on a hostless store.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_refresh_no_fallback_persist_over_interactive_winner() {
    // Shared secret store starts on the bring-up lineage "r0".
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-R".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    // Bring-up holds the unchanged stored generation, so recovery reaches
    // the grant gate instead of adopting a peer replacement.
    assert_eq!(driver.store_generation(), Some(1));

    // A data-path recovery drives one unlocked refresh (no lock provider →
    // `refresh_from_head`, `persisted == false`): the rotating IdP mints "r0+" but
    // the grant BLOCKS in `refresh` on the gate.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.rotate_refresh.store(true, Ordering::SeqCst);
    // The interactive winner commits a NEWER lineage (its `set_state` bumps cred_gen).
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("interactive")),
    })]);

    let s1 = set.clone();
    let id1 = id.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let recover = tokio::spawn(async move {
        s1.with_recovery(&id1, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await
    });
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    // Drive the interactive winner to COMPLETION while the refresh is still gated,
    // so its `set_state` bumps cred_gen BEFORE `record_refreshed` runs its recheck.
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "the interactive winner committed while the refresh is still gated",
    );

    // Release the gate → `record_refreshed`'s recheck sees cred_gen advanced and
    // DISCARDS before the fallback persist.
    gate.notify_one();
    let _ = recover.await.unwrap();

    // Set-side memory holds the winner (never regressed to "r0+"), and the dead
    // successor was NEVER persisted over the winner's durable lineage.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "a superseded refresh successor must not regress the set-side credentials",
    );
    assert_ne!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0+"),
        "the discarded refresh successor must NOT be persisted over the winner",
    );
    assert!(
        matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "the connection stays Authenticated on the winner's commit",
    );
}

/// A rotation successor survives a rejected verification in memory and in the
/// store. The next bring-up grants from that successor without replaying its
/// consumed predecessor, then converges the stored, cached, and live credentials.
#[tokio::test]
async fn bring_up_after_verify_failure_converges_lineage_no_replay() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let grant_log = Arc::new(Mutex::new(Vec::new()));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-C".into()));
    d.store = store.clone();
    d.shared_grant_log = Some(grant_log.clone());
    // The grant only rotates its input; ConnectionSet owns the conditional
    // durable write before verification.
    d.rotate_grants.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());

    // First bring-up: warm-continue reloads "r0"; the seed grant rotates it to
    // "r0+" and persists it — but the backend REJECTS the bearer (verify fails).
    driver.push_verify(Err(cred_error(ErrorCode::AuthRequired)));
    let state = set
        .add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "a verify rejection at bring-up parks the connection"
    );
    assert_eq!(driver.verifies(), 1);
    // The rotated successor is durable; nothing landed on the live cell.
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0+"),
        "the consumed rotation's successor survives the verify rejection in the secret store"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+"),
        "the consumed rotation's successor also survives in memory"
    );
    assert!(driver.installed().is_none());

    // Second bring-up (forced): reload the persisted head "r0+", grant its
    // successor "r0++", and verify succeeds.
    set.bring_up(&id, true, None).await.unwrap();
    assert_eq!(driver.verifies(), 2);

    // Convergence: store, entry memory, and the live cell all hold "r0++".
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0++"),
        "the secret store holds the successor"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0++"),
        "the entry's in-memory creds hold the successor"
    );
    assert_eq!(
        bundle_refresh(&driver.installed().unwrap()).as_deref(),
        Some("r0++"),
        "the live cell holds the successor"
    );
    // No refresh token was ever consumed twice — a duplicate here is the
    // reuse-detection footgun the head-reload prevents.
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string(), "r0+".to_string()],
        "each refresh token consumed exactly once; the predecessor was never replayed"
    );
}

/// Persist-debt (Brian's design §6): when a rotation successor is committed to
/// memory but the secret persist FAILS (all retries), the entry latches
/// `persist_debt`, keeping the in-memory successor authoritative while the
/// store is stranded on the pre-rotation predecessor. A later secret store-lineage
/// bring-up must then NOT reload the stale stored head (`load_stored_credentials` is
/// skipped) and must grant the in-memory successor — never the consumed
/// predecessor (a duplicate in the shared grant log would be the IdP
/// reuse-detection footgun). A subsequent SUCCESSFUL persist retires the debt,
/// after which the normal head-reload resumes.
#[tokio::test]
async fn persist_failure_marks_debt_skips_reload_and_retires() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let grant_log = Arc::new(Mutex::new(Vec::new()));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-C".into()));
    d.store = store.clone();
    d.shared_grant_log = Some(grant_log.clone());
    // `obtain` rotates the passed-in base (no store reload, no self-persist), so
    // the set's `obtain_and_persist` is the sole secret-store writer.
    d.rotate_grants.store(true, Ordering::SeqCst);
    // Fail the FIRST rotation grant's persist for all 3 debt-policy attempts, then
    // let every later persist succeed.
    d.persist_fail_remaining.store(3, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());

    // --- Setup: a warm-continue grant rotates "r0" -> "r0+" (verify succeeds, so
    // memory commits the successor) but its secret persist FAILS every retry.
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert!(
        entry.state.lock().persist_debt,
        "an exhausted secret persist latches persist-debt"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+"),
        "the in-memory successor is authoritative"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the secret store is stranded on the pre-rotation predecessor"
    );
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string()],
        "the setup grant consumed r0 exactly once"
    );

    // Simulate the access token expiring so a later silent bring-up re-grants
    // (the production trigger for the stranded-store replay this closes). Park
    // does not touch `credentials`/`persist_debt`, so the divergence persists.
    set.park(&entry, AuthReason::NeverAuthenticated, None);

    // --- Bring-up A: while debted, the secret store head is NOT reloaded and the grant
    // runs on the in-memory successor "r0+" (-> "r0++"). The successful persist
    // here (fail counter now exhausted) also RETIRES the debt.
    let loads_before_a = driver.loads();
    set.bring_up(&id, true, None).await.unwrap();
    assert_eq!(
        driver.loads(),
        loads_before_a,
        "no stored head reload while debted (bring_up + obtain_and_persist both skip it)"
    );
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string(), "r0+".to_string()],
        "the grant consumed the in-memory successor r0+, NOT a replayed stale store r0"
    );
    assert!(
        !entry.state.lock().persist_debt,
        "a successful persist retires the debt"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0++"),
        "the retiring persist converges the secret store onto the successor"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0++"),
        "memory holds the successor"
    );

    // --- Bring-up B: with the debt retired, the normal stored head reload
    // resumes (a fresh `load_stored_credentials`) and the grant consumes the persisted
    // head "r0++".
    set.park(&entry, AuthReason::NeverAuthenticated, None);
    let loads_before_b = driver.loads();
    set.bring_up(&id, true, None).await.unwrap();
    assert!(
        driver.loads() > loads_before_b,
        "head reload resumes once the debt is retired"
    );
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string(), "r0+".to_string(), "r0++".to_string()],
        "each refresh token consumed exactly once across the whole sequence"
    );
}

/// A consuming grant commits the rotated successor to in-memory
/// `entry.credentials` as part of the grant transaction — BEFORE persist and
/// REGARDLESS of the later `verify` outcome. So a verify REJECTION combined with a
/// sustained persist failure does not STRAND the successor: memory holds it
/// (debt set), the secret store is stranded on the consumed predecessor, and the NEXT
/// grant consumes the in-memory successor — never replaying the predecessor into
/// IdP reuse-detection.
#[tokio::test]
async fn verify_failure_with_persist_failure_keeps_successor_in_memory() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let grant_log = Arc::new(Mutex::new(Vec::new()));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-D4".into()));
    d.store = store.clone();
    d.shared_grant_log = Some(grant_log.clone());
    // `obtain` rotates the passed-in base (no store reload, no self-persist), so
    // the set's `obtain_and_persist` is the sole secret-store writer.
    d.rotate_grants.store(true, Ordering::SeqCst);
    // The bring-up grant's persist fails all 3 debt-policy attempts.
    d.persist_fail_remaining.store(3, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());

    // Warm-continue: obtain rotates r0 -> r0+ (committed to memory by the grant),
    // its secret persist FAILS all retries (debt), then `verify` REJECTS.
    driver.push_verify(Err(cred_error(ErrorCode::AuthRequired)));
    let state = set
        .add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "a verify rejection parks the connection"
    );
    let entry = set.entry(&id).unwrap();
    // Memory holds the successor even though verify FAILED (no `set_state` ran).
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+"),
        "the rotated successor is committed to memory as part of the grant, surviving verify failure",
    );
    assert!(
        entry.state.lock().persist_debt,
        "the exhausted secret persist latched persist-debt"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the secret store is stranded on the consumed predecessor"
    );
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string()],
        "the bring-up grant consumed r0 exactly once"
    );

    // Next bring-up (forced): while debted it grants the in-memory successor r0+
    // (-> r0++), NEVER the stranded stored head r0 (a replay = reuse-detection).
    set.bring_up(&id, true, None).await.unwrap();
    assert_eq!(
        grant_log.lock().clone(),
        vec!["r0".to_string(), "r0+".to_string()],
        "the next grant consumed the in-memory successor r0+, never the stranded predecessor r0",
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0++"),
        "the entry converges on the new successor"
    );
}

/// Unlocked fallback: while persist-debted, `coalesced_refresh` on a
/// hostless runtime (→ `refresh_from_head`) must NOT reload the stranded
/// stored head — memory holds the strictly-newer successor. The refresh grant
/// consumes the in-memory successor, never replaying the consumed predecessor.
#[tokio::test]
async fn debted_refresh_from_head_grants_in_memory_successor_not_stranded_head() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-D3a".into()));
    d.store = store.clone();
    d.rotate_grants.store(true, Ordering::SeqCst); // obtain rotates its base
    d.rotate_refresh.store(true, Ordering::SeqCst); // refresh rotates its base
    d.persist_fail_remaining.store(3, Ordering::SeqCst); // strand the setup grant
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());

    // Latch debt via the obtain path: obtain rotates r0 -> r0+, its persist fails.
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert!(
        entry.state.lock().persist_debt,
        "the exhausted persist latched debt"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+")
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0")
    );

    // Drive a refresh directly on the hostless fallback (`refresh_from_head`).
    // While debted it must NOT reload the
    // stranded stored head "r0"; it grants the in-memory successor "r0+".
    let loads_before = driver.loads();
    let creds = set.credentials(&id).unwrap();
    let gen_now = entry.state.lock().cred_gen;
    let identity_now = entry.driver.identity_gen();
    let WakeOutcome::Refreshed(refreshed, _persisted) = set
        .coalesced_refresh(
            &entry,
            &creds,
            gen_now,
            identity_now,
            RefreshIntent::Required,
        )
        .await
    else {
        panic!("persist debt must refresh the in-memory successor");
    };
    assert_eq!(
        driver.loads(),
        loads_before,
        "no stored head reload while debted (refresh_from_head skips it)"
    );
    assert_eq!(
        bundle_refresh(driver.refresh_inputs.lock().last().unwrap()).as_deref(),
        Some("r0+"),
        "the refresh consumed the in-memory successor r0+, not the stranded stored head r0",
    );
    assert_eq!(
        bundle_refresh(&refreshed.credentials).as_deref(),
        Some("r0++"),
        "the successor rotated forward from the in-memory token"
    );
}

/// Locked path: the same invariant on the cross-process locked
/// `coalesced_refresh` closure (`locked_refresh`) — while debted it skips the
/// stored head reload and grants the in-memory successor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn debted_locked_refresh_grants_in_memory_successor_not_stranded_head() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-D3b".into()));
    d.store = store.clone();
    d.rotate_grants.store(true, Ordering::SeqCst);
    d.rotate_refresh.store(true, Ordering::SeqCst);
    d.persist_fail_remaining.store(3, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("c1".into());

    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert!(
        entry.state.lock().persist_debt,
        "the exhausted persist latched debt"
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+")
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0")
    );

    let loads_before = driver.loads();
    let creds = set.credentials(&id).unwrap();
    let gen_now = entry.state.lock().cred_gen;
    let identity_now = entry.driver.identity_gen();
    let WakeOutcome::Refreshed(refreshed, persisted) = set
        .coalesced_refresh(
            &entry,
            &creds,
            gen_now,
            identity_now,
            RefreshIntent::Required,
        )
        .await
    else {
        panic!("persist debt must refresh the in-memory successor");
    };
    assert_eq!(
        driver.loads(),
        loads_before,
        "the locked refresh closure skips the secret store head reload while debted"
    );
    assert_eq!(
        bundle_refresh(driver.refresh_inputs.lock().last().unwrap()).as_deref(),
        Some("r0+"),
        "the locked refresh consumed the in-memory successor, not the stranded head",
    );
    assert_eq!(
        bundle_refresh(&refreshed.credentials).as_deref(),
        Some("r0++")
    );
    assert!(persisted, "the locked path persists the successor in-lock");
}

/// Locked-path persist-failure residual: the LOCKED cross-process refresh path (host lock + stable
/// id + multi-thread) must give a SUSTAINED keyring-persist failure the same
/// memory-first + debt treatment the obtain path has. The old raw in-lock persist
/// `?`-propagated a store write error, so `coalesced_refresh` returned Err —
/// `record_refreshed`'s `set_state` never ran, the rotated successor was LOST from
/// memory, and the NEXT grant reloaded the stranded stored head and replayed the
/// consumed token (IdP reuse-detection family revocation). After the fix: the
/// successor is committed to memory in-lock, the persist runs under the debt
/// policy (SETS `persist_debt`, does NOT `?`-fail), the data-path recovery still
/// succeeds, the next grant consumes the in-memory successor (never the stranded
/// head), and a later successful persist retires the debt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_refresh_persist_failure_keeps_successor_in_memory_and_retires() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-FA".into()));
    d.store = store.clone();
    // `refresh` rotates its base (a rotating IdP) and records every input in
    // `refresh_inputs`; `obtain` uses the validate queue.
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("c1".into());

    // Clean bring-up: authenticate on "r0" (memory + store), NOT debted — the
    // obtain persist succeeds (the fail counter is still 0).
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("r0")),
        expires_at: None,
    }));
    set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert!(
        !entry.state.lock().persist_debt,
        "a clean bring-up is not debted"
    );

    // Arm a sustained keyring-persist failure, then drive a data-path recovery: the
    // op fails once with a recoverable credential error → ONE locked refresh grant
    // (host lock + stable id + multi-thread → the `with_lock` closure) reloads the
    // head "r0", rotates to "r0+", commits it to memory, and persists — failing all
    // 3 debt-policy retries. The OLD raw in-lock persist `?`-failed here (losing
    // "r0+"); now the recovery still succeeds.
    driver.persist_fail_remaining.store(3, Ordering::SeqCst);
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await;
    assert_eq!(
        result.unwrap(),
        "ok",
        "the sustained persist failure did not `?`-fail the locked refresh; recovery retried the op",
    );

    // The successor "r0+" is authoritative in memory; `persist_debt` is latched;
    // the secret store is stranded on the consumed predecessor; the head was consumed
    // exactly once.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0+"),
        "the rotated successor stays in memory despite the persist failure (not lost)",
    );
    assert!(
        entry.state.lock().persist_debt,
        "the exhausted locked persist latched persist-debt"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the secret store is stranded on the pre-rotation predecessor",
    );
    assert_eq!(
        refresh_input_tokens(&driver),
        vec!["r0".to_string()],
        "the locked refresh consumed the reloaded head r0 exactly once",
    );

    // Next recovery grant: while debted the locked closure must NOT reload the
    // stranded head "r0" — it grants the in-memory successor "r0+" (-> "r0++"). The
    // persist now succeeds (fail counter exhausted), RETIRING the debt.
    let loads_before = driver.loads();
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let result: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok2")
                }
            }
        })
        .await;
    assert_eq!(result.unwrap(), "ok2");
    assert_eq!(
        driver.loads(),
        loads_before,
        "no stored head reload while debted (the locked closure grants the in-memory successor)",
    );
    assert_eq!(
        refresh_input_tokens(&driver),
        vec!["r0".to_string(), "r0+".to_string()],
        "the next grant consumed the in-memory successor r0+, never the stranded head r0",
    );
    assert!(
        !entry.state.lock().persist_debt,
        "a later successful persist retires the debt"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0++"),
        "the retiring persist converges the secret store onto the successor",
    );
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("r0++"),
        "memory converges on the successor",
    );
}

/// Latch persist-debt on a connection that ends the bring-up `Authenticated`,
/// so a test can drive teardown and the accessor from a realistic state: memory
/// holds the rotated successor, the secret store is stranded on the consumed
/// predecessor, and the connection is serving.
async fn debted_authenticated_connection(
    set: &Arc<ConnectionSet<MockDriver>>,
    store: &Arc<Mutex<MockStore>>,
    id: &str,
    stable: Option<&str>,
) -> Arc<MockDriver> {
    let mut d = MockDriver::new();
    d.store = store.clone();
    d.stable = stable.map(|s| ConnectionId(s.into()));
    // `obtain` rotates the base it is handed and does not self-persist, so the
    // set's `obtain_and_persist` is the only store writer.
    d.rotate_grants.store(true, Ordering::SeqCst);
    // Exhaust all three debt-policy attempts on the bring-up persist.
    d.persist_fail_remaining.store(3, Ordering::SeqCst);
    let driver = Arc::new(d);
    set.add_connection(conn(id), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    driver
}

/// Persist-debt lives only in this process's memory, so teardown is the last
/// point at which it can be reported at all. A connection that goes away still
/// carrying the debt leaves the durable store holding a refresh token a
/// rotation already consumed; the operator's only chance to act on that — sign
/// in again rather than warm-continue — is before the next start.
///
/// A hard crash still reports nothing. That is the acknowledged bound of this
/// report, not an oversight.
#[tokio::test]
async fn teardown_reports_outstanding_persist_debt() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let driver = debted_authenticated_connection(&set, &store, "c1", None).await;
    assert!(
        set.entry(&id).unwrap().state.lock().persist_debt,
        "the exhausted bring-up persist latched persist-debt"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the secret store is stranded on the consumed predecessor"
    );
    drop(driver);

    // Tear the connection down the way a clean shutdown does.
    set.unregister_connection(&id).await.unwrap();

    let reported = logs.matching(tracing::Level::WARN, "persist_debt=true");
    assert_eq!(
        reported.len(),
        1,
        "teardown reports the outstanding debt exactly once; captured warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
    assert!(
        reported[0].contains("c1"),
        "the report names the connection so an operator knows which one to sign in again: {}",
        reported[0],
    );
}

/// A purging `remove_connection` deletes the durable secret before the entry
/// drops. Reporting the debt then would name a store that no longer holds
/// anything, and ask for a sign-in on a connection that no longer exists —
/// both halves false. Only a teardown that PRESERVES the durable head (clean
/// shutdown, or a non-purging `unregister_connection`) strands a consumed
/// token, and only there is the remedy real.
#[tokio::test]
async fn purging_removal_does_not_report_persist_debt() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let driver = debted_authenticated_connection(&set, &store, "c1", None).await;
    assert_eq!(set.persist_debt(&id), Some(true));
    drop(driver);

    set.remove_connection(&id).await.unwrap();

    assert!(
        store.lock().pair.is_none(),
        "the purging removal deleted the durable secret (so there is nothing \
         stranded to report)"
    );
    assert!(
        logs.matching(tracing::Level::WARN, "persist_debt")
            .is_empty(),
        "a purged connection has no stranded token and no next start; captured \
         warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
}

/// A purging removal only *intends* to delete; whether a secret is actually
/// left behind is a different question, and the report has to follow the
/// second one.
///
/// Secrets are keyed per stable id, so `remove_inner` skips the delete when a
/// live sibling shares that id. The removed connection's outstanding debt is
/// then still real — the stored token is the consumed predecessor, the sibling
/// keeps it alive, and the next start warm-continues on it. Gating on the
/// purge INTENT suppresses the warning in exactly this case.
#[tokio::test]
async fn shared_stable_id_removal_still_reports_persist_debt() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());

    // A live sibling on the SAME stable id, so the purge must spare the secret.
    let sibling = Arc::new({
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-shared".into()));
        d.store = store.clone();
        d
    });
    set.add_connection(conn("c2"), sibling, named_bundle("r0"), None)
        .await
        .unwrap();

    let driver = debted_authenticated_connection(&set, &store, "c1", Some("host-shared")).await;
    assert_eq!(set.persist_debt(&id), Some(true));
    drop(driver);

    // Purge INTENT is recorded, but the shared stable id means no delete runs.
    set.remove_connection(&id).await.unwrap();

    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the sibling's shared stable id spared the secret, so the consumed \
         predecessor is still stored — there IS something stranded to report",
    );
    let reported = logs.matching(tracing::Level::WARN, "persist_debt=true");
    assert_eq!(
        reported.len(),
        1,
        "a removal that deleted nothing must still report the debt; captured \
         warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
    assert!(
        reported[0].contains("c1"),
        "the report names the removed connection: {}",
        reported[0],
    );
}

/// The other way intent and outcome diverge: the delete RUNS and fails. Both
/// teardown call sites discard the error, so nothing else notices — and the
/// consumed predecessor is still stored, which is the whole condition the
/// report exists to name.
#[tokio::test]
async fn failed_purge_delete_still_reports_persist_debt() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let driver = debted_authenticated_connection(&set, &store, "c1", None).await;
    assert_eq!(set.persist_debt(&id), Some(true));
    driver.delete_fails.store(true, Ordering::SeqCst);

    set.remove_connection(&id).await.unwrap();

    assert_eq!(
        driver.deletes(),
        1,
        "the purge did attempt the delete (this is the failure case, not the \
         skipped-for-a-sibling one)"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r0"),
        "the failed delete left the consumed predecessor stored"
    );
    assert_eq!(
        logs.matching(tracing::Level::WARN, "persist_debt=true")
            .len(),
        1,
        "a purge whose delete failed must still report the debt; captured \
         warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
}

/// A sixth durable-deletion path: `purge_persisted_credentials` deletes through
/// `purge_credentials`, whose default delegates to `delete_credentials`. The
/// connection stays LIVE afterwards, so this is not a teardown — but it empties
/// the store just the same, and `obtain_and_persist` reaches it on a
/// current-lineage rejection while debt may already be latched. Reporting a
/// preserved token at the eventual teardown would be false.
#[tokio::test]
async fn purged_credentials_are_not_reported_as_preserved_at_teardown() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let _driver = debted_authenticated_connection(&set, &store, "c1", None).await;
    assert_eq!(set.persist_debt(&id), Some(true));

    set.purge_persisted_credentials(&id).await.unwrap();
    assert!(
        store.lock().pair.is_none(),
        "the purge emptied the durable store (so there is nothing stranded)"
    );
    assert_eq!(
        set.persist_debt(&id),
        Some(true),
        "the purge does not retire the debt, which is what makes the stale \
         report reachable"
    );

    set.unregister_connection(&id).await.unwrap();

    assert!(
        logs.matching(tracing::Level::WARN, "persist_debt=true")
            .is_empty(),
        "a purged store holds no superseded token to warn about; captured \
         warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
}

/// The mirror hazard of recording that purge: the connection stays live, so a
/// later successful durable write repopulates the store. "Known deleted" has to
/// stop being true at that point, or every subsequent debt on this connection is
/// silently unreportable.
#[tokio::test]
async fn a_durable_write_after_a_purge_restores_the_teardown_report() {
    let logs = ThreadLogs::start();
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let driver = debted_authenticated_connection(&set, &store, "c1", None).await;
    let entry = set.entry(&id).unwrap();

    set.purge_persisted_credentials(&id).await.unwrap();
    assert!(store.lock().pair.is_none());

    // The connection re-establishes a durable credential (the bring-up retry
    // path's persist). The store is populated again.
    let expected = expectation(&entry.state.lock().stored);
    set.persist_with_debt_policy(&entry, &named_bundle("r1"), expected, 0)
        .await;
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r1"),
        "the durable store holds a credential again"
    );
    assert_eq!(
        set.persist_debt(&id),
        Some(false),
        "that write retired the debt"
    );

    // A later rotation strands it again, exactly as the first one did.
    driver.persist_fail_remaining.store(3, Ordering::SeqCst);
    let expected = expectation(&entry.state.lock().stored);
    set.persist_with_debt_policy(&entry, &named_bundle("r2"), expected, 0)
        .await;
    assert_eq!(set.persist_debt(&id), Some(true));
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r1"),
        "the store is stranded on the superseded r1"
    );
    // `entry` is a strong reference to the ConnEntry. Release it before
    // unregister_connection removes the set's reference, so Drop (and its
    // warning) has completed by the time the assertion inspects captured logs.
    drop(entry);

    set.unregister_connection(&id).await.unwrap();

    assert_eq!(
        logs.matching(tracing::Level::WARN, "persist_debt=true")
            .len(),
        1,
        "the earlier purge must not make this connection permanently \
         unreportable; captured warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
}

/// A connection torn down with no debt says nothing — the report has to be a
/// signal, not a line every shutdown prints.
#[tokio::test]
async fn teardown_without_persist_debt_reports_nothing() {
    let logs = ThreadLogs::start();
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(!set.entry(&id).unwrap().state.lock().persist_debt);

    set.unregister_connection(&id).await.unwrap();

    assert!(
        logs.matching(tracing::Level::WARN, "persist_debt")
            .is_empty(),
        "an undebted teardown is silent; captured warnings: {:?}",
        logs.matching(tracing::Level::WARN, ""),
    );
}

/// Persist-debt is readable from outside `connection/set.rs`. Without an
/// accessor the state is confined to this module — no host, CLI or probe can
/// tell an operator that a connection's stored credential is behind and that
/// they should sign in again before restarting.
#[tokio::test]
async fn persist_debt_is_readable_through_the_public_accessor() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let set = set();
    let id = ConnectionId("c1".into());
    let _driver = debted_authenticated_connection(&set, &store, "c1", None).await;

    assert_eq!(
        set.persist_debt(&id),
        Some(true),
        "a debted connection reads back as debted"
    );
    assert_eq!(
        set.persist_debt(&ConnectionId("absent".into())),
        None,
        "an unregistered connection has no debt to report"
    );

    set.unregister_connection(&id).await.unwrap();
    assert_eq!(
        set.persist_debt(&id),
        None,
        "a removed connection is no longer reportable"
    );
}

/// Single-worker deadlock guard: on a multi-thread runtime with a SINGLE worker,
/// the synchronous `provider.with_lock(...)` (which blocks acquiring the
/// cross-process lock) is wrapped in `block_in_place`, so a second grant
/// contending for the SAME stable-keyed lock cannot starve the sole worker into a
/// deadlock. Two concurrent same-stable grants must both finish within a bounded
/// timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn single_worker_concurrent_same_stable_grants_do_not_deadlock() {
    let lock = Arc::new(MockRefreshLock::new());
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let mk = || {
        let mut d = MockDriver::new();
        // SAME stable id → both grants contend on one cross-process lock.
        d.stable = Some(ConnectionId("host-D5".into()));
        // Widen the window where one grant holds the lock while the other waits.
        d.validate_delay = Duration::from_millis(20);
        Arc::new(d)
    };
    let (s1, s2) = (set.clone(), set.clone());
    let (d1, d2) = (mk(), mk());
    let a = tokio::spawn(async move {
        s1.add_connection(conn("a"), d1, oauth_bundle(None), None)
            .await
    });
    let b = tokio::spawn(async move {
        s2.add_connection(conn("b"), d2, oauth_bundle(None), None)
            .await
    });
    let (ra, rb) = tokio::time::timeout(Duration::from_secs(10), async {
        (a.await.unwrap(), b.await.unwrap())
    })
    .await
    .expect("two concurrent same-stable grants must not deadlock the single worker");
    assert!(matches!(
        ra.unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert!(matches!(
        rb.unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

// ---- round-2 review regressions -----------------------------------------

/// A driver with a stable id (so remove/delete keying is exercised).
fn stable_driver(stable: &str) -> Arc<MockDriver> {
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId(stable.into()));
    Arc::new(d)
}

/// 3537945808: a successful `bring_up` (parked → Authenticated) emits
/// `ConnectionChange::Updated` so `updates: true` subscribers see the transition.
#[tokio::test]
async fn bring_up_success_emits_updated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let mut updates = set.subscribe();
    // Next validate (default) succeeds → Authenticated.
    set.bring_up(&id, true, None).await.unwrap();
    match updates.next().await {
        Some(Ok(ConnectionChange::Updated(c))) => {
            assert_eq!(c.id, id);
            assert!(matches!(
                c.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ));
        }
        other => panic!("expected Updated(Authenticated), got {other:?}"),
    }
}

/// 3537944091: a concurrent burst where the winner FAILS must share that
/// outcome — waiters must not each re-run `validate` (which would hammer the IdP
/// and latch `AuthFailed` from one transient failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_failed_bring_up_coalesces_to_one_validate() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add attempt (#1)
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // winner (#2)
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert_eq!(driver.validates(), 1);

    let callers = queue_bring_ups_behind_parked_winner(&set, &driver, &id, 8).await;
    for result in futures::future::join_all(callers).await {
        assert!(result.is_err(), "failed winner shared to all waiters");
    }
    // Exactly ONE more validate ran for the whole batch; the rest coalesced.
    assert_eq!(
        driver.validates(),
        2,
        "concurrent failed bring-ups coalesced"
    );
    // A single transient failure did not latch AuthFailed via attempt inflation.
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth { .. }
    ));
}

/// 3537945298: `Cancelled` from `validate` in `bring_up` must not advance the
/// failure counter or park (no attempt recorded).
#[tokio::test]
async fn cancelled_bring_up_does_not_count_as_attempt() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked (attempt 1)
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // Cancelled bring-ups: no counter advance, connection stays AwaitingAuth.
    for _ in 0..10 {
        driver.push_validate(Err(cred_error(ErrorCode::Cancelled)));
        let err = set.bring_up(&id, true, None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "repeated cancellations must not latch AuthFailed"
    );
}

#[tokio::test]
async fn cancelled_initial_validation_retires_its_bringup_lock() {
    let set = set();
    for seq in 0..3 {
        let connection = conn(&format!("cancelled-registration-{seq}"));
        let driver = Arc::new(MockDriver::new());
        driver.push_validate(Err(cred_error(ErrorCode::Cancelled)));
        let error = set
            .add_fresh_connection_deferred(connection, driver, oauth_bundle(None), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(set.entries.read().is_empty());
        assert!(set.bringup_locks.lock().is_empty());
    }
}

/// 3537945298 (update_credentials): a `Cancelled` validate must not park
/// `CredentialsRotated` or advance the counter.
#[tokio::test]
async fn cancelled_update_credentials_does_not_park() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap(); // Authenticated
    driver.push_validate(Err(cred_error(ErrorCode::Cancelled)));
    let err = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled);
    // Still Authenticated — no CredentialsRotated park.
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

/// Removal can retire enrollment while an update waits to acquire protection.
/// Refusing enrollment must stop the update before any credential grant runs,
/// even if the driver does not defer its candidates or honor cancellation.
#[tokio::test]
async fn retired_supplied_update_enrollment_stops_before_granting() {
    for deferred in [false, true] {
        let set = set();
        let driver = stable_driver("retired-update");
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), named_bundle("original"), None)
            .await
            .unwrap();
        let grants = driver.supplied_calls.load(Ordering::SeqCst);
        let verifies = driver.verifies();
        let activations = driver.activates();
        let writes = driver.persist_calls.load(Ordering::SeqCst);
        let deletes = driver.deletes();
        let mut changes = set.subscribe();

        driver.defer_supplied.store(deferred, Ordering::SeqCst);
        let enrollment = Arc::new(tokio::sync::Notify::new());
        *driver.supplied_update_gate.lock() = Some(enrollment.clone());
        let mut update = Box::pin(set.update_credentials(&id, named_bundle("replacement"), None));
        assert!(futures::poll!(update.as_mut()).is_pending());

        set.remove_connection(&id).await.unwrap();
        assert!(driver.supplied_updates_retired.load(Ordering::SeqCst));
        enrollment.notify_one();
        let error = update.await.unwrap_err();

        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(driver.supplied_calls.load(Ordering::SeqCst), grants);
        assert_eq!(driver.verifies(), verifies);
        assert_eq!(driver.activates(), activations);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), writes);
        assert_eq!(driver.deletes(), deletes + 1);
        assert!(driver.store.lock().credentials().is_none());
        assert!(driver.rejected_supplied.lock().is_empty());
        assert!(!set.bringup_locks.lock().contains_key(&id));
        let seen = drain_changes(&mut changes).await;
        assert!(matches!(
            seen.as_slice(),
            [ConnectionChange::Removed { id: removed }] if removed == &id
        ));
    }
}

/// A non-consuming supplied grant stays private until verify commits it. A
/// cancellation from verify preserves both the active and held credentials.
#[tokio::test]
async fn cancelled_deferred_supplied_verification_keeps_the_committed_bundle() {
    let set = set();
    let driver = stable_driver("deferred-cancel");
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("original"), None)
        .await
        .unwrap();
    let original = set.credentials(&id).unwrap();
    let stored = driver.store.lock().stored().unwrap();
    let writes = driver.persist_calls.load(Ordering::SeqCst);
    let activations = driver.activates();
    let verifies = driver.verifies();
    driver.defer_supplied.store(true, Ordering::SeqCst);
    driver.push_verify(Err(cred_error(ErrorCode::Cancelled)));

    let error = set
        .update_credentials(&id, named_bundle("cancelled"), None)
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Cancelled);
    assert_eq!(driver.verifies(), verifies + 1);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(set.credentials(&id).unwrap(), original);
    assert_eq!(driver.installed(), Some(original));
    assert_eq!(driver.activates(), activations);
    assert!(driver.rejected_supplied.lock().is_empty());
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), writes);
    assert_eq!(driver.store_generation(), Some(stored.generation));
    assert_eq!(driver.store.lock().credentials(), Some(&stored.credentials));
    assert_eq!(set.persist_debt(&id), Some(false));
}

mod supplied_anonymous_commit {
    use super::*;
    use crate::connection::driver::SuppliedAnonymousCommit;

    /// The live credential and its owner share the driver's publication lock.
    /// The gate holds an anonymous commit before it acquires that lock.
    #[derive(Default)]
    struct Driver {
        anonymous: std::sync::atomic::AtomicBool,
        entered: std::sync::atomic::AtomicBool,
        gate: tokio::sync::Notify,
        live: Mutex<(Option<SecretBundle>, bool)>,
    }

    #[async_trait]
    impl ConnectionAuthDriver for Driver {
        fn backend_kind(&self) -> &str {
            "mock"
        }

        fn defer_supplied_credentials_until_verified(&self, _credentials: &SecretBundle) -> bool {
            true
        }

        async fn obtain(
            &self,
            credentials: &SecretBundle,
            _policy: GrantPolicy,
            _cancel: Option<CancellationToken>,
        ) -> Result<Obtained> {
            if self.anonymous.load(Ordering::SeqCst) {
                Ok(Obtained::Anonymous)
            } else {
                Ok(Obtained::Bearer {
                    credentials: credentials.clone(),
                    expires_at: None,
                })
            }
        }

        async fn verify(
            &self,
            _credentials: &SecretBundle,
            _cancel: Option<CancellationToken>,
        ) -> Result<()> {
            Ok(())
        }

        async fn activate(&self, credentials: &SecretBundle, _expected_gen: u64) -> Result<bool> {
            self.live.lock().0 = Some(credentials.clone());
            Ok(true)
        }

        async fn commit_supplied_anonymous(
            &self,
            _credentials: &SecretBundle,
            expected_identity_gen: u64,
            _cancel: Option<CancellationToken>,
            commit: SuppliedAnonymousCommit,
        ) -> Result<Option<u64>> {
            self.entered.store(true, Ordering::SeqCst);
            self.gate.notified().await;
            let mut live = self.live.lock();
            // Deliberately leave cancellation to the set's membership fence,
            // so removal exercises that fence before any driver mutation.
            commit(&mut || {
                *live = (None, true);
                Ok(Some(expected_identity_gen))
            })
        }

        async fn interactive(
            &self,
            _connection: Connection,
            _capability: InteractiveAuthCapability,
            _cancel: Option<CancellationToken>,
        ) -> Result<AuthEventStream> {
            Err(cred_error(ErrorCode::Unsupported))
        }
    }

    #[tokio::test]
    async fn a_same_identity_set_commit_fences_the_live_clear_and_ownership_transfer() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::default());
        let id = ConnectionId("anonymous-race".into());
        set.add_connection(conn(&id.0), driver.clone(), named_bundle("original"), None)
            .await
            .unwrap();
        let entry = set.entry(&id).unwrap();
        let expected_cred_gen = entry.state.lock().cred_gen;
        let expected_identity_gen = driver.identity_gen();
        driver.anonymous.store(true, Ordering::SeqCst);
        let mut update = Box::pin(set.update_credentials(&id, named_bundle("host"), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        assert!(driver.entered.load(Ordering::SeqCst));

        let newer = named_bundle("same-identity-successor");
        driver.live.lock().0 = Some(newer.clone());
        let authenticated = set.auth_state(&id).unwrap();
        set.set_state(&entry, newer.clone(), authenticated.clone());
        assert_ne!(entry.state.lock().cred_gen, expected_cred_gen);
        assert_eq!(driver.identity_gen(), expected_identity_gen);
        driver.gate.notify_one();
        update.await.unwrap();

        assert_eq!(set.auth_state(&id), Some(authenticated));
        assert_eq!(set.credentials(&id), Some(newer.clone()));
        assert_eq!(*driver.live.lock(), (Some(newer), false));
    }

    #[tokio::test]
    async fn removal_fences_the_live_clear_and_ownership_transfer() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::default());
        let id = ConnectionId("anonymous-removal".into());
        let original = named_bundle("original");
        set.add_connection(conn(&id.0), driver.clone(), original.clone(), None)
            .await
            .unwrap();
        driver.anonymous.store(true, Ordering::SeqCst);
        let mut update = Box::pin(set.update_credentials(&id, named_bundle("host"), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        assert!(driver.entered.load(Ordering::SeqCst));

        set.remove_connection(&id).await.unwrap();
        driver.gate.notify_one();
        update.await.unwrap();

        assert!(set.auth_state(&id).is_none());
        assert!(set.credentials(&id).is_none());
        assert_eq!(*driver.live.lock(), (Some(original), false));
    }

    #[tokio::test]
    async fn an_eligible_commit_publishes_anonymous_state_and_host_ownership() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::default());
        let id = ConnectionId("anonymous-accepted".into());
        set.add_connection(conn(&id.0), driver.clone(), named_bundle("original"), None)
            .await
            .unwrap();
        driver.anonymous.store(true, Ordering::SeqCst);
        let supplied = named_bundle("host");
        let mut update = Box::pin(set.update_credentials(&id, supplied.clone(), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        assert!(driver.entered.load(Ordering::SeqCst));
        driver.gate.notify_one();
        assert_eq!(update.await.unwrap(), ConnectionAuthState::Anonymous);

        assert_eq!(set.auth_state(&id), Some(ConnectionAuthState::Anonymous));
        assert_eq!(set.credentials(&id), Some(supplied));
        assert_eq!(*driver.live.lock(), (None, true));
        assert_eq!(
            set.entry(&id).unwrap().state.lock().stored,
            StoredLineage::Never
        );
    }
}

mod supplied_bearer_commit {
    use super::*;
    use crate::connection::driver::SuppliedBearerCommit;

    struct Driver {
        defer: AtomicBool,
        entered: AtomicBool,
        gate: tokio::sync::Notify,
        live: Mutex<(Option<SecretBundle>, bool)>,
        stored: Mutex<Option<SecretBundle>>,
        /// When set, the commit runs on a blocking worker, as a driver that
        /// publishes under a synchronous lock does, and its publication
        /// waits for a message on this channel.
        worker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        worker_publishing: Arc<AtomicBool>,
    }

    impl Driver {
        fn new(original: SecretBundle) -> Self {
            Self {
                defer: AtomicBool::new(false),
                entered: AtomicBool::new(false),
                gate: tokio::sync::Notify::new(),
                live: Mutex::new((None, false)),
                stored: Mutex::new(Some(original)),
                worker: Mutex::new(None),
                worker_publishing: Arc::new(AtomicBool::new(false)),
            }
        }

        async fn wait_for_publication(&self) {
            self.entered.store(true, Ordering::SeqCst);
            self.gate.notified().await;
        }
    }

    #[async_trait]
    impl ConnectionAuthDriver for Driver {
        fn backend_kind(&self) -> &str {
            "mock"
        }

        fn stable_id(&self) -> Option<ConnectionId> {
            Some(ConnectionId("supplied-bearer-row".into()))
        }

        fn defer_supplied_credentials_until_verified(&self, _credentials: &SecretBundle) -> bool {
            self.defer.load(Ordering::SeqCst)
        }

        async fn obtain(
            &self,
            credentials: &SecretBundle,
            _policy: GrantPolicy,
            _cancel: Option<CancellationToken>,
        ) -> Result<Obtained> {
            Ok(Obtained::Bearer {
                credentials: credentials.clone(),
                expires_at: None,
            })
        }

        async fn verify(
            &self,
            _credentials: &SecretBundle,
            _cancel: Option<CancellationToken>,
        ) -> Result<()> {
            Ok(())
        }

        async fn activate(&self, credentials: &SecretBundle, _expected_gen: u64) -> Result<bool> {
            self.live.lock().0 = Some(credentials.clone());
            Ok(true)
        }

        async fn activate_replacing(
            &self,
            credentials: &SecretBundle,
            _expected_gen: u64,
        ) -> Result<bool> {
            self.wait_for_publication().await;
            *self.live.lock() = (Some(credentials.clone()), true);
            Ok(true)
        }

        async fn commit_supplied_bearer(
            &self,
            credentials: &SecretBundle,
            expected_identity_gen: u64,
            _cancel: Option<CancellationToken>,
            commit: SuppliedBearerCommit,
        ) -> Result<Option<u64>> {
            let worker = self.worker.lock().take();
            if let Some(release) = worker {
                let publishing = self.worker_publishing.clone();
                return tokio::task::spawn_blocking(move || {
                    commit(&mut || {
                        publishing.store(true, Ordering::SeqCst);
                        release.recv().unwrap();
                        Ok(Some(expected_identity_gen))
                    })
                })
                .await
                .unwrap();
            }
            self.wait_for_publication().await;
            // Leave cancellation to the set so removal exercises membership
            // protection before the driver's token and ownership mutation.
            commit(&mut || {
                *self.live.lock() = (Some(credentials.clone()), true);
                Ok(Some(expected_identity_gen))
            })
        }

        async fn load_stored_credentials(&self) -> Result<Option<StoredCredentials>> {
            Ok(self
                .stored
                .lock()
                .clone()
                .map(|credentials| StoredCredentials {
                    credentials,
                    generation: 1,
                }))
        }

        async fn delete_credentials(&self) -> Result<()> {
            if !self.live.lock().1 {
                *self.stored.lock() = None;
            }
            Ok(())
        }

        async fn interactive(
            &self,
            _connection: Connection,
            _capability: InteractiveAuthCapability,
            _cancel: Option<CancellationToken>,
        ) -> Result<AuthEventStream> {
            Err(cred_error(ErrorCode::Unsupported))
        }
    }

    #[tokio::test]
    async fn removal_refuses_a_verified_bearer_before_live_install_and_keeps_plugin_cleanup() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let original = named_bundle("plugin-access");
        let driver = Arc::new(Driver::new(original.clone()));
        let id = ConnectionId("bearer-removal".into());
        set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        assert_eq!(set.credentials(&id), Some(original.clone()));
        driver.defer.store(true, Ordering::SeqCst);
        let mut update = Box::pin(set.update_credentials(&id, named_bundle("host-access"), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        assert!(driver.entered.load(Ordering::SeqCst));

        set.remove_connection(&id).await.unwrap();
        driver.gate.notify_one();
        assert_eq!(update.await.unwrap_err().code(), ErrorCode::Cancelled);
        assert!(set.auth_state(&id).is_none());
        assert!(driver.stored.lock().is_none());
        assert_eq!(*driver.live.lock(), (Some(original), false));
    }

    #[tokio::test]
    async fn a_newer_same_identity_credential_refuses_a_verified_bearer_before_install() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::new(named_bundle("original")));
        let id = ConnectionId("bearer-superseded".into());
        set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        driver.defer.store(true, Ordering::SeqCst);
        let mut update = Box::pin(set.update_credentials(&id, named_bundle("host-access"), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        assert!(driver.entered.load(Ordering::SeqCst));

        let newer = named_bundle("newer-access");
        let authenticated = set.auth_state(&id).unwrap();
        set.set_state(
            &set.entry(&id).unwrap(),
            newer.clone(),
            authenticated.clone(),
        );
        driver.live.lock().0 = Some(newer.clone());
        driver.gate.notify_one();
        update.await.unwrap();
        assert_eq!(set.auth_state(&id), Some(authenticated));
        assert_eq!(set.credentials(&id), Some(newer.clone()));
        assert_eq!(*driver.live.lock(), (Some(newer), false));
    }

    /// A caller that drops its update while the driver's blocking worker is
    /// publishing the bearer leaves no hold behind: the worker's commit,
    /// landing after the call has ended, shows at once, since no hook will
    /// run for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bearer_committed_after_its_caller_dropped_holds_nothing() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::new(named_bundle("original")));
        let id = ConnectionId("bearer-dropped".into());
        set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        let mut updates = set.subscribe();
        driver.defer.store(true, Ordering::SeqCst);
        let (release, wait) = std::sync::mpsc::channel();
        *driver.worker.lock() = Some(wait);
        let update = {
            let (set, id) = (set.clone(), id.clone());
            tokio::spawn(async move {
                set.update_credentials(&id, named_bundle("host-access"), None)
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while !driver.worker_publishing.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the worker publishes");
        update.abort();
        assert!(update.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        let entry = set.entry(&id).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while set.credentials(&id) != Some(named_bundle("host-access")) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the worker commits the bearer");
        assert!(entry.state.lock().establishing.is_none());
        let shown = set.connection(&id).unwrap().auth_state;
        assert_eq!(shown, entry.state.lock().connection.auth_state);
        // The caller that would report the commit has gone, so the commit
        // reports itself: a watcher sees what a snapshot shows.
        let reported = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(Ok(ConnectionChange::Updated(connection))) = updates.next().await
                    && connection.auth_state == shown
                {
                    return connection;
                }
            }
        })
        .await
        .expect("the worker's commit is reported to watchers");
        assert_eq!(reported.id, id);
    }

    #[tokio::test]
    async fn an_eligible_bearer_publishes_live_ownership_and_set_state_together() {
        let set = Arc::new(ConnectionSet::with_defaults());
        let driver = Arc::new(Driver::new(named_bundle("original")));
        let id = ConnectionId("bearer-accepted".into());
        set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        driver.defer.store(true, Ordering::SeqCst);
        let supplied = named_bundle("host-access");
        let mut update = Box::pin(set.update_credentials(&id, supplied.clone(), None));
        assert!(futures::poll!(update.as_mut()).is_pending());
        driver.gate.notify_one();
        assert!(matches!(
            update.await.unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(set.credentials(&id), Some(supplied.clone()));
        assert_eq!(*driver.live.lock(), (Some(supplied), true));
        assert_eq!(
            set.entry(&id).unwrap().state.lock().stored,
            StoredLineage::Never
        );
    }
}

/// Rejection retains the original supplied input and records ownership only
/// when the candidate parks. No rejected candidate becomes a durable sign-in.
#[tokio::test]
async fn rejected_deferred_supplied_candidate_is_noted_only_when_parked() {
    for rejection in ["obtain", "verify", "interactive"] {
        let set = set();
        let driver = stable_driver(rejection);
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), named_bundle("original"), None)
            .await
            .unwrap();
        let stored = driver.store.lock().stored().unwrap();
        let writes = driver.persist_calls.load(Ordering::SeqCst);
        driver.defer_supplied.store(true, Ordering::SeqCst);
        match rejection {
            "obtain" => driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))),
            "verify" => {
                driver.push_validate(Ok(MockValidated::Authenticated {
                    credentials: Some(named_bundle("effective")),
                    expires_at: None,
                }));
                driver.push_verify(Err(cred_error(ErrorCode::AuthRequired)));
            }
            "interactive" => driver.push_validate(Ok(MockValidated::AwaitingInteractive {
                reason: AuthReason::NeverAuthenticated,
            })),
            _ => unreachable!(),
        }
        let supplied = named_bundle("rejected");
        let error = set
            .update_credentials(&id, supplied.clone(), None)
            .await
            .unwrap_err();

        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert!(matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert_eq!(set.credentials(&id).unwrap(), supplied);
        assert_eq!(*driver.rejected_supplied.lock(), vec![supplied]);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), writes);
        assert_eq!(driver.store_generation(), Some(stored.generation));
        assert_eq!(driver.store.lock().credentials(), Some(&stored.credentials));
        let entry = set.entry(&id).unwrap();
        let state = entry.state.lock();
        assert_eq!(state.stored, StoredLineage::Never);
        assert!(!state.pending_sign_in);
        assert!(state.pending_interactive_sign_in.is_none());
        assert!(!state.persist_debt);
    }
}

/// An identity that wins during verification also fences the rejection park
/// and its ownership notification, not only the successful activation path.
#[tokio::test]
async fn superseded_deferred_supplied_rejection_does_not_park_or_note() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("original"), None)
        .await
        .unwrap();
    let original = set.credentials(&id).unwrap();
    driver.defer_supplied.store(true, Ordering::SeqCst);
    driver.verify_bumps_identity.store(true, Ordering::SeqCst);
    driver.push_verify(Err(cred_error(ErrorCode::AuthRequired)));

    let error = set
        .update_credentials(&id, named_bundle("superseded"), None)
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::AuthRequired);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(set.credentials(&id).unwrap(), original);
    assert!(driver.rejected_supplied.lock().is_empty());
}

/// 3537943264 (generic): `update_credentials` with creds that only yield
/// `AwaitingInteractive` returns `Err` (not a false success).
#[tokio::test]
async fn update_credentials_awaiting_interactive_is_err() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    let err = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth { .. }
    ));
}

/// 3537944566: an interactive `Succeeded { credentials: None }` (driver installed
/// tokens itself / static creds) is a terminal Authenticated transition — the
/// connection must not stay parked in AwaitingAuth.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticate_succeeded_without_credentials_is_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // start parked
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: None,
    })]);
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ),
        "Succeeded{{None}} must authenticate, not stay parked"
    );
}

/// Fencing contract for `set_authenticated_keep_creds` in `set.rs`: a bundle-less
/// `Succeeded { None }` transition is fenced on the `cred_gen` / `identity_gen`
/// captured at flow start. Direction 1 — a `cred_gen` winner: a refresh commits a
/// NEWER lineage (bumping cred_gen) while the interactive flow runs. The fence FAILS,
/// so the loser's `Succeeded { None }` is DISCARDED and must NOT clobber the winner's
/// `expires_at` (clobbering it to `None` would silently disarm proactive refresh) or
/// clear the cooldown. `authenticate` captures the fence NOW; the terminal event is
/// only processed when the returned stream is drained, so the winning refresh injected
/// between the two deterministically supersedes the loser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn succeeded_none_superseded_by_cred_gen_is_discarded() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Bring up Authenticated with a known expiry (arms proactive refresh); cred_gen → 1.
    let initial_expiry = SystemTime::now() + Duration::from_secs(1800);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("initial")),
        expires_at: Some(initial_expiry),
    }));
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // A stale cooldown is present so the discard's SKIPPED clear is observable.
    set.set_cooldown(&id);
    assert!(set.in_cooldown(&id));

    // Start the interactive flow: `authenticate` captures the fence (cred_gen = 1)
    // now, but the `Succeeded { None }` is processed only on drain below.
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: None,
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();

    // A racing WINNER commits a newer lineage via a refresh (bumps cred_gen to 2),
    // installing its OWN expiry on the connection.
    let winner_expiry = SystemTime::now() + Duration::from_secs(3600);
    driver.push_refresh(Ok(Refreshed {
        credentials: named_bundle("winner"),
        expires_at: Some(winner_expiry),
    }));
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let recovered: Result<&str> = set
        .with_recovery(&id, || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            }
        })
        .await;
    assert_eq!(recovered.unwrap(), "ok");
    assert_eq!(driver.refreshes(), 1, "the winning refresh ran");

    // Drain the loser's `Succeeded { None }` — the fence sees cred_gen advanced.
    let _events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();

    // The winner's `expires_at` SURVIVES (not clobbered to None → proactive refresh
    // stays armed) and the auth_state is unchanged.
    match set.auth_state(&id).unwrap() {
        ConnectionAuthState::Authenticated { expires_at, .. } => assert_eq!(
            expires_at,
            Some(winner_expiry),
            "a cred_gen-superseded Succeeded{{None}} must not overwrite the winner's expires_at",
        ),
        other => panic!("expected the winner's Authenticated to survive, got {other:?}"),
    }
    // The discard took the fence-failed path: no cooldown clear, no cred_gen bump.
    assert!(
        set.in_cooldown(&id),
        "a discarded Succeeded{{None}} must not clear the cooldown",
    );
    assert_eq!(
        set.entry(&id).unwrap().state.lock().cred_gen,
        2,
        "cred_gen holds the winner's value (bring-up = 1, refresh = 2); the loser did not bump it",
    );
}

/// Direction 2 — an `identity_gen` winner with `cred_gen`
/// UNCHANGED: a concurrent interactive `Succeeded { None }` winner installs a new
/// live-cell identity, bumping ONLY the driver's `identity_gen`. The fence's
/// `identity_gen` half FAILS, so the loser's `Succeeded { None }` is DISCARDED — the
/// winner's `expires_at` / auth_state survive and the cooldown is not cleared. Pins
/// the `identity_gen` arm of the same fence independently of the `cred_gen` arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn succeeded_none_superseded_by_identity_gen_is_discarded() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Bring up Authenticated with a known expiry; cred_gen → 1, identity_gen = 0.
    let winner_expiry = SystemTime::now() + Duration::from_secs(3600);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(named_bundle("winner")),
        expires_at: Some(winner_expiry),
    }));
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.set_cooldown(&id);
    assert!(set.in_cooldown(&id));

    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: None,
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();

    // A racing winner bumps ONLY identity_gen (cred_gen unchanged) — the live-cell
    // identity change a `Succeeded { None }` winner performs.
    driver.bump_identity_gen();

    let _events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();

    match set.auth_state(&id).unwrap() {
        ConnectionAuthState::Authenticated { expires_at, .. } => assert_eq!(
            expires_at,
            Some(winner_expiry),
            "an identity_gen-superseded Succeeded{{None}} must not overwrite the winner's expires_at",
        ),
        other => panic!("expected the winner's Authenticated to survive, got {other:?}"),
    }
    assert!(
        set.in_cooldown(&id),
        "a discarded Succeeded{{None}} must not clear the cooldown",
    );
    assert_eq!(
        set.entry(&id).unwrap().state.lock().cred_gen,
        1,
        "cred_gen is unchanged (bring-up = 1); the discarded loser did not bump it",
    );
}

/// Positive pin (the OTHER failure direction): with `cred_gen`
/// / `identity_gen` UNCHANGED since flow start, a bundle-less `Succeeded { None }`
/// fence PASSES — the legitimate keep-creds path runs: it transitions the connection
/// to Authenticated, clears the cooldown, and arms proactive refresh (its spawned
/// task runs `on_authenticated` then `spawn_refresh`). A fence that FALSE-discarded a
/// legitimate sign-in would leave it parked and silently skip the refresh (re)arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn succeeded_none_fence_passes_arms_refresh_and_clears_cooldown() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    // Start PARKED (obtain reports AuthRequired) → AwaitingAuth + cooldown set, and
    // `on_authenticated` has NOT fired (nothing authenticated yet).
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(set.in_cooldown(&id), "a parked bring-up sets a cooldown");
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth { .. }
    ));

    // A clean interactive flow (no racing commit) ends in a bundle-less success.
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: None,
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();
    // The fence passed: the connection transitioned to Authenticated, the cooldown
    // was cleared, and the owner-runtime transition ran the lifecycle hook before
    // the terminal event became observable.
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ),
        "an un-superseded Succeeded{{None}} must authenticate (no false-discard)",
    );
    assert!(
        !set.in_cooldown(&id),
        "the legitimate keep-creds path clears the cooldown",
    );
    assert_eq!(
        driver.on_authenticateds(),
        1,
        "the keep-creds success block armed refresh via its spawned task (on_authenticated fired once)",
    );
}

/// 3537944250: `with_recovery` whose refresh fails with a credential-class error
/// parks the connection + emits Updated (rather than leaving it Authenticated
/// with dead creds and surfacing the same error forever).
#[tokio::test]
async fn with_recovery_credential_refresh_failure_parks() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // The recovery refresh fails with a revoked-class error.
    driver.push_refresh(Err(cred_error(ErrorCode::AuthExpired)));
    let mut updates = set.subscribe();
    let result: Result<&str> = set
        .with_recovery(&id, || async { Err(cred_error(ErrorCode::AuthExpired)) })
        .await;
    assert_eq!(result.unwrap_err().code(), ErrorCode::AuthExpired);
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "failed recovery refresh must park the connection"
    );
    assert!(matches!(
        updates.next().await,
        Some(Ok(ConnectionChange::Updated(_)))
    ));
}

/// 3537944250 (transient): a transient recovery-refresh failure keeps the
/// connection Authenticated (a later op / background refresh may recover).
#[tokio::test]
async fn with_recovery_transient_refresh_failure_stays_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver.push_refresh(Err(cred_error(ErrorCode::Transient)));
    let result: Result<&str> = set
        .with_recovery(&id, || async { Err(cred_error(ErrorCode::AuthExpired)) })
        .await;
    assert!(result.is_err());
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
}

/// A parked connection whose data-path op SUCCEEDS is promoted: the op proves
/// the credentials the probe could not, and the connection stops reporting
/// `AwaitingAuth`. The `Updated` fires so subscribers see it, and the
/// promotion carries no `expires_at` — a successful op says nothing about
/// expiry.
#[tokio::test]
async fn with_recovery_success_promotes_a_parked_connection() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    let state = set
        .add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "setup: the rejected validate must park, got {state:?}"
    );
    let mut updates = set.subscribe();

    let result: Result<&str> = set
        .with_recovery_promoting_if(&id, || true, || async { Ok("ok") })
        .await;

    assert_eq!(result.unwrap(), "ok");
    match set.auth_state(&id).unwrap() {
        ConnectionAuthState::Authenticated { expires_at, .. } => {
            assert!(expires_at.is_none(), "a successful op implies no expiry");
        }
        other => panic!("a successful op must promote the connection, got {other:?}"),
    }
    // What subscribers actually receive matters: an `Updated` carrying a stale
    // view, or one for another connection, is the failure the identity
    // machinery exists to prevent.
    match updates.next().await {
        Some(Ok(ConnectionChange::Updated(view))) => {
            assert_eq!(view.id, id, "the Updated must name this connection");
            assert!(
                matches!(view.auth_state, ConnectionAuthState::Authenticated { .. }),
                "subscribers must see the promoted state, got {:?}",
                view.auth_state
            );
        }
        other => panic!("expected an Updated for the promoted connection, got {other:?}"),
    }
    assert_eq!(driver.refreshes(), 0, "promotion grants nothing");
}

/// `with_recovery` — the helper every plugin that has not wired acceptance
/// evidence still uses — promotes nothing at all, whatever the op returns.
#[tokio::test]
async fn with_recovery_never_promotes() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let result: Result<&str> = set.with_recovery(&id, || async { Ok("ok") }).await;
    assert_eq!(result.unwrap(), "ok");
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "with_recovery must leave the connection exactly as it found it"
    );
}

/// A run the backend did not accept promotes nothing, however successful the
/// operation looked — otherwise a connection holding a rejected key would
/// report `Authenticated` off a locally-produced answer.
#[tokio::test]
async fn with_recovery_success_the_backend_did_not_accept_does_not_promote() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let result: Result<&str> = set
        .with_recovery_promoting_if(&id, || false, || async { Ok("ok") })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "a success the backend never saw must leave the connection parked"
    );
}

/// The promotion is fenced on entry IDENTITY, not on the id. An op that
/// started against one connection must not vindicate a DIFFERENT connection
/// that was registered under the same id while it was in flight — its
/// credentials were never exercised.
#[tokio::test]
async fn with_recovery_success_does_not_promote_a_re_added_connection() {
    let set = set();
    let first_driver = Arc::new(MockDriver::new());
    first_driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), first_driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // The op removes the connection and re-adds the SAME id with a different
    // driver whose credentials are refused, then succeeds — standing in for an
    // op that was in flight across a remove-then-re-add.
    let set_for_op = set.clone();
    let successor = Arc::new(MockDriver::new());
    successor.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let result: Result<&str> = set
        .with_recovery_promoting_if(
            &id,
            || true,
            || {
                let set = set_for_op.clone();
                let successor = successor.clone();
                let id = id.clone();
                async move {
                    set.remove_connection(&id).await.unwrap();
                    set.add_connection(conn("c1"), successor, oauth_bundle(None), None)
                        .await
                        .unwrap();
                    Ok("ok")
                }
            },
        )
        .await;

    assert_eq!(result.unwrap(), "ok");
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "the successor's credentials were never exercised and must stay parked"
    );
}

/// `with_promotion_if` is the no-retry sibling, for operations whose body is
/// consumed. It promotes on the same evidence and carries the same
/// capture-before-the-op identity fence, which is the part a refactor could
/// silently drop: looking the entry up after the op would vindicate whatever is
/// registered under that id by then.
#[tokio::test]
async fn with_promotion_if_promotes_and_fences_on_identity() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // Evidence the backend accepted the op promotes it, with no retry loop.
    let result: Result<&str> = set
        .with_promotion_if(&id, || true, async { Ok("ok") })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(driver.refreshes(), 0, "no retry loop on this path");

    // A successor registered under the same id while the op ran is NOT
    // vindicated by it.
    let successor = Arc::new(MockDriver::new());
    successor.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let set_for_op = set.clone();
    let id_for_op = id.clone();
    let result: Result<&str> = set
        .with_promotion_if(&id, || true, async move {
            set_for_op.remove_connection(&id_for_op).await.unwrap();
            set_for_op
                .add_connection(conn("c1"), successor, oauth_bundle(None), None)
                .await
                .unwrap();
            Ok("ok")
        })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "the successor's credentials were never exercised"
    );
}

/// The `is_live` fence, which the re-add case cannot reach: an operation whose
/// connection is REMOVED while it runs must not emit an `Updated` for an id
/// subscribers have just seen `Removed`. The pre-op capture alone does not
/// cover this — the captured entry is exactly the one being promoted — so
/// without the fence a dead connection surfaces as an update with nothing
/// following it.
#[tokio::test]
async fn a_removed_connection_is_not_promoted_or_announced() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let mut updates = set.subscribe();

    let set_for_op = set.clone();
    let id_for_op = id.clone();
    let result: Result<&str> = set
        .with_recovery_promoting_if(
            &id,
            || true,
            || {
                let set = set_for_op.clone();
                let id = id_for_op.clone();
                async move {
                    set.remove_connection(&id).await.unwrap();
                    Ok("ok")
                }
            },
        )
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(
        set.auth_state(&id).is_none(),
        "the connection is gone, not promoted"
    );
    match updates.next().await {
        Some(Ok(ConnectionChange::Removed { id: removed })) => assert_eq!(removed, id),
        other => panic!("expected a Removed for the retired connection, got {other:?}"),
    }
    // And nothing after it. An `Updated` here would resurrect an id subscribers
    // have just been told is gone, with nothing following to retire it again.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            futures::StreamExt::next(&mut updates)
        )
        .await
        .is_err(),
        "a removed connection must not be announced again"
    );
}

/// The control: an `Anonymous` connection has no credentials to vindicate, so a
/// successful op leaves it exactly as it was.
#[tokio::test]
async fn with_recovery_success_leaves_an_anonymous_connection_anonymous() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::Anonymous));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let result: Result<&str> = set
        .with_recovery_promoting_if(&id, || true, || async { Ok("ok") })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Anonymous
    ));
}

/// The other control: `AuthFailed` is latched for the host to act on, and a
/// successful op does not quietly clear it.
#[tokio::test]
async fn with_recovery_success_leaves_auth_failed_latched() {
    let config = ConnectionSetConfig {
        max_auth_attempts: 3,
        ..ConnectionSetConfig::default()
    };
    let set = Arc::new(ConnectionSet::new(config));
    let driver = Arc::new(MockDriver::new());
    for _ in 0..5 {
        driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    }
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let _ = set.bring_up(&id, true, None).await;
    let _ = set.bring_up(&id, true, None).await;
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AuthFailed { .. }
        ),
        "setup: the attempt threshold must latch AuthFailed"
    );
    let result: Result<&str> = set
        .with_recovery_promoting_if(&id, || true, || async { Ok("ok") })
        .await;
    assert_eq!(result.unwrap(), "ok");
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AuthFailed { .. }
    ));
}

/// 3537947255: two concurrent `with_recovery` ops recovering from the same
/// expiry drive EXACTLY ONE refresh grant (the second coalesces via `cred_gen`),
/// so a rotating refresh token is never granted concurrently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_recovery_coalesces_concurrent_refreshes_to_one_grant() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // Gate the first refresh so it holds the single-flight lock until we release.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.push_refresh(Ok(Refreshed {
        credentials: oauth_bundle(None),
        expires_at: None,
    }));

    let op = |tag: &'static str| {
        let a = Arc::new(AtomicUsize::new(0));
        move || {
            let a = a.clone();
            async move {
                if a.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(tag)
                }
            }
        }
    };

    let s1 = set.clone();
    let id1 = id.clone();
    let op1 = op("one");
    let t1 = tokio::spawn(async move { s1.with_recovery(&id1, op1).await });
    // Wait until op1 is parked inside the gated refresh (holding the lock).
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let op2 = op("two");
    let t2 = set.with_recovery(&id, op2);
    tokio::pin!(t2);
    // op2's first attempt fails at once, so the only await that can leave it
    // pending is the single-flight lock op1 holds: pending proves op2 captured
    // the pre-refresh generation and queued.
    assert!(futures::poll!(&mut t2).is_pending());
    gate.notify_one(); // release op1's refresh
    let (r1, r2) = tokio::join!(t1, t2);
    assert_eq!(r1.unwrap().unwrap(), "one");
    assert_eq!(r2.unwrap(), "two");
    assert_eq!(
        driver.refreshes(),
        1,
        "concurrent recoveries drove one grant"
    );
}

/// Bound timer synchronization so a stopped refresh task fails the test promptly.
async fn wait_for_background_refresh(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("background refresh made progress");
}

fn background_pair(name: &str) -> SecretBundle {
    crate::connection::credential_conformance::activation_bundle(
        name,
        Some(name),
        Some(Duration::from_secs(3600)),
        None,
    )
}

async fn background_setup(
    stable: bool,
) -> (Arc<ConnectionSet<MockDriver>>, Arc<ConnEntry<MockDriver>>) {
    background_setup_with_skew(stable, Duration::ZERO).await
}

async fn background_setup_with_skew(
    stable: bool,
    refresh_skew: Duration,
) -> (Arc<ConnectionSet<MockDriver>>, Arc<ConnEntry<MockDriver>>) {
    let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
        refresh_skew,
        min_refresh_delay: Duration::from_millis(3),
        max_auth_attempts: 2,
        ..ConnectionSetConfig::default()
    }));
    let driver = if stable {
        stable_driver("background")
    } else {
        Arc::new(MockDriver::new())
    };
    let mut initial = background_pair("initial");
    if !stable {
        // A non-persistable bearer models a Never lineage without a durable id.
        if let Some(SecretValue::OAuthToken { refresh, .. }) = initial.fields.get_mut("oauth") {
            *refresh = None;
        }
    }
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(initial.clone()),
        expires_at: oauth_expiry(&initial),
    }));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver, initial, None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert_eq!(
        entry.state.lock().stored,
        if stable {
            StoredLineage::Held(1)
        } else {
            StoredLineage::Never
        }
    );
    (set, entry)
}

async fn never_persisted_parked_setup(
    transient_failure: bool,
) -> (Arc<ConnectionSet<MockDriver>>, Arc<ConnEntry<MockDriver>>) {
    let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
        refresh_skew: Duration::ZERO,
        min_refresh_delay: Duration::from_millis(3),
        max_auth_attempts: 1,
        ..ConnectionSetConfig::default()
    }));
    let driver = stable_driver("awaiting-first-peer");
    driver.push_validate(if transient_failure {
        Err(cred_error(ErrorCode::Transient))
    } else {
        Ok(MockValidated::AwaitingInteractive {
            reason: AuthReason::NeverAuthenticated,
        })
    });
    set.add_connection(conn("c1"), driver, SecretBundle::default(), None)
        .await
        .unwrap();
    let entry = set.entry(&ConnectionId("c1".into())).unwrap();
    assert_eq!(entry.state.lock().stored, StoredLineage::Never);
    if transient_failure {
        assert!(matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::AuthFailed { .. }
        ));
    } else {
        assert!(matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
    }
    assert!(entry.driver.store.lock().pair.is_none());
    (set, entry)
}

fn arm_background_refresh(
    set: &Arc<ConnectionSet<MockDriver>>,
    entry: &Arc<ConnEntry<MockDriver>>,
) {
    // Wake independently of the long access TTL so peer actions precede the read.
    set.spawn_refresh(entry, Some(SystemTime::now()));
}

fn arm_due_background_refresh(
    set: &Arc<ConnectionSet<MockDriver>>,
    entry: &Arc<ConnEntry<MockDriver>>,
) {
    // A scheduled grant requires the held bearer to be inside the refresh skew.
    if let ConnectionAuthState::Authenticated { expires_at, .. } =
        &mut entry.state.lock().connection.auth_state
    {
        *expires_at = Some(SystemTime::now() + set.config.refresh_skew / 2);
    } else {
        panic!("a scheduled grant starts authenticated");
    }
    arm_background_refresh(set, entry);
}

async fn more_background_wakes(set: &ConnectionSet<MockDriver>, entry: &ConnEntry<MockDriver>) {
    let count = u64::from(set.config.max_auth_attempts) + 3;
    let loads = entry.driver.loads();
    wait_for_background_refresh(|| entry.driver.loads() >= loads + count as usize).await;
    assert!(entry.driver.loads() >= loads + count as usize);
}

async fn assert_background_adopted(
    entry: &ConnEntry<MockDriver>,
    pair: &SecretBundle,
    activates_before: usize,
) {
    wait_for_background_refresh(|| {
        entry.driver.installed().as_ref() == Some(pair)
            && entry.driver.activates() > activates_before
    })
    .await;
    let state = entry.state.lock();
    assert_eq!(&state.credentials, pair);
    assert!(matches!(
        state.connection.auth_state,
        ConnectionAuthState::Authenticated { expires_at, .. } if expires_at == oauth_expiry(pair)
    ));
    assert_eq!(
        state.stored,
        StoredLineage::Held(entry.driver.store_generation().unwrap())
    );
    assert_eq!(state.attempts, 0);
    assert!(!state.persist_debt);
    assert_eq!(entry.driver.activates(), activates_before + 1);
    assert_eq!(entry.driver.store.lock().credentials(), Some(pair));
}

#[tokio::test]
async fn refresh_cas_conflict_adopts_the_store_and_latches_no_debt() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let id = entry.state.lock().connection.id.clone();
    let generation = driver.store_generation().unwrap();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let activates = driver.activates();
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    let successor = background_pair("grant-successor");
    driver.push_refresh(Ok(Refreshed {
        expires_at: oauth_expiry(&successor),
        credentials: successor,
    }));
    arm_due_background_refresh(&set, &entry);
    wait_for_background_refresh(|| driver.refreshes() == 1).await;
    assert_eq!(refresh_input_tokens(driver), vec!["initial"]);

    // The store changes after the read but before the grant's conditional write.
    let peer = background_pair("peer");
    driver.peer_replace(peer.clone());
    let peer_generation = driver.store_generation().unwrap();
    gate.notify_one();

    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.last_expect(), Some(Expect::Generation(generation)));
    assert_eq!(driver.store_generation(), Some(peer_generation));
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
    assert_eq!(set.persist_debt(&id), Some(false));
    assert_eq!(set.credentials(&id), Some(peer));
    assert_eq!(driver.refreshes(), 1);
}

#[tokio::test]
async fn a_never_persisted_connection_adopts_rather_than_clobbers_a_peer_pair() {
    let set = set();
    let driver = stable_driver("never-persisted");
    let initial = crate::connection::credential_conformance::activation_bundle(
        "initial-access",
        None,
        Some(Duration::from_secs(3600)),
        None,
    );
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(initial.clone()),
        expires_at: oauth_expiry(&initial),
    }));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), initial, None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert_eq!(entry.state.lock().stored, StoredLineage::Never);
    assert!(driver.store.lock().pair.is_none());
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let activates = driver.activates();
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    let successor = background_pair("first-persistable-grant");
    driver.push_refresh(Ok(Refreshed {
        expires_at: oauth_expiry(&successor),
        credentials: successor,
    }));
    // Use reactive recovery so the default timer floor does not delay the race.
    let recovery = {
        let set = set.clone();
        let id = id.clone();
        tokio::spawn(async move {
            let calls = AtomicUsize::new(0);
            set.with_recovery(&id, || {
                let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        Err(cred_error(ErrorCode::AuthExpired))
                    } else {
                        Ok(())
                    }
                }
            })
            .await
        })
    };
    wait_for_background_refresh(|| driver.refreshes() == 1).await;
    let peer = background_pair("peer");
    driver.peer_replace(peer.clone());
    let peer_generation = driver.store_generation().unwrap();
    gate.notify_one();
    recovery.await.unwrap().unwrap();

    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.last_expect(), Some(Expect::Absent));
    assert_eq!(driver.store_generation(), Some(peer_generation));
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
    assert_eq!(set.persist_debt(&id), Some(false));
    assert_eq!(driver.refreshes(), 1);
}

#[tokio::test]
async fn interactive_sign_in_preserves_a_peer_after_its_predecessor_was_deleted() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    lock.contended.store(false, Ordering::SeqCst);
    let driver = &entry.driver;
    let id = entry.state.lock().connection.id.clone();
    driver.peer_delete();
    let (credentials, cred_gen) = {
        let state = entry.state.lock();
        (state.credentials.clone(), state.cred_gen)
    };
    let missing = set
        .coalesced_refresh(
            &entry,
            &credentials,
            cred_gen,
            driver.identity_gen(),
            RefreshIntent::Observe,
        )
        .await;
    assert!(matches!(
        missing,
        WakeOutcome::KeepServing(KeepReason::Gone)
    ));
    assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
    let peer = background_pair("peer");
    driver.peer_replace(peer.clone());
    let generation = driver.store_generation().unwrap();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let signed_in = background_pair("signed-in");
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(signed_in.clone()),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();

    assert!(matches!(events.last(), Some(AuthEvent::Failed { error })
        if error.code() == ErrorCode::AuthCancelled));
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(driver.store.lock().credentials(), Some(&peer));
    assert_eq!(driver.store_generation(), Some(generation));
    assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
    assert!(entry.state.lock().pending_interactive_sign_in.is_none());
    assert_eq!(set.credentials(&id), None);
    assert!(entry.state.lock().interactive_superseded);
    assert_eq!(driver.installed(), Some(signed_in));
    assert_eq!(set.persist_debt(&id), Some(false));
    assert!(matches!(
        set.auth_state(&id),
        Some(ConnectionAuthState::AwaitingAuth { .. })
    ));
    assert_eq!(driver.refreshes(), 0);
    entry.cancel.cancel();
}

#[tokio::test]
async fn store_read_error_keeps_serving_and_never_grants_in_memory() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let serving = entry.state.lock().connection.auth_state.clone();
    let credentials = entry.state.lock().credentials.clone();
    let generation = driver.store_generation().unwrap();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    driver.load_error.store(true, Ordering::SeqCst);
    arm_background_refresh(&set, &entry);
    more_background_wakes(&set, &entry).await;

    assert_eq!(entry.state.lock().connection.auth_state, serving);
    assert_eq!(entry.state.lock().credentials, credentials);
    assert_eq!(entry.state.lock().stored, StoredLineage::Held(generation));
    assert_eq!(entry.state.lock().attempts, 0);
    assert!(entry.state.lock().history.is_empty());
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert!(!entry.refresh_task.lock().as_ref().unwrap().is_finished());

    // A recovered store is still polled and its fresh pair can resume adoption.
    let peer = background_pair("peer");
    let activates = driver.activates();
    driver.peer_replace(peer.clone());
    driver.load_error.store(false, Ordering::SeqCst);
    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.refreshes(), 0);
}

#[tokio::test]
async fn never_persisted_parked_connections_observe_until_a_peer_signs_in() {
    for transient_failure in [false, true] {
        for refresh_only in [false, true] {
            let (set, entry) = never_persisted_parked_setup(transient_failure).await;
            let driver = &entry.driver;
            let (parked, attempts, history_len, last_probed, cred_gen) = {
                let state = entry.state.lock();
                (
                    state.connection.auth_state.clone(),
                    state.attempts,
                    state.history.len(),
                    state.connection.last_probed,
                    state.cred_gen,
                )
            };
            assert!(
                entry
                    .refresh_task
                    .lock()
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
            );

            // Neither absence nor a failed read can grant from empty credentials
            // or consume another authentication attempt while waiting for a peer.
            for read_error in [false, true, false] {
                driver.load_error.store(read_error, Ordering::SeqCst);
                more_background_wakes(&set, &entry).await;
                let state = entry.state.lock();
                assert_eq!(state.connection.auth_state, parked);
                assert_eq!(state.connection.last_probed, last_probed);
                assert_eq!(state.attempts, attempts);
                assert_eq!(state.history.len(), history_len);
                assert_eq!(state.cred_gen, cred_gen);
                assert_eq!(state.stored, StoredLineage::Never);
                assert!(!state.persist_debt);
                assert_eq!(driver.validates(), 1);
                assert_eq!(driver.refreshes(), 0);
                assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
                assert!(driver.store.lock().pair.is_none());
            }

            let activates = driver.activates();
            let mut peer = background_pair("peer");
            let expected = if refresh_only {
                if let Some(SecretValue::OAuthToken {
                    token, expires_at, ..
                }) = peer.fields.get_mut("oauth")
                {
                    token.0.clear();
                    *expires_at = None;
                }
                driver.rotate_refresh.store(true, Ordering::SeqCst);
                driver.refresh_commits_live.store(true, Ordering::SeqCst);
                named_bundle("peer+")
            } else {
                peer.clone()
            };
            driver.peer_replace(peer);
            if refresh_only {
                wait_for_background_refresh(|| {
                    let installed = driver.installed();
                    let state = entry.state.lock();
                    installed.as_ref() == Some(&expected)
                        && state.credentials == expected
                        && matches!(
                            state.connection.auth_state,
                            ConnectionAuthState::Authenticated { .. }
                        )
                })
                .await;
                assert_eq!(
                    driver.activates(),
                    activates,
                    "refresh commits its live session"
                );
            } else {
                assert_background_adopted(&entry, &expected, activates).await;
            }
            {
                let state = entry.state.lock();
                assert_eq!(state.credentials, expected);
                assert!(matches!(
                    state.connection.auth_state,
                    ConnectionAuthState::Authenticated { expires_at, .. }
                        if expires_at == oauth_expiry(&expected)
                ));
                assert_eq!(
                    state.stored,
                    StoredLineage::Held(driver.store_generation().unwrap())
                );
                assert_eq!(state.attempts, 0);
                assert!(!state.persist_debt);
                assert_eq!(driver.store.lock().credentials(), Some(&expected));
            }
            assert_eq!(driver.validates(), 1);
            assert_eq!(driver.refreshes(), usize::from(refresh_only));
            assert_eq!(
                driver.persist_calls.load(Ordering::SeqCst),
                usize::from(refresh_only)
            );
            if refresh_only {
                assert_eq!(refresh_input_tokens(driver), vec!["peer"]);
            }
        }
    }
}

#[tokio::test]
async fn a_parked_never_persisted_credential_update_starts_observation() {
    for transient_failure in [false, true] {
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
            refresh_skew: Duration::ZERO,
            min_refresh_delay: Duration::from_millis(3),
            max_auth_attempts: 1,
            ..ConnectionSetConfig::default()
        }));
        let driver = stable_driver("update-before-first-peer");
        let initial = crate::connection::credential_conformance::activation_bundle(
            "initial-access",
            None,
            None,
            None,
        );
        driver.push_validate(Ok(MockValidated::Authenticated {
            credentials: Some(initial.clone()),
            expires_at: None,
        }));
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), initial, None)
            .await
            .unwrap();
        let entry = set.entry(&id).unwrap();
        assert_eq!(entry.state.lock().stored, StoredLineage::Never);
        assert!(entry.refresh_task.lock().is_none());

        driver.push_validate(if transient_failure {
            Err(cred_error(ErrorCode::Transient))
        } else {
            Ok(MockValidated::AwaitingInteractive {
                reason: AuthReason::NeverAuthenticated,
            })
        });
        let error = set
            .update_credentials(&id, SecretBundle::default(), None)
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            if transient_failure {
                ErrorCode::Transient
            } else {
                ErrorCode::AuthRequired
            }
        );
        let (parked, attempts, history_len) = {
            let state = entry.state.lock();
            (
                state.connection.auth_state.clone(),
                state.attempts,
                state.history.len(),
            )
        };
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        assert!(
            entry
                .refresh_task
                .lock()
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        );
        for read_error in [false, true, false] {
            driver.load_error.store(read_error, Ordering::SeqCst);
            more_background_wakes(&set, &entry).await;
            let state = entry.state.lock();
            assert_eq!(state.connection.auth_state, parked);
            assert_eq!(state.attempts, attempts);
            assert_eq!(state.history.len(), history_len);
            assert_eq!(state.stored, StoredLineage::Never);
            assert_eq!(driver.validates(), 2);
            assert_eq!(driver.refreshes(), 0);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert!(driver.store.lock().pair.is_none());
        }

        let peer = background_pair("peer");
        let activates = driver.activates();
        driver.peer_replace(peer.clone());
        assert_background_adopted(&entry, &peer, activates).await;
        assert_eq!(driver.validates(), 2);
        assert_eq!(driver.refreshes(), 0);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    }
}

#[tokio::test]
async fn removing_a_never_persisted_parked_connection_stops_observation() {
    let (set, entry) = never_persisted_parked_setup(false).await;
    more_background_wakes(&set, &entry).await;
    let id = entry.state.lock().connection.id.clone();
    set.remove_connection(&id).await.unwrap();
    let loads = entry.driver.loads();
    entry
        .driver
        .peer_replace(background_pair("peer-after-removal"));
    tokio::time::sleep(set.config.min_refresh_delay * 10).await;

    assert_eq!(entry.driver.loads(), loads);
    assert_eq!(entry.driver.validates(), 1);
    assert_eq!(entry.driver.refreshes(), 0);
    assert_eq!(entry.driver.activates(), 0);
    assert_eq!(entry.driver.persist_calls.load(Ordering::SeqCst), 0);
    assert!(entry.refresh_task.lock().is_none());
    assert!(entry.cancel.is_cancelled());
    assert!(set.connection(&id).is_none());
}

#[tokio::test]
async fn parked_client_credentials_observe_without_granting_and_recover_on_401() {
    for verify_failure in [false, true] {
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
            refresh_skew: Duration::ZERO,
            min_refresh_delay: Duration::from_millis(3),
            max_auth_attempts: 2,
            ..ConnectionSetConfig::default()
        }));
        let driver = stable_driver("parked-m2m");
        let pair = |access| {
            crate::connection::credential_conformance::activation_bundle(
                access,
                None,
                Some(Duration::from_secs(3600)),
                Some(("client", "secret")),
            )
        };
        let initial = pair("initial-access");
        if verify_failure {
            driver.push_validate(Ok(MockValidated::Authenticated {
                credentials: Some(initial.clone()),
                expires_at: oauth_expiry(&initial),
            }));
            driver.push_verify(Err(cred_error(ErrorCode::Transient)));
        } else {
            driver.push_validate(Err(cred_error(ErrorCode::Transient)));
        }
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), initial.clone(), None)
            .await
            .unwrap();
        let entry = set.entry(&id).unwrap();
        let (parked, attempts, history_len) = {
            let state = entry.state.lock();
            assert!(matches!(
                state.connection.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ));
            assert_eq!(state.stored, StoredLineage::Never);
            (
                state.connection.auth_state.clone(),
                state.attempts,
                state.history.len(),
            )
        };
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let successor = pair("renewed-access");
        driver.push_refresh(Ok(Refreshed {
            expires_at: oauth_expiry(&successor),
            credentials: successor.clone(),
        }));

        // The parked timer observes the empty store without consuming the
        // replayable machine grant or another authentication attempt.
        more_background_wakes(&set, &entry).await;
        {
            let state = entry.state.lock();
            assert_eq!(state.connection.auth_state, parked);
            assert_eq!(state.attempts, attempts);
            assert_eq!(state.history.len(), history_len);
            assert_eq!(state.stored, StoredLineage::Never);
        }
        assert_eq!(driver.refreshes(), 0);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert!(driver.store.lock().pair.is_none());

        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.load_gate.lock() = Some(gate.clone());
        let loads = driver.loads();
        arm_background_refresh(&set, &entry);
        wait_for_background_refresh(|| driver.loads() > loads).await;

        let operations = AtomicUsize::new(0);
        let recovery = set.with_recovery(&id, || async {
            if operations.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        });
        tokio::pin!(recovery);
        // The observer holds the bring-up lock while reading. This recovery
        // must still grant after the observer reports an unchanged empty store.
        assert!(futures::poll!(&mut recovery).is_pending());
        assert_eq!(operations.load(Ordering::SeqCst), 1);
        *driver.load_gate.lock() = None;
        gate.notify_one();

        tokio::time::timeout(Duration::from_secs(5), recovery)
            .await
            .expect("parked machine recovery completed")
            .unwrap();
        assert_eq!(operations.load(Ordering::SeqCst), 2);
        assert_eq!(driver.refreshes(), 1);
        assert_eq!(*driver.refresh_inputs.lock(), vec![initial]);
        assert_eq!(set.credentials(&id), Some(successor));
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        assert_eq!(entry.state.lock().stored, StoredLineage::Never);
        assert_eq!(entry.state.lock().attempts, 0);
        assert_eq!(set.persist_debt(&id), Some(false));
        assert!(driver.store.lock().pair.is_none());
        assert_eq!(driver.deletes(), 0);
    }
}

#[tokio::test]
async fn client_credentials_connection_is_unaffected_by_an_empty_store() {
    let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
        refresh_skew: Duration::ZERO,
        min_refresh_delay: Duration::from_millis(3),
        ..ConnectionSetConfig::default()
    }));
    let driver = stable_driver("m2m");
    let pair = |access| {
        crate::connection::credential_conformance::activation_bundle(
            access,
            None,
            Some(Duration::from_secs(3600)),
            Some(("client", "secret")),
        )
    };
    let initial = pair("initial-access");
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: Some(initial.clone()),
        expires_at: oauth_expiry(&initial),
    }));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), initial.clone(), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    assert_eq!(entry.state.lock().stored, StoredLineage::Never);
    assert!(driver.store.lock().pair.is_none());
    let successor = pair("renewed-access");
    driver.push_refresh(Ok(Refreshed {
        expires_at: oauth_expiry(&successor),
        credentials: successor.clone(),
    }));

    arm_background_refresh(&set, &entry);
    wait_for_background_refresh(|| entry.state.lock().credentials == successor).await;

    assert_eq!(*driver.refresh_inputs.lock(), vec![initial]);
    assert_eq!(driver.refreshes(), 1);
    assert_eq!(set.credentials(&id), Some(successor));
    assert!(matches!(
        set.auth_state(&id),
        Some(ConnectionAuthState::Authenticated { .. })
    ));
    assert_eq!(entry.state.lock().stored, StoredLineage::Never);
    assert_eq!(entry.state.lock().attempts, 0);
    assert_eq!(set.persist_debt(&id), Some(false));
    assert!(driver.store.lock().pair.is_none());
    assert_eq!(driver.deletes(), 0);
}

#[tokio::test]
async fn fresh_nonpersistable_replacement_retires_only_its_committed_lineage() {
    for accepted in [true, false] {
        let (set, entry) = background_setup(true).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let stored = driver.store.lock().stored().unwrap();
        let machine = crate::connection::credential_conformance::activation_bundle(
            "machine-access",
            None,
            Some(Duration::from_secs(3600)),
            Some(("client", "secret")),
        );
        if !accepted {
            driver.push_verify(Err(cred_error(ErrorCode::PermissionDenied)));
        }
        let result = set.update_credentials(&id, machine, None).await;
        if accepted {
            assert!(matches!(
                result.unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            assert_eq!(entry.state.lock().stored, StoredLineage::Never);
            assert_eq!(set.persist_debt(&id), Some(false));
        } else {
            assert!(result.is_err());
            assert_eq!(
                entry.state.lock().stored,
                StoredLineage::Held(stored.generation)
            );
        }
        assert_eq!(driver.store_generation(), Some(stored.generation));
        assert_eq!(driver.store.lock().credentials(), Some(&stored.credentials));
    }
}

#[tokio::test]
async fn recover_adopts_a_peer_pair_on_401() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let id = entry.state.lock().connection.id.clone();
    let peer = background_pair("peer");
    let activates = driver.activates();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    driver.peer_replace(peer.clone());
    let error = Error::new(ErrorCode::AuthExpired, "backend returned HTTP 401");
    assert_eq!(
        driver.classify(&error),
        AuthErrorClass::RecoverableCredential
    );
    let calls = AtomicUsize::new(0);

    let result = set
        .with_recovery(&id, || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            let result = if first {
                Err(error.clone())
            } else {
                assert_eq!(set.credentials(&id), Some(peer.clone()));
                assert_eq!(driver.installed(), Some(peer.clone()));
                Ok("retried with peer access")
            };
            async move { result }
        })
        .await
        .unwrap();

    assert_eq!(result, "retried with peer access");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
}

#[tokio::test]
async fn bring_up_serves_a_fresh_stored_access_token_without_a_grant() {
    let set = set();
    let driver = stable_driver("fresh-stored-access");
    let stored = background_pair("stored");
    driver.peer_replace(stored.clone());
    let generation = driver.store_generation().unwrap();
    // The driver's obtain echoes its input: a usable stored bearer needs no grant.
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: oauth_expiry(&stored),
    }));
    let id = ConnectionId("c1".into());
    let state = set
        .add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();

    assert!(
        matches!(state, ConnectionAuthState::Authenticated { expires_at, .. }
        if expires_at == oauth_expiry(&stored))
    );
    assert_eq!(set.credentials(&id), Some(stored.clone()));
    assert_eq!(driver.installed(), Some(stored.clone()));
    assert_eq!(driver.store.lock().credentials(), Some(&stored));
    assert_eq!(driver.store_generation(), Some(generation));
    assert_eq!(
        set.entry(&id).unwrap().state.lock().stored,
        StoredLineage::Held(generation)
    );
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.verifies(), 1);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.last_expect(), Some(Expect::Generation(generation)));
    assert_eq!(set.persist_debt(&id), Some(false));
}

/// Transient failures preserve authentication and attempts while the timer retries.
#[tokio::test]
async fn background_refresh_transient_failure_keeps_authenticated() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let successor = background_pair("successor");
    driver.push_refresh(Err(cred_error(ErrorCode::Transient)));
    driver.push_refresh(Ok(Refreshed {
        credentials: successor.clone(),
        expires_at: oauth_expiry(&successor),
    }));
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    arm_due_background_refresh(&set, &entry);
    let serving = entry.state.lock().connection.auth_state.clone();
    wait_for_background_refresh(|| driver.refreshes() == 1).await;
    gate.notify_one();
    wait_for_background_refresh(|| driver.refreshes() == 2).await;
    assert_eq!(entry.state.lock().connection.auth_state, serving);
    assert_eq!(entry.state.lock().attempts, 0);
    assert!(entry.state.lock().history.is_empty());
    gate.notify_one();
    wait_for_background_refresh(|| entry.state.lock().credentials == successor).await;
    assert!(matches!(
        entry.state.lock().connection.auth_state,
        ConnectionAuthState::Authenticated { expires_at, .. } if expires_at == oauth_expiry(&successor)
    ));
    assert_eq!(driver.refreshes(), 2);
    assert_eq!(entry.state.lock().attempts, 0);
}

/// Without a durable lineage, a credential failure parks and ends the timer.
#[tokio::test]
async fn background_refresh_credential_failure_parks_and_stops() {
    let (set, entry) = background_setup(false).await;
    let driver = &entry.driver;
    driver.push_refresh(Err(cred_error(ErrorCode::AuthExpired)));
    arm_background_refresh(&set, &entry);
    wait_for_background_refresh(|| {
        entry
            .refresh_task
            .lock()
            .as_ref()
            .is_some_and(|task| task.is_finished())
    })
    .await;
    assert!(matches!(
        entry.state.lock().connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            ..
        }
    ));
    assert_eq!(entry.state.lock().attempts, 1);
    assert_eq!(driver.refreshes(), 1);
    let loads = driver.loads();
    tokio::time::sleep(set.config.min_refresh_delay * 10).await;
    assert_eq!(driver.refreshes(), 1);
    assert_eq!(driver.loads(), loads);
    assert_eq!(entry.state.lock().attempts, 1);
}

/// A failed durable grant parks once, then a peer's new pair resumes service.
#[tokio::test]
async fn background_refresh_credential_failure_parks_once_then_adopts() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    driver.push_refresh(Err(cred_error(ErrorCode::AuthExpired)));
    arm_due_background_refresh(&set, &entry);
    wait_for_background_refresh(|| entry.state.lock().attempts == 1).await;
    let parked = entry.state.lock().connection.auth_state.clone();
    assert!(matches!(
        parked,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            ..
        }
    ));
    more_background_wakes(&set, &entry).await;
    assert_eq!(entry.state.lock().connection.auth_state, parked);
    assert_eq!(entry.state.lock().attempts, 1);
    assert_eq!(entry.state.lock().history.len(), 1);
    assert_eq!(driver.refreshes(), 1);

    let peer = background_pair("peer");
    let activates = driver.activates();
    driver.peer_replace(peer.clone());
    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.refreshes(), 1, "adoption does not grant again");
}

/// Permission denial stops grants while the durable-store polling continues.
#[tokio::test]
async fn background_refresh_permission_denied_parks_and_stops() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    driver.push_refresh(Err(cred_error(ErrorCode::PermissionDenied)));
    arm_due_background_refresh(&set, &entry);
    wait_for_background_refresh(|| entry.state.lock().attempts == 1).await;
    let parked = entry.state.lock().connection.auth_state.clone();
    assert!(matches!(parked, ConnectionAuthState::AwaitingAuth { .. }));
    more_background_wakes(&set, &entry).await;
    assert_eq!(entry.state.lock().connection.auth_state, parked);
    assert_eq!(entry.state.lock().attempts, 1);
    assert_eq!(entry.state.lock().history.len(), 1);
    assert_eq!(driver.refreshes(), 1, "a denial is not granted again");
}

#[tokio::test]
async fn background_refresh_adopts_a_changed_stored_pair_without_a_grant() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let peer = background_pair("peer");
    let refreshes = driver.refreshes();
    let activates = driver.activates();
    driver.peer_replace(peer.clone());
    arm_background_refresh(&set, &entry);
    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.refreshes(), refreshes);
}

#[tokio::test]
async fn an_observation_does_not_swallow_a_queued_401_recovery() {
    for peer_changed in [false, true] {
        let (set, entry) = background_setup(true).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let expected_refresh = if peer_changed { "peer" } else { "initial" };
        if peer_changed {
            let mut peer = named_bundle(expected_refresh);
            if let Some(SecretValue::OAuthToken { token, .. }) = peer.fields.get_mut("oauth") {
                token.0.clear();
            }
            driver.peer_replace(peer);
        }
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.load_gate.lock() = Some(gate.clone());
        let loads = driver.loads();
        arm_background_refresh(&set, &entry);
        wait_for_background_refresh(|| driver.loads() > loads).await;

        // Poll recovery until its failed operation queues behind the observer's
        // bring-up lock, with both generation snapshots already captured.
        let calls = AtomicUsize::new(0);
        let recovery = set.with_recovery(&id, || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        });
        tokio::pin!(recovery);
        // load_gate holds the observer inside the bring-up lock, so recovery
        // queues behind it and cannot complete yet.
        assert!(futures::poll!(&mut recovery).is_pending());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(driver.refreshes(), 0);
        *driver.load_gate.lock() = None;
        gate.notify_one();

        tokio::time::timeout(Duration::from_secs(5), recovery)
            .await
            .expect("queued recovery completed")
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(driver.refreshes(), 1);
        assert_eq!(refresh_input_tokens(driver), vec![expected_refresh]);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_expiry_peers_observe_rotations_without_refreshing_each_other() {
    async fn add_peer(
        id: &str,
        store: Arc<Mutex<MockStore>>,
        lock: Arc<MockRefreshLock>,
        refresh_only: bool,
    ) -> (Arc<ConnectionSet<MockDriver>>, Arc<ConnEntry<MockDriver>>) {
        let set = Arc::new(ConnectionSet::new_with_refresh_lock(
            ConnectionSetConfig {
                refresh_skew: Duration::ZERO,
                min_refresh_delay: Duration::from_millis(3),
                ..ConnectionSetConfig::default()
            },
            lock,
        ));
        let mut driver = MockDriver::new();
        driver.stable = Some(ConnectionId("shared-no-expiry".into()));
        driver.store = store;
        driver
            .store_refresh_only
            .store(refresh_only, Ordering::SeqCst);
        driver.rotate_refresh.store(true, Ordering::SeqCst);
        driver.push_validate(Ok(MockValidated::Authenticated {
            credentials: Some(named_bundle("initial")),
            expires_at: None,
        }));
        set.add_connection(conn(id), Arc::new(driver), SecretBundle::default(), None)
            .await
            .unwrap();
        let entry = set.entry(&ConnectionId(id.into())).unwrap();
        assert_eq!(entry.state.lock().stored, StoredLineage::Held(1));
        (set, entry)
    }

    async fn recover_once(set: &Arc<ConnectionSet<MockDriver>>, entry: &ConnEntry<MockDriver>) {
        let id = entry.state.lock().connection.id.clone();
        let calls = AtomicUsize::new(0);
        set.with_recovery(&id, || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    for refresh_only in [true, false] {
        let mut initial = named_bundle("initial");
        initial.fields.insert(
            "oauth_sign_in_generation".into(),
            SecretValue::Bytes(SecretBytes(b"1".to_vec())),
        );
        if refresh_only
            && let Some(SecretValue::OAuthToken { token, .. }) = initial.fields.get_mut("oauth")
        {
            token.0.clear();
        }
        let store = Arc::new(Mutex::new(MockStore::new(Some(initial))));
        let lock = Arc::new(MockRefreshLock::new());
        let (set_a, a) = add_peer("a", store.clone(), lock.clone(), refresh_only).await;
        let (set_b, b) = add_peer("b", store.clone(), lock, refresh_only).await;
        let b_live = b.driver.installed();
        let b_activates = b.driver.activates();
        let b_cred_gen = b.state.lock().cred_gen;

        more_background_wakes(&set_a, &a).await;
        more_background_wakes(&set_b, &b).await;
        assert_eq!(a.driver.refreshes(), 0);
        assert_eq!(b.driver.refreshes(), 0);

        recover_once(&set_a, &a).await;
        wait_for_background_refresh(|| b.state.lock().stored == StoredLineage::Held(2)).await;
        assert_eq!(
            bundle_refresh(&b.state.lock().credentials).as_deref(),
            Some("initial+")
        );
        if refresh_only {
            assert_eq!(
                b.driver.installed(),
                b_live,
                "observation keeps the live session"
            );
            assert_eq!(b.driver.activates(), b_activates);
            assert_eq!(b.state.lock().cred_gen, b_cred_gen);
        }
        more_background_wakes(&set_a, &a).await;
        more_background_wakes(&set_b, &b).await;
        assert_eq!(a.driver.refreshes(), 1);
        assert_eq!(b.driver.refreshes(), 0);
        assert_eq!(store.lock().generation, 2);

        recover_once(&set_b, &b).await;
        wait_for_background_refresh(|| a.state.lock().stored == StoredLineage::Held(3)).await;
        more_background_wakes(&set_a, &a).await;
        more_background_wakes(&set_b, &b).await;
        assert_eq!(a.driver.refreshes(), 1);
        assert_eq!(b.driver.refreshes(), 1);
        assert_eq!(refresh_input_tokens(&a.driver), vec!["initial"]);
        assert_eq!(refresh_input_tokens(&b.driver), vec!["initial+"]);
        assert_eq!(store.lock().generation, 3);
        for entry in [&a, &b] {
            let state = entry.state.lock();
            assert_eq!(state.stored, StoredLineage::Held(3));
            assert_eq!(
                bundle_refresh(&state.credentials).as_deref(),
                Some("initial++")
            );
            assert!(matches!(
                state.connection.auth_state,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ));
            assert!(!state.persist_debt);
        }
        // Stop both observers before their separate sets begin teardown.
        a.refresh_task.lock().take().unwrap().abort();
        b.refresh_task.lock().take().unwrap().abort();
    }
}

#[tokio::test]
async fn background_refresh_keeps_serving_when_the_store_is_gone_then_parks_once_at_expiry() {
    let (set, entry) = background_setup(true).await;
    let driver = &entry.driver;
    let serving = entry.state.lock().connection.auth_state.clone();
    let credentials = entry.state.lock().credentials.clone();
    let mut updates = set.subscribe();
    driver.peer_delete();
    arm_background_refresh(&set, &entry);
    wait_for_background_refresh(|| entry.state.lock().stored == StoredLineage::Lost).await;
    assert_eq!(entry.state.lock().connection.auth_state, serving);
    assert_eq!(entry.state.lock().credentials, credentials);
    assert_eq!(driver.refreshes(), 0);
    // On this current-thread runtime, each observed wake finishes its synchronous
    // state update and publication before the waiter resumes. These stream checks
    // see all its events: unexpired access and parked read-only wakes emit none.
    assert!(futures::FutureExt::now_or_never(updates.next()).is_none());

    // Advance the held access deadline explicitly; Tokio's clock does not control SystemTime.
    if let ConnectionAuthState::Authenticated { expires_at, .. } =
        &mut entry.state.lock().connection.auth_state
    {
        *expires_at = Some(SystemTime::now() - Duration::from_secs(1));
    } else {
        panic!("the missing store must keep serving unexpired access");
    }
    arm_background_refresh(&set, &entry);
    wait_for_background_refresh(|| {
        matches!(
            entry.state.lock().connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        )
    })
    .await;
    let parked = entry.state.lock().connection.auth_state.clone();
    let last_probed = entry.state.lock().connection.last_probed;
    assert!(matches!(
        parked,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            last_attempt: None
        }
    ));
    assert_eq!(entry.state.lock().attempts, 0);
    assert!(matches!(
        futures::FutureExt::now_or_never(updates.next()),
        Some(Some(Ok(ConnectionChange::Updated(_))))
    ));
    more_background_wakes(&set, &entry).await;
    assert_eq!(entry.state.lock().connection.auth_state, parked);
    assert_eq!(entry.state.lock().connection.last_probed, last_probed);
    assert_eq!(entry.state.lock().attempts, 0);
    assert!(entry.state.lock().history.is_empty());
    assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
    assert_eq!(driver.refreshes(), 0);

    let peer = background_pair("peer");
    let activates = driver.activates();
    driver.peer_replace(peer.clone());
    assert_background_adopted(&entry, &peer, activates).await;
    assert_eq!(driver.refreshes(), 0);
}

#[tokio::test]
async fn background_refresh_converges_after_peer_delete_and_replace_in_both_orderings() {
    for replace_before_grant_finishes in [true, false] {
        let (set, entry) = background_setup_with_skew(true, Duration::from_secs(60)).await;
        let driver = &entry.driver;
        let held = driver.store_generation().unwrap();
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.refresh_gate.lock() = Some(gate.clone());
        let successor = background_pair("grant-successor");
        driver.push_refresh(Ok(Refreshed {
            credentials: successor.clone(),
            expires_at: oauth_expiry(&successor),
        }));
        let activates = driver.activates();
        arm_due_background_refresh(&set, &entry);
        wait_for_background_refresh(|| driver.refreshes() == 1).await;
        assert_eq!(refresh_input_tokens(driver), vec!["initial".to_owned()]);
        driver.peer_delete();
        let peer = background_pair("peer");
        if replace_before_grant_finishes {
            driver.peer_replace(peer.clone());
            assert_ne!(driver.store_generation(), Some(held));
        }
        gate.notify_one();
        if !replace_before_grant_finishes {
            // The CAS observes absence and cannot resurrect the in-flight grant.
            wait_for_background_refresh(|| entry.state.lock().stored == StoredLineage::Lost).await;
            assert!(driver.store.lock().credentials().is_none());
            assert_eq!(driver.activates(), activates);
            assert!(matches!(
                entry.state.lock().connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ));
            driver.peer_replace(peer.clone());
            arm_background_refresh(&set, &entry);
        }
        assert_background_adopted(&entry, &peer, activates).await;
        assert_eq!(driver.last_expect(), Some(Expect::Generation(held)));
        assert_eq!(
            driver.refreshes(),
            1,
            "ordering: {replace_before_grant_finishes}"
        );
        assert_eq!(driver.validates(), 1, "only initial bring-up obtains");
    }
}

/// 3537942738: explicit `remove_connection` deletes the durable secret exactly
/// once for the last connection of a stable id; a sibling sharing the stable id
/// suppresses the delete.
#[tokio::test]
async fn remove_connection_deletes_secret_with_stable_id_guard() {
    // Last connection for a stable id → exactly one delete.
    let set = set();
    let d1 = stable_driver("host-A");
    set.add_connection(conn("c1"), d1.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.remove_connection(&ConnectionId("c1".into()))
        .await
        .unwrap();
    assert_eq!(d1.deletes(), 1, "last connection deletes its secret");

    // Sibling shares the stable id → zero deletes when the first is removed.
    let set = Arc::new(ConnectionSet::with_defaults());
    let a = stable_driver("host-B");
    let b = stable_driver("host-B");
    set.add_connection(conn("a"), a.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.add_connection(conn("b"), b.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.remove_connection(&ConnectionId("a".into()))
        .await
        .unwrap();
    assert_eq!(a.deletes(), 0, "sibling shares the stable id: no delete");
}

#[tokio::test]
async fn purge_persisted_credentials_keeps_connection_and_honors_stable_id_guard() {
    let set = set();
    let driver = stable_driver("identity-A");
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.purge_persisted_credentials(&id).await.unwrap();
    assert_eq!(driver.deletes(), 1);
    assert!(set.connection(&id).is_some(), "purge does not unregister");
    assert!(
        !set.credentials(&id).unwrap().fields.contains_key("oauth"),
        "purge also removes the in-memory warm-continuation token"
    );

    let set = Arc::new(ConnectionSet::with_defaults());
    let a = stable_driver("identity-B");
    let b = stable_driver("identity-B");
    set.add_connection(conn("a"), a.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.add_connection(conn("b"), b, oauth_bundle(None), None)
        .await
        .unwrap();
    set.purge_persisted_credentials(&ConnectionId("a".into()))
        .await
        .unwrap();
    assert_eq!(a.deletes(), 0, "a live sibling preserves the shared secret");
}

#[tokio::test]
async fn rejected_keyring_warm_continue_purges_dead_token() {
    let set = set();
    let driver = stable_driver("identity-dead");
    driver.peer_replace(named_bundle("dead"));
    driver.push_validate(Err(cred_error(ErrorCode::AuthExpired)));
    let id = ConnectionId("dead".into());

    set.add_connection(conn("dead"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();

    assert_eq!(driver.deletes(), 1);
    assert!(
        !set.credentials(&id).unwrap().fields.contains_key("oauth"),
        "the dead stored head must not remain replayable from memory"
    );
}

/// 3537942738 (rollback): the non-purging `unregister_connection` keeps the
/// durable secret (bring-up rollback must not erase a just-rotated refresh token).
#[tokio::test]
async fn unregister_connection_preserves_secret() {
    let set = set();
    let d = stable_driver("host-C");
    set.add_connection(conn("c1"), d.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    set.unregister_connection(&ConnectionId("c1".into()))
        .await
        .unwrap();
    assert_eq!(d.deletes(), 0, "rollback removal preserves the secret");
    assert!(set.connection(&ConnectionId("c1".into())).is_none());
}

/// 3537942929 / 3537943104 / 3539557466: `probe_connection` with NO supplied
/// credentials must NOT warm-load the durable secret (disclose + consume it) —
/// but the (empty) supplied bundle IS still validated through the driver, so an
/// anonymous-friendly backend reports `Anonymous` and probe/add agree. The
/// security invariant is `loads() == 0`, not "no validate".
#[tokio::test]
async fn probe_with_empty_creds_does_not_warm_load() {
    let set = set();
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-D".into()));
    let driver = Arc::new(d);
    driver.peer_replace(oauth_bundle(None)); // a durable secret exists
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    let outcome = set
        .probe_connection(driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    assert!(matches!(outcome, ProbeOutcome::NeedsInteractive { .. }));
    assert_eq!(
        driver.loads(),
        0,
        "probe must not warm-load the durable secret"
    );
    assert_eq!(
        driver.validates(),
        1,
        "the empty supplied bundle is still validated (anonymous parity)"
    );
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        0,
        "probe performs zero durable writes"
    );
}

/// 3539557466: probe and `add_connection` AGREE on a credential-less
/// connection to an anonymous-friendly backend — both report `Anonymous`
/// (probe must not deterministically demand sign-in where add succeeds).
#[tokio::test]
async fn probe_and_add_agree_on_anonymous_backend() {
    let set = set();
    let probe_driver = Arc::new(MockDriver::new());
    probe_driver.push_validate(Ok(MockValidated::Anonymous));
    let outcome = set
        .probe_connection(probe_driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    assert!(
        matches!(outcome, ProbeOutcome::Anonymous),
        "probe reports Anonymous for an anonymous-friendly backend"
    );

    let add_driver = Arc::new(MockDriver::new());
    add_driver.push_validate(Ok(MockValidated::Anonymous));
    let state = set
        .add_connection(conn("c1"), add_driver, SecretBundle::default(), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::Anonymous),
        "add_connection agrees with the probe verdict"
    );
}

/// 3537946668: a refresh grant that finishes AFTER `remove_connection` must not
/// re-persist the deleted secret or emit `Updated` for the removed id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_after_remove_does_not_persist_or_emit() {
    let set = set();
    let driver = stable_driver("host-E");
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let persists_before = driver.persist_calls.load(Ordering::SeqCst);
    // Gate a recovery refresh so it is in flight when we remove the connection.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.push_refresh(Ok(Refreshed {
        credentials: oauth_bundle(None),
        expires_at: None,
    }));
    let mut updates = set.subscribe();
    let s = set.clone();
    let idc = id.clone();
    let t = tokio::spawn(async move {
        let r: Result<()> = s
            .with_recovery(&idc, || async { Err(cred_error(ErrorCode::AuthExpired)) })
            .await;
        r
    });
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Remove while the refresh is gated in-flight.
    set.remove_connection(&id).await.unwrap();
    // Drain the Removed event.
    assert!(matches!(
        updates.next().await,
        Some(Ok(ConnectionChange::Removed { .. }))
    ));
    gate.notify_one();
    let _ = t.await.unwrap();
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persists_before,
        "refresh after remove must not re-persist the deleted secret"
    );
}

/// 3537945517: the `on_authenticated` hook runs on validate + refresh commits,
/// and a hook failure parks the connection (not left reporting Authenticated).
#[tokio::test]
async fn on_authenticated_hook_runs_and_failure_parks() {
    // Hook runs on the bring-up authenticated commit.
    let set = set();
    let driver = Arc::new(MockDriver::new());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert_eq!(driver.on_authenticateds(), 1, "hook ran on validate commit");

    // A failing hook parks the connection rather than reporting Authenticated.
    let set = Arc::new(ConnectionSet::with_defaults());
    let driver = Arc::new(MockDriver::new());
    driver.on_authenticated_fails.store(true, Ordering::SeqCst);
    let state = set
        .add_connection(conn("c2"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "failed session-establishment hook must park, got {state:?}"
    );
}

// ---- round-3 review regressions ------------------------------------------

/// 3539558103: a CANCELLED bring-up winner does not bump the coalescing
/// generation — queued waiters (whose own tokens never fired) run their own
/// validate instead of receiving a spurious "sign in required".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_bring_up_winner_lets_waiters_validate() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked (#1)
    driver.push_validate(Err(cred_error(ErrorCode::Cancelled))); // winner (#2)
    // waiter (#3) takes the default → Authenticated.
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    let mut callers = queue_bring_ups_behind_parked_winner(&set, &driver, &id, 2).await;
    let waiter = callers.pop().unwrap();
    let winner = callers.pop().unwrap();
    let (winner, waiter) = tokio::join!(winner, waiter);

    assert_eq!(winner.unwrap_err().code(), ErrorCode::Cancelled);
    assert!(
        waiter.is_ok(),
        "waiter behind a cancelled winner runs its own validate and succeeds"
    );
    assert_eq!(driver.validates(), 3, "add + cancelled winner + waiter");
}

/// 3539558103: waiters queued behind a FAILED winner receive the winner's
/// ACTUAL error class (transient / permission-denied), not a synthesized
/// `AuthRequired` — headless callers must not be degraded from a retryable
/// state to a hard auth error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiters_share_winner_actual_error_class() {
    for code in [ErrorCode::Transient, ErrorCode::PermissionDenied] {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked
        driver.push_validate(Err(cred_error(code))); // winner
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
            .await
            .unwrap();

        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.obtain_gate.lock() = Some(gate.clone());
        let winner = set.bring_up(&id, true, None);
        tokio::pin!(winner);
        assert!(futures::poll!(&mut winner).is_pending());
        assert!(driver.obtain_is_parked());

        let waiter = set.bring_up(&id, true, None);
        tokio::pin!(waiter);
        // The gated winner holds the bring-up lock. Polling the waiter here
        // proves it captured the earlier generation and queued behind that lock.
        assert!(futures::poll!(&mut waiter).is_pending());
        *driver.obtain_gate.lock() = None;
        gate.notify_one();

        assert_eq!(winner.await.unwrap_err().code(), code);
        let waiter_err = waiter.await.unwrap_err();
        assert_eq!(
            waiter_err.code(),
            code,
            "waiter shares the winner's actual {code:?} outcome"
        );
        assert_eq!(driver.validates(), 2, "waiter did not re-validate");
    }
}

/// 3539557632: `update_credentials` serializes with an in-flight refresh grant
/// on the per-connection single-flight lock — the update commits strictly
/// after the refresh, so the final credentials are the update's lineage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_credentials_serializes_with_inflight_refresh() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("initial"), None)
        .await
        .unwrap();
    // Gate the recovery refresh so it holds the single-flight lock.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.push_refresh(Ok(Refreshed {
        credentials: named_bundle("refreshed"),
        expires_at: None,
    }));
    let s1 = set.clone();
    let id1 = id.clone();
    let recovery = tokio::spawn(async move {
        let attempts = AtomicUsize::new(0);
        let r: Result<&str> = s1
            .with_recovery(&id1, || async {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok("ok")
                }
            })
            .await;
        r
    });
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The update validates + commits lineage B — it must BLOCK behind the lock.
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: None,
    }));
    let update = set.update_credentials(&id, named_bundle("updated"), None);
    tokio::pin!(update);
    assert!(
        futures::poll!(&mut update).is_pending(),
        "update_credentials must serialize behind the in-flight refresh"
    );
    gate.notify_one();
    let (recovered, updated) = tokio::join!(recovery, update);
    assert!(recovered.unwrap().is_ok());
    assert!(updated.is_ok());
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("updated"),
        "the update's lineage wins (committed after the refresh)"
    );
}

/// 3539557632: a refresh result whose input generation was superseded by an
/// interactive commit mid-grant is DISCARDED — the stale lineage must not
/// overwrite the newer credentials in memory or the secret store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_refresh_result_discarded_after_interactive_commit() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("initial"), None)
        .await
        .unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.push_refresh(Ok(Refreshed {
        credentials: named_bundle("stale-refresh"),
        expires_at: None,
    }));
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("interactive")),
    })]);
    let persists_before = driver.persist_calls.load(Ordering::SeqCst);

    let s1 = set.clone();
    let id1 = id.clone();
    let recovery = tokio::spawn(async move {
        let r: Result<()> = s1
            .with_recovery(&id1, || async { Err(cred_error(ErrorCode::AuthExpired)) })
            .await;
        r
    });
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Interactive success commits a NEWER lineage while the grant is in flight
    // (the adapter's commit does not take the single-flight lock).
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive")
    );
    gate.notify_one();
    let _ = recovery.await.unwrap();
    // The stale refresh result was discarded, not committed.
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("interactive"),
        "a superseded refresh result must not overwrite the interactive commit"
    );
    // Give any (incorrect) stale persist a chance to run, then check none did
    // beyond the interactive one.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let persists_after = driver.persist_calls.load(Ordering::SeqCst);
    assert!(
        persists_after <= persists_before + 1,
        "only the interactive commit may persist; the stale refresh must not"
    );
}

/// 3539557776: `with_recovery` waiters queued behind a FAILED refresh winner
/// share the failure instead of re-driving the grant with the same dead
/// credentials — exactly ONE grant, no attempt inflation toward `AuthFailed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_failing_recoveries_drive_one_grant() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(gate.clone());
    driver.push_refresh(Err(cred_error(ErrorCode::AuthExpired))); // the ONE failing grant

    let s1 = set.clone();
    let id1 = id.clone();
    let t1 = tokio::spawn(async move {
        let r: Result<()> = s1
            .with_recovery(&id1, || async { Err(cred_error(ErrorCode::AuthExpired)) })
            .await;
        r
    });
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let t2 = set.with_recovery(&id, || async {
        Err::<(), _>(cred_error(ErrorCode::AuthExpired))
    });
    tokio::pin!(t2);
    // t2's first attempt fails at once, so pending means it queued on the
    // single-flight lock t1 holds.
    assert!(futures::poll!(&mut t2).is_pending());
    gate.notify_one();
    let (r1, r2) = tokio::join!(t1, t2);
    assert!(r1.unwrap().is_err());
    assert!(r2.is_err());
    assert_eq!(
        driver.refreshes(),
        1,
        "the waiter shares the failed winner's outcome — no second grant"
    );
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "one failing winner parks once; waiters do not inflate attempts"
    );
}

/// In-memory [`CrossProcessRefreshLock`]: a serial mutex + a freshness-stamp
/// registry, mirroring the host's begin/finish-refresh semantics so the locked
/// reload→grant→persist transaction is testable in-process.
struct MockRefreshLock {
    serial: std::sync::Mutex<()>,
    stamps: Mutex<std::collections::HashMap<(String, String), std::time::Instant>>,
    /// Calls that reached `with_lock`, counted before they wait for `serial`.
    entered: AtomicUsize,
}

impl MockRefreshLock {
    fn new() -> Self {
        Self {
            serial: std::sync::Mutex::new(()),
            stamps: Mutex::new(std::collections::HashMap::new()),
            entered: AtomicUsize::new(0),
        }
    }
    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }
    fn stamp_now(&self, kind: &str, stable: &str) {
        self.stamps
            .lock()
            .insert((kind.into(), stable.into()), std::time::Instant::now());
    }
}

impl crate::connection::set::CrossProcessRefreshLock for MockRefreshLock {
    fn with_lock(
        &self,
        backend_kind: &str,
        stable: &ConnectionId,
        freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let _guard = self.serial.lock().unwrap();
        let key = (backend_kind.to_string(), stable.0.clone());
        if !freshness.is_zero()
            && let Some(at) = self.stamps.lock().get(&key)
            && at.elapsed() < freshness
        {
            return Ok(RefreshLockOutcome::Skipped);
        }
        run()?;
        self.stamps.lock().insert(key, std::time::Instant::now());
        Ok(RefreshLockOutcome::Ran)
    }
}

#[test]
fn registered_host_without_bounded_slot_uses_serialized_legacy_callback() {
    const CHILD_ENV: &str = "OVSTORAGE_MISSING_REFRESH_SLOT_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        // Host registration is process-global. Keep it out of the process
        // running the other connection tests, including hostless fallbacks.
        let test_name = "connection::set::tests::registered_host_without_bounded_slot_uses_serialized_legacy_callback";
        let status =
            std::process::Command::new(std::env::current_exe().expect("current unit-test binary"))
                .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
                .env(CHILD_ENV, "1")
                .status()
                .expect("run the missing-slot regression in an isolated process");
        assert!(status.success(), "missing-slot child failed: {status:?}");
        return;
    }

    use crate::ffi;

    struct LegacyHost {
        calls: AtomicUsize,
        serial: Mutex<()>,
        held: Arc<AtomicBool>,
    }

    unsafe extern "C" fn secret_get(
        _state: *mut core::ffi::c_void,
        _key: *const ffi::SecretKey,
        out: *mut ffi::Optional<ffi::SecretBytes>,
    ) -> *mut ffi::Error {
        // SAFETY: the host callback contract supplies writable output storage.
        unsafe { out.write(ffi::Optional::none()) };
        std::ptr::null_mut()
    }

    unsafe extern "C" fn secret_put(
        _state: *mut core::ffi::c_void,
        _key: *const ffi::SecretKey,
        _value: *const ffi::SecretBytes,
    ) -> *mut ffi::Error {
        std::ptr::null_mut()
    }

    unsafe extern "C" fn secret_delete(
        _state: *mut core::ffi::c_void,
        _key: *const ffi::SecretKey,
    ) -> *mut ffi::Error {
        std::ptr::null_mut()
    }

    unsafe extern "C" fn legacy_refresh_lock(
        state: *mut core::ffi::c_void,
        _backend_kind: *const ffi::Str,
        _connection_id: *const ffi::ConnectionId,
        _freshness_window_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        // SAFETY: the registered host state lives for the isolated process.
        let host = unsafe { &*state.cast::<LegacyHost>() };
        let _guard = host.serial.lock();
        host.calls.fetch_add(1, Ordering::SeqCst);
        host.held.store(true, Ordering::SeqCst);
        // SAFETY: the caller supplies a live callback and matching state for
        // this synchronous invocation under the serialized legacy lock.
        let result = unsafe { refresh_fn(refresh_state) };
        host.held.store(false, Ordering::SeqCst);
        result
    }

    unsafe extern "C" fn log(
        _state: *mut core::ffi::c_void,
        _level: u8,
        _target: *const ffi::Str,
        _message: *const ffi::Str,
    ) {
    }

    fn register_missing_slot_host(struct_size: usize, host: &'static LegacyHost) {
        let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
            struct_size,
            host_state: std::ptr::from_ref(host).cast_mut().cast(),
            secret_get,
            secret_put,
            secret_delete,
            auth_refresh_lock_with_refresh: legacy_refresh_lock,
            host_kind: ffi::HostKindV1::Library as u32,
            log,
            counter: None,
            tracer: std::ptr::null(),
            auth_refresh_lock_try_with_refresh: None,
            metrics: std::ptr::null(),
            token_rotated: None,
        }));
        // SAFETY: both callbacks and state live for the isolated process.
        let registration = unsafe { crate::marshal::try_register_host(callbacks) };
        assert!(
            matches!(
                registration,
                crate::marshal::HostRegistration::Bound
                    | crate::marshal::HostRegistration::AlreadyBound
            ),
            "missing-slot host registration failed: {registration:?}"
        );
        assert!(crate::marshal::host().is_some());
    }

    // Registration binds one host identity for the process. Equivalent tables
    // vary the advertised prefix while keeping the host state and probes shared.
    let host = Box::leak(Box::new(LegacyHost {
        calls: AtomicUsize::new(0),
        serial: Mutex::new(()),
        held: Arc::new(AtomicBool::new(false)),
    }));
    for multi_thread in [false, true] {
        let mut builder = if multi_thread {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.worker_threads(2);
            builder
        } else {
            tokio::runtime::Builder::new_current_thread()
        };
        let runtime = builder.enable_all().build().unwrap();
        for struct_size in [
            // Exercise the older C prefix, older Rust prefix, and full null
            // slot on both runtime flavors and with or without a stable ID.
            std::mem::offset_of!(ffi::HostCallbacks, counter),
            std::mem::offset_of!(ffi::HostCallbacks, auth_refresh_lock_try_with_refresh),
            std::mem::size_of::<ffi::HostCallbacks>(),
        ] {
            let calls_before_prefix = host.calls.load(Ordering::SeqCst);
            register_missing_slot_host(struct_size, host);
            runtime.block_on(async {
                for stable in [false, true] {
                    for persist_debt in [false, true] {
                        let calls_before = host.calls.load(Ordering::SeqCst);
                        let store = Arc::new(Mutex::new(MockStore::new(None)));
                        let mut d = MockDriver::new();
                        d.stable = stable.then(|| ConnectionId("host-without-try-slot".into()));
                        d.store = store.clone();
                        d.lock_probe = Some(host.held.clone());
                        d.rotate_grants.store(true, Ordering::SeqCst);
                        d.rotate_refresh.store(true, Ordering::SeqCst);
                        let driver = Arc::new(d);
                        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig::default()));
                        let id = ConnectionId("without-try-slot".into());
                        set.add_connection(
                            conn("without-try-slot"),
                            driver.clone(),
                            named_bundle("r0"),
                            None,
                        )
                        .await
                        .unwrap();
                        assert_eq!(*driver.obtain_saw_lock_held.lock(), Some(stable));
                        tokio::time::timeout(
                            Duration::from_secs(10),
                            assert_unlocked_capability_fallback(
                                &set,
                                &driver,
                                &id,
                                &store,
                                persist_debt,
                            ),
                        )
                        .await
                        .expect("legacy coordination allows validation, update, and refresh");
                        assert_eq!(*driver.obtain_saw_lock_held.lock(), Some(stable));
                        if stable {
                            assert!(host.calls.load(Ordering::SeqCst) >= calls_before + 3);
                        } else {
                            assert_eq!(host.calls.load(Ordering::SeqCst), calls_before);
                        }
                        assert!(!host.held.load(Ordering::SeqCst));
                        set.entry(&id).unwrap().cancel.cancel();
                    }
                }
            });
            assert!(host.calls.load(Ordering::SeqCst) >= calls_before_prefix + 6);
        }
    }
}

/// Exercise the public update, bring-up, and recovery callers as well as the
/// private refresh result. A retained outcome must bypass every commit path.
async fn assert_retained_credentials(
    set: &Arc<ConnectionSet<MockDriver>>,
    driver: &Arc<MockDriver>,
    id: &ConnectionId,
    store: &Arc<Mutex<MockStore>>,
    persist_debt: bool,
) {
    let entry = set.entry(id).unwrap();
    assert_eq!(
        entry.retained_refresh_gen.load(Ordering::SeqCst),
        0,
        "fresh validation does not complete a retained-credential recovery"
    );
    let cred_gen = entry.state.lock().cred_gen;
    let identity_gen = driver.identity_gen();
    let refresh_gen = set.refresh_gen(id);
    let state = set.auth_state(id).unwrap();
    match &state {
        ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt: Some(attempt),
        } => {
            let error = attempt.error.as_ref().unwrap();
            assert_eq!(error.code(), ErrorCode::Transient);
            assert_eq!(reason, &AuthReason::BackendUnreachable);
        }
        other => panic!("initial validation must report unavailable coordination: {other:?}"),
    }
    assert!(set.in_cooldown(id));
    let history_len = entry.state.lock().history.len();
    let auth_attempts = entry.state.lock().attempts;
    let error = set
        .update_credentials(id, named_bundle("replacement"), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(set.auth_state(id).unwrap(), state);
    assert_eq!(entry.state.lock().history.len(), history_len);
    assert_eq!(entry.state.lock().attempts, auth_attempts);
    assert_eq!(
        entry.retained_refresh_gen.load(Ordering::SeqCst),
        0,
        "a fresh update does not complete a retained-credential recovery"
    );
    let retained = set
        .coalesced_refresh(
            &entry,
            &named_bundle("r0"),
            cred_gen,
            identity_gen,
            RefreshIntent::Required,
        )
        .await;
    assert!(matches!(
        retained,
        WakeOutcome::KeepServing(KeepReason::LockUnavailable)
    ));
    let attempts = AtomicUsize::new(0);
    let error = set
        .with_recovery(id, || {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(set.auth_state(id).unwrap(), state);
    assert_eq!(entry.state.lock().cred_gen, cred_gen);
    assert_eq!(set.refresh_gen(id), refresh_gen);
    assert_eq!(driver.identity_gen(), identity_gen);
    assert_eq!(entry.state.lock().persist_debt, persist_debt);
    assert_eq!(
        bundle_refresh(&set.credentials(id).unwrap()).as_deref(),
        Some("r0")
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("stored-head")
    );
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.loads(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    assert_eq!(driver.activates(), 0);
    assert_eq!(driver.verify_calls.load(Ordering::SeqCst), 0);

    // A parked connection retains its state and reports retryable contention
    // without a preliminary persisted-head reload.
    set.park_awaiting(&entry, AuthReason::NeverAuthenticated);
    let parked = set.auth_state(id).unwrap();
    let error = set.bring_up(id, true, None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(set.auth_state(id).unwrap(), parked);
    assert_eq!(driver.loads(), 0);
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    assert_eq!(entry.state.lock().cred_gen, cred_gen);
}

/// Legacy coordination and the stable-ID-less in-process path both honor
/// the head-reload and persistence-debt policy on either runtime.
async fn assert_unlocked_capability_fallback(
    set: &Arc<ConnectionSet<MockDriver>>,
    driver: &Arc<MockDriver>,
    id: &ConnectionId,
    store: &Arc<Mutex<MockStore>>,
    persist_debt: bool,
) {
    assert!(matches!(
        set.auth_state(id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(driver.validates(), 1);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        bundle_refresh(&set.credentials(id).unwrap()).as_deref(),
        Some("r0+")
    );
    let state = set
        .update_credentials(id, named_bundle("replacement"), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    assert_eq!(driver.validates(), 2);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        bundle_refresh(&set.credentials(id).unwrap()).as_deref(),
        Some("replacement+")
    );
    let entry = set.entry(id).unwrap();
    entry.state.lock().persist_debt = persist_debt;
    if persist_debt {
        // A failed publication leaves its predecessor at the generation this
        // process holds, while memory carries the newer successor.
        store.lock().pair.as_mut().unwrap().0 = named_bundle("consumed");
    } else {
        // A changed refresh-only record still requires this process's grant.
        let mut peer = named_bundle("stored-head");
        if let Some(SecretValue::OAuthToken { token, .. }) = peer.fields.get_mut("oauth") {
            token.0.clear();
        }
        driver.peer_replace(peer);
    }
    let expected = if persist_debt {
        "replacement+"
    } else {
        "stored-head"
    };
    let loads = driver.loads();
    let attempts = AtomicUsize::new(0);
    set.with_recovery(id, || {
        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
        async move {
            if attempt == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(driver.refreshes(), 1);
    assert_eq!(driver.loads() - loads, usize::from(!persist_debt));
    assert_eq!(
        bundle_refresh(&driver.refresh_inputs.lock()[0]).as_deref(),
        Some(expected)
    );
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        bundle_refresh(&set.credentials(id).unwrap()),
        Some(format!("{expected}+"))
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()),
        Some(format!("{expected}+"))
    );
    assert!(!entry.state.lock().persist_debt);
}

/// Lets setup acquire the lock, then models a peer holding it past every
/// acquisition bound without invoking the grant closure.
#[derive(Default)]
struct ContendedRefreshLock {
    attempts: AtomicUsize,
    contended: AtomicBool,
    serial: std::sync::Mutex<()>,
    held: Arc<AtomicBool>,
}

async fn interactive_contention_setup(
    initially_parked: bool,
) -> (
    Arc<ConnectionSet<MockDriver>>,
    Arc<ConnEntry<MockDriver>>,
    Arc<ContendedRefreshLock>,
) {
    interactive_contention_setup_with_delay(initially_parked, Duration::from_secs(60)).await
}

async fn interactive_contention_setup_with_delay(
    initially_parked: bool,
    min_refresh_delay: Duration,
) -> (
    Arc<ConnectionSet<MockDriver>>,
    Arc<ConnEntry<MockDriver>>,
    Arc<ContendedRefreshLock>,
) {
    let lock = Arc::new(ContendedRefreshLock::default());
    lock.contended.store(initially_parked, Ordering::SeqCst);
    let mut driver = MockDriver::new();
    driver.stable = Some(ConnectionId("interactive-contention".into()));
    driver.lock_probe = Some(lock.held.clone());
    let driver = Arc::new(driver);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig {
            min_refresh_delay,
            ..ConnectionSetConfig::default()
        },
        lock.clone(),
    ));
    let id = ConnectionId("interactive-contention".into());
    set.add_connection(
        conn("interactive-contention"),
        driver,
        named_bundle("initial"),
        None,
    )
    .await
    .unwrap();
    let entry = set.entry(&id).unwrap();
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }
    lock.contended.store(true, Ordering::SeqCst);
    (set, entry, lock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_reconciliation_preserves_the_callback_pair_and_its_peer_rotation() {
    for rotated in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let signed_in = named_bundle("interactive");
        let callback_marker = driver.store_generation().unwrap() + 1;
        driver.peer_replace(marked_bundle("interactive", callback_marker));
        if rotated {
            driver.peer_replace(marked_bundle("interactive-rotation", callback_marker));
        }
        let durable = driver.store.lock().stored().unwrap();
        let loads = driver.loads();
        let grants = driver.validates();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        driver.install_new_identity(&signed_in);
        let generation = entry.state.lock().cred_gen;
        lock.contended.store(false, Ordering::SeqCst);

        let result = complete_interactive_transition(
            set.clone(),
            entry.clone(),
            Some(signed_in.clone()),
            None,
            generation,
            driver.identity_gen(),
        );
        if rotated {
            let failure = result.expect_err("the rotated peer supersedes this sign-in");
            assert_eq!(failure.error.code(), ErrorCode::AuthCancelled);
            assert!(entry.state.lock().interactive_superseded);
            let id = entry.state.lock().connection.id.clone();
            assert_eq!(set.credentials(&id), None);
        } else {
            assert!(result.is_ok());
            assert!(!entry.state.lock().interactive_superseded);
        }

        assert_eq!(driver.loads(), loads + 1);
        assert_eq!(driver.validates(), grants);
        assert_eq!(driver.refreshes(), 0);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert_eq!(
            driver.store.lock().credentials(),
            Some(&durable.credentials)
        );
        assert_eq!(driver.store_generation(), Some(durable.generation));
        assert_eq!(
            sign_in_generation_of(&durable.credentials),
            Some(callback_marker)
        );
        assert_eq!(entry.state.lock().credentials, signed_in);
        assert_eq!(driver.installed(), Some(signed_in));
        let state = entry.state.lock();
        assert_eq!(
            state.stored,
            if rotated {
                StoredLineage::Lost
            } else {
                StoredLineage::Held(durable.generation)
            }
        );
        if !rotated {
            assert_eq!(state.sign_in_generation, Some(callback_marker));
        }
        assert!(state.pending_interactive_sign_in.is_none());
        assert!(!state.pending_sign_in);
        assert!(!state.persist_debt);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contended_interactive_sign_in_keeps_credentials_and_settles_debt_under_lock() {
    for initially_parked in [false, true] {
        for peer_changed in [false, true] {
            let (set, entry, lock) = interactive_contention_setup(initially_parked).await;
            let driver = &entry.driver;
            let id = entry.state.lock().connection.id.clone();
            let stored = entry.state.lock().stored;
            assert_eq!(stored == StoredLineage::Never, initially_parked);
            let durable = driver.store.lock().pair.clone();
            let loads = driver.loads();
            let obtains = driver.validates();
            let persists = driver.persist_calls.load(Ordering::SeqCst);
            let hooks = driver.on_authenticateds();
            let signed_in = named_bundle("interactive");
            *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
                connection: Box::new(conn("interactive-contention")),
                credentials: Some(signed_in.clone()),
            })]);
            let stream = set
                .authenticate(&id, InteractiveAuthCapability::Browser, None)
                .await
                .unwrap();
            let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
                .await
                .unwrap()
                .unwrap();

            assert!(matches!(
                events.last(),
                Some(AuthEvent::Succeeded {
                    connection,
                    credentials: None,
                }) if matches!(connection.auth_state, ConnectionAuthState::Authenticated { .. })
            ));
            assert_eq!(set.credentials(&id), Some(signed_in.clone()));
            assert_eq!(driver.installed(), Some(signed_in.clone()));
            assert_eq!(driver.on_authenticateds(), hooks + 1);
            assert!(!set.in_cooldown(&id));
            assert_eq!(driver.loads(), loads);
            assert_eq!(driver.validates(), obtains);
            assert_eq!(driver.refreshes(), 0);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert_eq!(driver.store.lock().pair, durable);
            {
                let state = entry.state.lock();
                assert_eq!(state.stored, stored);
                assert!(state.pending_sign_in);
                assert!(state.pending_interactive_sign_in.is_some());
                assert!(state.persist_debt);
            }
            let task = entry
                .refresh_task
                .lock()
                .take()
                .expect("expiry-less pending sign-in debt schedules a background retry");
            assert!(!task.is_finished());
            task.abort();

            let error = set.purge_persisted_credentials(&id).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::Transient);
            assert!(
                error
                    .message()
                    .contains("retry the credential store operation")
            );
            assert_eq!(driver.deletes(), 0);
            assert_eq!(driver.store.lock().pair, durable);

            if peer_changed {
                let marker = entry.state.lock().sign_in_generation.unwrap_or(1);
                driver.peer_replace(marked_bundle("peer-rotation", marker));
            }
            let before_write = driver.store_generation();
            let peer = driver.store.lock().stored();
            driver.push_refresh(Ok(Refreshed {
                credentials: signed_in.clone(),
                expires_at: None,
            }));
            lock.contended.store(false, Ordering::SeqCst);
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &signed_in,
                    generation,
                    driver.identity_gen(),
                    RefreshIntent::Required,
                )
                .await;

            if initially_parked && peer_changed {
                let peer = peer.unwrap();
                assert!(matches!(outcome, WakeOutcome::Superseded(ref stored, fence)
                    if stored.generation == peer.generation && stored.credentials == peer.credentials
                        && fence == generation + 1));
                assert_eq!(driver.loads(), loads + 1);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
                assert_eq!(driver.store.lock().credentials(), Some(&peer.credentials));
                assert_eq!(set.credentials(&id), None);
                assert_eq!(entry.state.lock().credentials, signed_in);
                assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
                assert_eq!(entry.state.lock().sign_in_generation, None);
                assert!(entry.state.lock().interactive_superseded);
                assert!(entry.state.lock().pending_interactive_sign_in.is_none());
                assert!(!entry.state.lock().persist_debt);
                entry.cancel.cancel();
                continue;
            }
            assert_eq!(
                driver.loads(),
                loads + 2,
                "the predecessor is checked before the grant and the conditional write"
            );
            assert_eq!(refresh_input_tokens(driver), vec!["interactive"]);
            assert_eq!(
                driver.last_expect(),
                Some(before_write.map_or(Expect::Absent, Expect::Generation))
            );
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
            assert!(!entry.state.lock().pending_sign_in);
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert_stored_sign_in(driver, &signed_in);
            assert_eq!(set.credentials(&id), Some(signed_in.clone()));
            assert_eq!(driver.installed(), Some(signed_in));
            assert_eq!(
                entry.state.lock().sign_in_generation,
                driver.store_generation(),
                "the deferred write establishes the interactive sign-in marker"
            );
            assert!(driver.store_generation() > before_write);
            entry.cancel.cancel();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_interactive_sign_in_survives_parked_and_adoption_wakes() {
    for parked in [false, true] {
        for intent in [
            RefreshIntent::Required,
            RefreshIntent::Observe,
            RefreshIntent::Adopt,
        ] {
            let (set, entry, lock) = interactive_contention_setup(false).await;
            let driver = &entry.driver;
            let signed_in = named_bundle("interactive");
            driver.install_new_identity(&signed_in);
            let generation = entry.state.lock().cred_gen;
            assert!(
                complete_interactive_transition(
                    set.clone(),
                    entry.clone(),
                    Some(signed_in.clone()),
                    None,
                    generation,
                    driver.identity_gen(),
                )
                .is_ok()
            );
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            if parked {
                set.park_awaiting(&entry, AuthReason::BackendUnreachable);
            }
            let loads = driver.loads();
            let successor = named_bundle("interactive-successor");
            let marker = entry.state.lock().sign_in_generation.unwrap();
            driver.peer_replace(marked_bundle("peer-rotation", marker));
            let first_peer_generation = driver.store_generation().unwrap();
            let peer = driver.store.lock().pair.clone();
            driver.persist_fail_remaining.store(3, Ordering::SeqCst);
            driver.push_refresh(Ok(Refreshed {
                credentials: successor.clone(),
                expires_at: None,
            }));
            lock.contended.store(false, Ordering::SeqCst);
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &signed_in,
                    generation,
                    driver.identity_gen(),
                    intent,
                )
                .await;
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert_eq!(driver.loads(), loads + 2);
            assert_eq!(driver.store.lock().pair, peer);
            assert_eq!(
                driver.last_expect(),
                Some(Expect::Generation(first_peer_generation))
            );
            assert!(entry.state.lock().pending_interactive_sign_in.is_some());
            assert!(entry.state.lock().persist_debt);
            assert_eq!(entry.state.lock().credentials, successor);
            let pending = entry.state.lock().pending_interactive_sign_in;
            let WakeOutcome::Refreshed(refreshed, true) = outcome else {
                unreachable!("the successful grant remains live after its writes fail");
            };
            set.record_refreshed(&entry, refreshed, generation, driver.identity_gen(), true)
                .await;
            assert_eq!(entry.state.lock().cred_gen, generation + 1);
            assert!(entry.state.lock().pending_interactive_sign_in == pending);
            if let Some(task) = entry.refresh_task.lock().take() {
                task.abort();
            }
            if parked {
                set.park_awaiting(&entry, AuthReason::BackendUnreachable);
            }

            // Rotations of the observed predecessor keep the explicit sign-in
            // eligible while each write still checks the current generation.
            driver.peer_replace(marked_bundle("peer-next-rotation", marker));
            let peer_generation = driver.store_generation().unwrap();
            driver.push_refresh(Ok(Refreshed {
                credentials: successor.clone(),
                expires_at: None,
            }));
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &successor,
                    generation,
                    driver.identity_gen(),
                    intent,
                )
                .await;
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert_eq!(driver.loads(), loads + 4);
            assert_eq!(
                refresh_input_tokens(driver),
                vec!["interactive", "interactive-successor"]
            );
            assert_eq!(
                driver.last_expect(),
                Some(Expect::Generation(peer_generation))
            );
            assert_stored_sign_in(driver, &successor);
            assert!(driver.store_generation().unwrap() > peer_generation);
            assert_eq!(entry.state.lock().credentials, successor);
            assert!(!entry.state.lock().pending_sign_in);
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            entry.cancel.cancel();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_interactive_sign_in_yields_to_a_newer_peer_before_any_grant_or_write() {
    for parked in [false, true] {
        for after_failed_write in [false, true] {
            for intent in [
                RefreshIntent::Required,
                RefreshIntent::Observe,
                RefreshIntent::Adopt,
            ] {
                let (set, entry, lock) = interactive_contention_setup(false).await;
                let driver = &entry.driver;
                let signed_in = named_bundle("interactive");
                driver.install_new_identity(&signed_in);
                set.commit_interactive_credentials(
                    &entry,
                    signed_in.clone(),
                    None,
                    None,
                    &detached_cell(),
                )
                .unwrap();
                if parked {
                    set.park_awaiting(&entry, AuthReason::BackendUnreachable);
                }
                lock.contended.store(false, Ordering::SeqCst);
                if after_failed_write {
                    driver.persist_fail_remaining.store(3, Ordering::SeqCst);
                    driver.push_refresh(Ok(Refreshed {
                        credentials: named_bundle("interactive-successor"),
                        expires_at: None,
                    }));
                    let generation = entry.state.lock().cred_gen;
                    let outcome = set
                        .coalesced_refresh(
                            &entry,
                            &signed_in,
                            generation,
                            driver.identity_gen(),
                            intent,
                        )
                        .await;
                    assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
                    assert!(entry.state.lock().pending_interactive_sign_in.is_some());
                    assert!(entry.state.lock().persist_debt);
                    let pending = entry.state.lock().pending_interactive_sign_in;
                    let WakeOutcome::Refreshed(refreshed, true) = outcome else {
                        unreachable!("the successful grant retains persistence debt");
                    };
                    set.record_refreshed(
                        &entry,
                        refreshed,
                        generation,
                        driver.identity_gen(),
                        true,
                    )
                    .await;
                    assert_eq!(entry.state.lock().cred_gen, generation + 1);
                    assert!(entry.state.lock().pending_interactive_sign_in == pending);
                    if let Some(task) = entry.refresh_task.lock().take() {
                        task.abort();
                    }
                    if parked {
                        set.park_awaiting(&entry, AuthReason::BackendUnreachable);
                    }
                }

                let peer_marker = entry.state.lock().sign_in_generation.unwrap() + 10;
                driver.peer_replace(marked_bundle("peer-sign-in", peer_marker));
                driver.peer_replace(marked_bundle("peer-sign-in-rotation", peer_marker));
                let peer = driver.store.lock().stored().unwrap();
                let loads = driver.loads();
                let grants = driver.validates();
                let refreshes = driver.refreshes();
                let persists = driver.persist_calls.load(Ordering::SeqCst);
                let live = driver.live.snapshot();
                let (credentials, generation) = {
                    let state = entry.state.lock();
                    (state.credentials.clone(), state.cred_gen)
                };
                let outcome = set
                    .coalesced_refresh(
                        &entry,
                        &credentials,
                        generation,
                        driver.identity_gen(),
                        intent,
                    )
                    .await;

                assert!(matches!(outcome, WakeOutcome::Superseded(ref stored, fence)
                    if stored.generation == peer.generation && stored.credentials == peer.credentials
                        && fence == generation + 1));
                assert_eq!(driver.loads(), loads + 1);
                assert_eq!(driver.validates(), grants);
                assert_eq!(driver.refreshes(), refreshes);
                assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
                assert_eq!(driver.store.lock().credentials(), Some(&peer.credentials));
                assert_eq!(driver.store_generation(), Some(peer.generation));
                assert_eq!(driver.live.snapshot(), live);
                let state = entry.state.lock();
                assert_eq!(state.credentials, credentials);
                assert_eq!(state.cred_gen, generation + 1);
                assert_eq!(state.stored, StoredLineage::Lost);
                assert_eq!(state.sign_in_generation, None);
                assert!(state.interactive_superseded);
                assert!(matches!(
                    state.connection.auth_state,
                    ConnectionAuthState::AwaitingAuth { .. }
                ));
                assert!(!state.pending_sign_in);
                assert!(state.pending_interactive_sign_in.is_none());
                assert!(!state.persist_debt);
                entry.cancel.cancel();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_interactive_sign_in_retries_lineage_read_errors_without_granting() {
    for parked in [false, true] {
        for intent in [
            RefreshIntent::Required,
            RefreshIntent::Observe,
            RefreshIntent::Adopt,
        ] {
            let (set, entry, lock) = interactive_contention_setup(false).await;
            let driver = &entry.driver;
            let signed_in = named_bundle("interactive");
            driver.install_new_identity(&signed_in);
            let committed = set
                .commit_interactive_credentials(
                    &entry,
                    signed_in.clone(),
                    None,
                    None,
                    &detached_cell(),
                )
                .unwrap();
            if parked {
                set.park_awaiting(&entry, AuthReason::BackendUnreachable);
            }
            let pending = entry.state.lock().pending_interactive_sign_in;
            let durable = driver.store.lock().pair.clone();
            let loads = driver.loads();
            let grants = driver.validates();
            let persists = driver.persist_calls.load(Ordering::SeqCst);
            let live = driver.live.snapshot();
            lock.contended.store(false, Ordering::SeqCst);
            driver.load_error.store(true, Ordering::SeqCst);
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &signed_in,
                    committed.cred_gen,
                    committed.identity_gen,
                    intent,
                )
                .await;

            assert!(
                matches!(outcome, WakeOutcome::KeepServing(KeepReason::ReadFailed(ref error))
                if error.code() == ErrorCode::Transient)
            );
            assert_eq!(driver.loads(), loads + 1);
            assert_eq!(driver.validates(), grants);
            assert_eq!(driver.refreshes(), 0);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert_eq!(driver.store.lock().pair, durable);
            assert_eq!(driver.live.snapshot(), live);
            {
                let state = entry.state.lock();
                assert_eq!(state.credentials, signed_in);
                assert_eq!(state.cred_gen, committed.cred_gen);
                assert!(state.pending_interactive_sign_in == pending);
                assert!(state.pending_sign_in);
                assert!(state.persist_debt);
            }

            driver.load_error.store(false, Ordering::SeqCst);
            driver.push_refresh(Ok(Refreshed {
                credentials: signed_in.clone(),
                expires_at: None,
            }));
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &signed_in,
                    committed.cred_gen,
                    committed.identity_gen,
                    intent,
                )
                .await;
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert_eq!(driver.loads(), loads + 3);
            assert_eq!(refresh_input_tokens(driver), vec!["interactive"]);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
            assert_eq!(driver.store.lock().credentials(), Some(&signed_in));
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
            entry.cancel.cancel();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_interactive_sign_in_uses_exact_generation_when_a_marker_is_unavailable() {
    for (known_marker, peer_marker, same_generation, allowed) in [
        (true, None, true, true),
        (false, Some(10), true, true),
        (true, None, false, false),
        (false, Some(10), false, false),
        (true, Some(10), true, false),
    ] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let predecessor_generation = driver.store_generation().unwrap();
        if !known_marker {
            entry.state.lock().sign_in_generation = None;
        }
        let signed_in = named_bundle("interactive");
        driver.install_new_identity(&signed_in);
        let committed = set
            .commit_interactive_credentials(&entry, signed_in.clone(), None, None, &detached_cell())
            .unwrap();
        let peer = peer_marker.map_or_else(
            || named_bundle("peer"),
            |marker| marked_bundle("peer", marker),
        );
        let peer_generation = predecessor_generation + u64::from(!same_generation);
        {
            let mut store = driver.store.lock();
            store.generation = peer_generation;
            store.pair = Some((peer.clone(), peer_generation));
        }
        let loads = driver.loads();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        driver.push_refresh(Ok(Refreshed {
            credentials: signed_in.clone(),
            expires_at: None,
        }));
        lock.contended.store(false, Ordering::SeqCst);
        let outcome = set
            .coalesced_refresh(
                &entry,
                &signed_in,
                committed.cred_gen,
                committed.identity_gen,
                RefreshIntent::Required,
            )
            .await;
        if allowed {
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert_eq!(driver.loads(), loads + 2);
            assert_eq!(refresh_input_tokens(driver), vec!["interactive"]);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
            assert_eq!(
                driver.last_expect(),
                Some(Expect::Generation(peer_generation))
            );
            assert_stored_sign_in(driver, &signed_in);
        } else {
            assert!(matches!(outcome, WakeOutcome::Superseded(ref stored, fence)
                if stored.generation == peer_generation && stored.credentials == peer
                    && fence == committed.cred_gen + 1));
            assert_eq!(driver.loads(), loads + 1);
            assert_eq!(driver.refreshes(), 0);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert_eq!(driver.store.lock().credentials(), Some(&peer));
        }
        assert_eq!(entry.state.lock().credentials, signed_in);
        assert!(entry.state.lock().pending_interactive_sign_in.is_none());
        assert!(!entry.state.lock().persist_debt);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_interactive_sign_in_rechecks_lineage_before_persisting_a_grant() {
    for read_fails in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let signed_in = named_bundle("interactive");
        driver.install_new_identity(&signed_in);
        let committed = set
            .commit_interactive_credentials(&entry, signed_in.clone(), None, None, &detached_cell())
            .unwrap();
        let pending = entry.state.lock().pending_interactive_sign_in;
        let successor = named_bundle("interactive-successor");
        driver.push_refresh(Ok(Refreshed {
            credentials: successor.clone(),
            expires_at: None,
        }));
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.refresh_gate.lock() = Some(gate.clone());
        let loads = driver.loads();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        lock.contended.store(false, Ordering::SeqCst);
        let refresh = {
            let set = set.clone();
            let entry = entry.clone();
            tokio::spawn(async move {
                set.coalesced_refresh(
                    &entry,
                    &signed_in,
                    committed.cred_gen,
                    committed.identity_gen,
                    RefreshIntent::Required,
                )
                .await
            })
        };
        wait_for_background_refresh(|| driver.refreshes() == 1).await;
        assert_eq!(driver.loads(), loads + 1);
        if read_fails {
            driver.load_error.store(true, Ordering::SeqCst);
        } else {
            let marker = entry.state.lock().sign_in_generation.unwrap() + 10;
            driver.peer_replace(marked_bundle("peer-sign-in", marker));
        }
        let durable = driver.store.lock().pair.clone();
        gate.notify_one();
        let outcome = refresh.await.unwrap();
        assert_eq!(driver.loads(), loads + 2);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert_eq!(driver.store.lock().pair, durable);
        assert_eq!(entry.state.lock().credentials, successor);
        if read_fails {
            assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
            assert!(entry.state.lock().pending_interactive_sign_in == pending);
            assert!(entry.state.lock().persist_debt);
        } else {
            let peer = driver.store.lock().stored().unwrap();
            assert!(matches!(outcome, WakeOutcome::Superseded(ref stored, fence)
                if stored.generation == peer.generation && stored.credentials == peer.credentials
                    && fence == committed.cred_gen + 1));
            assert!(entry.state.lock().pending_interactive_sign_in.is_none());
            assert!(!entry.state.lock().persist_debt);
        }
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_bringup_adopts_a_newer_peer_sign_in_before_redeeming_pending_credentials() {
    for read_fails in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let signed_in = named_bundle("interactive");
        driver.install_new_identity(&signed_in);
        set.commit_interactive_credentials(&entry, signed_in.clone(), None, None, &detached_cell())
            .unwrap();
        set.park_awaiting(&entry, AuthReason::BackendUnreachable);
        let peer_marker = entry.state.lock().sign_in_generation.unwrap() + 10;
        driver.peer_replace(marked_bundle("peer-sign-in", peer_marker));
        driver.peer_replace(marked_bundle("peer-sign-in-rotation", peer_marker));
        let peer = driver.store.lock().stored().unwrap();
        let loads = driver.loads();
        let grants = driver.validates();
        let persists = driver.persist_calls.load(Ordering::SeqCst);

        assert_eq!(
            set.bring_up(&id, true, None).await.unwrap_err().code(),
            ErrorCode::Transient
        );
        assert_eq!(driver.loads(), loads);
        assert_eq!(driver.validates(), grants);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        lock.contended.store(false, Ordering::SeqCst);
        if read_fails {
            driver.load_error.store(true, Ordering::SeqCst);
            assert_eq!(
                set.bring_up(&id, true, None).await.unwrap_err().code(),
                ErrorCode::Transient
            );
            assert_eq!(driver.loads(), loads + 1);
            assert_eq!(driver.validates(), grants);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert_eq!(set.credentials(&id), Some(signed_in));
            assert!(entry.state.lock().pending_interactive_sign_in.is_some());
            assert!(entry.state.lock().persist_debt);
            driver.load_error.store(false, Ordering::SeqCst);
        }
        set.bring_up(&id, true, None).await.unwrap();

        assert_eq!(driver.loads(), loads + 1 + usize::from(read_fails));
        assert_eq!(driver.validates(), grants);
        assert_eq!(driver.refreshes(), 0);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert_eq!(driver.store.lock().credentials(), Some(&peer.credentials));
        assert_eq!(driver.store_generation(), Some(peer.generation));
        assert_eq!(set.credentials(&id), Some(peer.credentials.clone()));
        assert_eq!(driver.installed(), Some(peer.credentials));
        assert_eq!(entry.state.lock().sign_in_generation, Some(peer_marker));
        assert_eq!(
            entry.state.lock().stored,
            StoredLineage::Held(peer.generation)
        );
        assert!(entry.state.lock().pending_interactive_sign_in.is_none());
        assert!(!entry.state.lock().persist_debt);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contended_interactive_access_only_sign_in_defers_durable_cleanup() {
    let mut access_only = named_bundle("unused");
    if let Some(SecretValue::OAuthToken { refresh, .. }) = access_only.fields.get_mut("oauth") {
        *refresh = None;
    }
    let mut empty_refresh = access_only.clone();
    if let Some(SecretValue::OAuthToken { refresh, .. }) = empty_refresh.fields.get_mut("oauth") {
        *refresh = Some(SecretBytes(Vec::new()));
    }
    for credentials in [None, Some(access_only), Some(empty_refresh)] {
        let cleanup_expected = credentials.is_some();
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let expected = credentials
            .clone()
            .unwrap_or_else(|| entry.state.lock().credentials.clone().into_bundle());
        let durable = driver.store.lock().pair.clone();
        let loads = driver.loads();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let hooks = driver.on_authenticateds();
        *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("interactive-contention")),
            credentials,
        })]);
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap();
        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            events.last(),
            Some(AuthEvent::Succeeded {
                credentials: None,
                ..
            })
        ));
        assert_eq!(set.credentials(&id), Some(expected.clone()));
        assert_eq!(driver.on_authenticateds(), hooks + 1);
        assert_eq!(driver.loads(), loads);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert_eq!(driver.store.lock().pair, durable);
        assert_eq!(driver.deletes(), 0);
        assert!(!entry.state.lock().pending_sign_in);
        assert!(!entry.state.lock().persist_debt);
        assert_eq!(
            entry.state.lock().pending_access_only_cleanup.is_some(),
            cleanup_expected
        );
        if let Some(task) = entry.refresh_task.lock().take() {
            task.abort();
        }
        if cleanup_expected {
            let live = driver.live.snapshot();
            lock.contended.store(false, Ordering::SeqCst);
            let generation = entry.state.lock().cred_gen;
            let outcome = set
                .coalesced_refresh(
                    &entry,
                    &expected,
                    generation,
                    driver.identity_gen(),
                    RefreshIntent::Observe,
                )
                .await;
            assert!(matches!(
                outcome,
                WakeOutcome::KeepServing(KeepReason::Gone)
            ));
            assert_eq!(driver.deletes(), 1);
            assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
            assert!(driver.store.lock().pair.is_none());
            assert_eq!(driver.loads(), loads + 1);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert!(driver.refresh_inputs.lock().is_empty());
            assert_eq!(set.credentials(&id), Some(expected));
            assert_eq!(driver.live.snapshot(), live);
            assert!(entry.state.lock().pending_access_only_cleanup.is_none());
        }
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contended_access_only_sign_in_retires_debt_without_redeeming_the_predecessor() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    let driver = &entry.driver;
    let id = entry.state.lock().connection.id.clone();
    let durable = driver.store.lock().pair.clone();
    let predecessor = entry.state.lock().credentials.clone();
    let successor = named_bundle("successor");
    driver.push_refresh(Ok(Refreshed {
        credentials: successor.clone(),
        expires_at: None,
    }));
    driver.persist_fail_remaining.store(3, Ordering::SeqCst);
    lock.contended.store(false, Ordering::SeqCst);
    let generation = entry.state.lock().cred_gen;
    let outcome = set
        .coalesced_refresh(
            &entry,
            &predecessor,
            generation,
            driver.identity_gen(),
            RefreshIntent::Required,
        )
        .await;
    assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
    assert_eq!(set.credentials(&id), Some(successor));
    assert!(entry.state.lock().persist_debt);
    assert_eq!(driver.store.lock().pair, durable);
    assert_eq!(refresh_input_tokens(driver), vec!["initial"]);
    let loads = driver.loads();
    let persists = driver.persist_calls.load(Ordering::SeqCst);

    let mut access_only = named_bundle("unused");
    if let Some(SecretValue::OAuthToken { refresh, .. }) = access_only.fields.get_mut("oauth") {
        *refresh = None;
    }
    lock.contended.store(true, Ordering::SeqCst);
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("interactive-contention")),
        credentials: Some(access_only.clone()),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded {
            credentials: None,
            ..
        })
    ));
    assert_eq!(set.credentials(&id), Some(access_only.clone()));
    assert!(entry.state.lock().persist_debt);
    assert!(entry.state.lock().pending_access_only_cleanup.is_some());
    assert_eq!(driver.loads(), loads);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(driver.store.lock().pair, durable);
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }

    // Cleanup retires the consumed predecessor without asking the access-only
    // credential to refresh or reading the old identity back into memory.
    lock.contended.store(false, Ordering::SeqCst);
    let generation = entry.state.lock().cred_gen;
    let outcome = set
        .coalesced_refresh(
            &entry,
            &access_only,
            generation,
            driver.identity_gen(),
            RefreshIntent::Required,
        )
        .await;
    assert!(matches!(
        outcome,
        WakeOutcome::KeepServing(KeepReason::Gone)
    ));
    assert_eq!(driver.loads(), loads + 1);
    assert_eq!(driver.refresh_inputs.lock().as_slice(), &[predecessor]);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert!(driver.store.lock().pair.is_none());
    assert_eq!(driver.deletes(), 1);
    assert_eq!(set.credentials(&id), Some(access_only));
    assert!(!entry.state.lock().persist_debt);
    assert!(entry.state.lock().pending_access_only_cleanup.is_none());
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_preserves_peer_sign_ins_and_retires_predecessor_rotations() {
    for intent in [
        RefreshIntent::Required,
        RefreshIntent::Observe,
        RefreshIntent::Adopt,
    ] {
        for peer_change in ["new-sign-in", "rotation", "new-sign-in-same-generation"] {
            let (set, entry, lock) = interactive_contention_setup(false).await;
            let driver = &entry.driver;
            let predecessor_generation = driver.store_generation().unwrap();
            let sign_in = entry.state.lock().sign_in_generation.unwrap();
            let access_only = activation_bundle("interactive-access", None, None, None);
            driver.install_new_identity(&access_only);
            let committed = set
                .commit_interactive_credentials(
                    &entry,
                    access_only.clone(),
                    None,
                    None,
                    &detached_cell(),
                )
                .unwrap();
            let mut peer = named_bundle("peer-successor");
            let peer_sign_in = if peer_change == "rotation" {
                sign_in
            } else {
                sign_in + 1
            };
            peer.fields.insert(
                "oauth_sign_in_generation".into(),
                SecretValue::Bytes(SecretBytes(peer_sign_in.to_string().into_bytes())),
            );
            driver.peer_replace(peer);
            if peer_change == "new-sign-in-same-generation" {
                driver.store.lock().pair.as_mut().unwrap().1 = predecessor_generation;
            }
            let durable = driver.store.lock().pair.clone();
            let loads = driver.loads();
            let persists = driver.persist_calls.load(Ordering::SeqCst);
            let live = driver.live.snapshot();
            let contended = set
                .coalesced_refresh(
                    &entry,
                    &access_only,
                    committed.cred_gen,
                    committed.identity_gen,
                    intent,
                )
                .await;
            assert!(matches!(
                contended,
                WakeOutcome::KeepServing(KeepReason::LockUnavailable)
            ));
            assert_eq!(driver.loads(), loads);
            assert_eq!(driver.deletes(), 0);
            assert_eq!(driver.store.lock().pair, durable);

            lock.contended.store(false, Ordering::SeqCst);
            let settled = set
                .coalesced_refresh(
                    &entry,
                    &access_only,
                    committed.cred_gen,
                    committed.identity_gen,
                    intent,
                )
                .await;
            assert!(matches!(
                settled,
                WakeOutcome::KeepServing(KeepReason::Gone)
            ));
            assert_eq!(driver.loads(), loads + 1);
            if peer_change == "rotation" {
                assert_eq!(driver.deletes(), 1);
                assert!(driver.store.lock().pair.is_none());
                assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
            } else {
                assert_eq!(driver.deletes(), 0);
                assert_eq!(driver.store.lock().pair, durable);
            }
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert!(driver.refresh_inputs.lock().is_empty());
            assert_eq!(entry.state.lock().credentials, access_only);
            assert_eq!(driver.live.snapshot(), live);
            assert!(entry.state.lock().pending_access_only_cleanup.is_none());
            entry.cancel.cancel();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_retries_a_failed_lineage_read_without_deleting() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    let driver = &entry.driver;
    let access_only = activation_bundle("interactive-access", None, None, None);
    driver.install_new_identity(&access_only);
    let committed = set
        .commit_interactive_credentials(&entry, access_only.clone(), None, None, &detached_cell())
        .unwrap();
    let durable = driver.store.lock().pair.clone();
    let loads = driver.loads();
    let live = driver.live.snapshot();
    driver.load_error.store(true, Ordering::SeqCst);
    lock.contended.store(false, Ordering::SeqCst);
    let failed = set
        .coalesced_refresh(
            &entry,
            &access_only,
            committed.cred_gen,
            committed.identity_gen,
            RefreshIntent::Observe,
        )
        .await;
    assert!(matches!(
        failed,
        WakeOutcome::KeepServing(KeepReason::ReadFailed(error))
            if error.code() == ErrorCode::Transient
    ));
    assert_eq!(driver.loads(), loads + 1);
    assert_eq!(driver.deletes(), 0);
    assert_eq!(driver.store.lock().pair, durable);
    assert!(
        entry
            .state
            .lock()
            .pending_access_only_cleanup
            .is_some_and(|cleanup| { cleanup.committed == committed })
    );
    assert_eq!(entry.state.lock().credentials, access_only);
    assert_eq!(driver.live.snapshot(), live);

    driver.load_error.store(false, Ordering::SeqCst);
    let settled = set
        .coalesced_refresh(
            &entry,
            &access_only,
            committed.cred_gen,
            committed.identity_gen,
            RefreshIntent::Observe,
        )
        .await;
    assert!(matches!(
        settled,
        WakeOutcome::KeepServing(KeepReason::Gone)
    ));
    assert_eq!(driver.loads(), loads + 2);
    assert_eq!(driver.deletes(), 1);
    assert!(driver.store.lock().pair.is_none());
    assert!(driver.refresh_inputs.lock().is_empty());
    assert!(entry.state.lock().pending_access_only_cleanup.is_none());
    assert_eq!(entry.state.lock().credentials, access_only);
    assert_eq!(driver.live.snapshot(), live);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_requires_an_observed_predecessor_for_markerless_heads() {
    for scenario in [
        "missing",
        "unobserved",
        "lost",
        "legacy-current",
        "legacy-peer",
    ] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        {
            let mut state = entry.state.lock();
            state.sign_in_generation = None;
            match scenario {
                "unobserved" => state.stored = StoredLineage::Never,
                "lost" => state.stored = StoredLineage::Lost,
                _ => {}
            }
        }
        let access_only = activation_bundle("interactive-access", None, None, None);
        driver.install_new_identity(&access_only);
        let committed = set
            .commit_interactive_credentials(
                &entry,
                access_only.clone(),
                None,
                None,
                &detached_cell(),
            )
            .unwrap();
        if scenario == "missing" {
            driver.peer_delete();
        } else if scenario == "legacy-peer" {
            driver.peer_replace(named_bundle("unmarked-peer"));
        }
        let durable = driver.store.lock().pair.clone();
        let loads = driver.loads();
        let live = driver.live.snapshot();
        lock.contended.store(false, Ordering::SeqCst);
        let settled = set
            .coalesced_refresh(
                &entry,
                &access_only,
                committed.cred_gen,
                committed.identity_gen,
                RefreshIntent::Observe,
            )
            .await;
        assert!(matches!(
            settled,
            WakeOutcome::KeepServing(KeepReason::Gone)
        ));
        assert_eq!(driver.loads(), loads + 1);
        if scenario == "legacy-current" {
            assert_eq!(driver.deletes(), 1);
            assert!(driver.store.lock().pair.is_none());
        } else {
            assert_eq!(driver.deletes(), 0);
            assert_eq!(driver.store.lock().pair, durable);
        }
        assert!(driver.refresh_inputs.lock().is_empty());
        assert_eq!(entry.state.lock().credentials, access_only);
        assert_eq!(driver.live.snapshot(), live);
        assert!(entry.state.lock().pending_access_only_cleanup.is_none());
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_timer_ignores_long_expiry_and_survives_hook_failure() {
    for hook_fails in [false, true] {
        let (set, entry, lock) =
            interactive_contention_setup_with_delay(false, Duration::from_millis(20)).await;
        let driver = &entry.driver;
        let access_only = activation_bundle(
            "interactive-access",
            None,
            Some(Duration::from_secs(3600)),
            None,
        );
        let expires_at = oauth_expiry(&access_only);
        driver.install_new_identity(&access_only);
        driver
            .on_authenticated_fails
            .store(hook_fails, Ordering::SeqCst);
        let generation = entry.state.lock().cred_gen;
        let transition = complete_interactive_transition(
            set.clone(),
            entry.clone(),
            Some(access_only.clone()),
            expires_at,
            generation,
            driver.identity_gen(),
        );
        assert_eq!(transition.is_err(), hook_fails);
        assert!(entry.state.lock().pending_access_only_cleanup.is_some());
        let attempts = lock.attempts.load(Ordering::SeqCst);
        let loads = driver.loads();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let durable = driver.store.lock().pair.clone();
        let live = driver.live.snapshot();
        let (auth_state, history_len) = {
            let state = entry.state.lock();
            (state.connection.auth_state.clone(), state.history.len())
        };
        if hook_fails {
            assert!(matches!(
                auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ));
        }

        // The one-hour access lifetime must not delay the cleanup attempt.
        wait_for_background_refresh(|| lock.attempts.load(Ordering::SeqCst) > attempts).await;
        assert_eq!(driver.deletes(), 0);
        assert_eq!(driver.loads(), loads);
        assert_eq!(driver.store.lock().pair, durable);
        lock.contended.store(false, Ordering::SeqCst);
        wait_for_background_refresh(|| entry.state.lock().pending_access_only_cleanup.is_none())
            .await;
        entry.cancel.cancel();
        assert_eq!(driver.deletes(), 1);
        assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
        assert!(driver.store.lock().pair.is_none());
        // A parked timer may observe the empty store again after cleanup.
        if !hook_fails {
            assert_eq!(driver.loads(), loads + 1);
        }
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert!(driver.refresh_inputs.lock().is_empty());
        assert_eq!(driver.live.snapshot(), live);
        let state = entry.state.lock();
        assert_eq!(state.credentials, access_only);
        assert_eq!(state.connection.auth_state, auth_state);
        assert_eq!(state.history.len(), history_len);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncontended_access_only_sign_in_preserves_durable_credentials_and_debt() {
    for provider in [false, true] {
        for refresh in [None, Some("")] {
            for prior_debt in [false, true] {
                let lock = Arc::new(ContendedRefreshLock::default());
                let mut driver = MockDriver::new();
                driver.stable = Some(ConnectionId("access-only-uncontended".into()));
                driver.lock_probe = Some(lock.held.clone());
                let driver = Arc::new(driver);
                let config = ConnectionSetConfig {
                    min_refresh_delay: Duration::from_secs(60),
                    ..ConnectionSetConfig::default()
                };
                let set = Arc::new(if provider {
                    ConnectionSet::new_with_refresh_lock(config, lock.clone())
                } else {
                    ConnectionSet::new(config)
                });
                let id = ConnectionId("access-only-uncontended".into());
                set.add_connection(
                    conn("access-only-uncontended"),
                    driver.clone(),
                    named_bundle("initial"),
                    None,
                )
                .await
                .unwrap();
                let entry = set.entry(&id).unwrap();
                if let Some(task) = entry.refresh_task.lock().take() {
                    task.abort();
                }
                let (stored, sign_in_generation, generation) = {
                    let mut state = entry.state.lock();
                    state.persist_debt = prior_debt;
                    (state.stored, state.sign_in_generation, state.cred_gen)
                };
                let durable = driver.store.lock().pair.clone();
                let loads = driver.loads();
                let persists = driver.persist_calls.load(Ordering::SeqCst);
                let grants = driver.validates();
                let hooks = driver.on_authenticateds();
                let attempts = lock.attempts.load(Ordering::SeqCst);
                let access_only = activation_bundle("interactive-access", refresh, None, None);
                driver.install_new_identity(&access_only);
                let live = driver.live.snapshot();

                assert!(
                    complete_interactive_transition(
                        set.clone(),
                        entry.clone(),
                        Some(access_only.clone()),
                        None,
                        generation,
                        driver.identity_gen(),
                    )
                    .is_ok()
                );

                if let Some(task) = entry.refresh_task.lock().take() {
                    task.abort();
                }
                assert_eq!(driver.deletes(), 0);
                assert_eq!(driver.store.lock().pair, durable);
                assert_eq!(driver.loads(), loads + 1);
                assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
                assert_eq!(driver.validates(), grants);
                assert!(driver.refresh_inputs.lock().is_empty());
                assert_eq!(driver.on_authenticateds(), hooks + 1);
                assert_eq!(driver.live.snapshot(), live);
                assert_eq!(
                    lock.attempts.load(Ordering::SeqCst),
                    attempts + usize::from(provider)
                );
                assert!(!lock.held.load(Ordering::SeqCst));
                let state = entry.state.lock();
                assert_eq!(state.credentials, access_only);
                assert_eq!(state.stored, stored);
                assert_eq!(state.sign_in_generation, sign_in_generation);
                assert_eq!(state.persist_debt, prior_debt);
                assert!(!state.pending_sign_in);
                assert!(state.pending_interactive_sign_in.is_none());
                assert!(state.pending_access_only_cleanup.is_none());
                entry.cancel.cancel();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_oauth_interactive_credentials_do_not_schedule_access_only_cleanup() {
    for acquired in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let credentials = SecretBundle::default();
        entry.driver.install_new_identity(&credentials);
        let generation = entry.state.lock().cred_gen;
        let durable = entry.driver.store.lock().pair.clone();
        lock.contended.store(!acquired, Ordering::SeqCst);
        assert!(
            complete_interactive_transition(
                set.clone(),
                entry.clone(),
                Some(credentials),
                None,
                generation,
                entry.driver.identity_gen(),
            )
            .is_ok()
        );
        assert!(entry.state.lock().pending_access_only_cleanup.is_none());
        assert_eq!(entry.state.lock().pending_sign_in, acquired);
        assert_eq!(
            entry.state.lock().pending_interactive_sign_in.is_some(),
            acquired
        );
        assert_eq!(entry.driver.deletes(), 0);
        assert_eq!(entry.driver.store.lock().pair, durable);
        entry.cancel.cancel();
    }
}

#[test]
fn mock_credential_currency_compares_only_published_lineages() {
    let driver = MockDriver::new();
    let current = named_bundle("current");
    let other = named_bundle("other");
    assert!(driver.credentials_are_current(&current));

    driver.install_new_identity(&current);
    let published = driver.live.snapshot();
    assert!(driver.credentials_are_current(&current));
    assert!(!driver.credentials_are_current(&other));
    assert!(driver.credentials_are_current(&SecretBundle::default()));
    assert!(driver.credentials_are_current(&activation_bundle("access", None, None, None)));
    assert_eq!(driver.live.snapshot(), published);

    driver.install_new_identity(&activation_bundle("access", None, None, None));
    assert!(driver.credentials_are_current(&other));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_retries_delete_failures_without_adopting_the_old_identity() {
    for intent in [
        RefreshIntent::Required,
        RefreshIntent::Observe,
        RefreshIntent::Adopt,
    ] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let access_only = activation_bundle("interactive-access", None, None, None);
        driver.install_new_identity(&access_only);
        let committed = set
            .commit_interactive_credentials(
                &entry,
                access_only.clone(),
                None,
                None,
                &detached_cell(),
            )
            .unwrap();
        set.park_awaiting(&entry, AuthReason::BackendUnreachable);
        let durable = driver.store.lock().pair.clone();
        let loads = driver.loads();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let live = driver.live.snapshot();
        driver.delete_fails.store(true, Ordering::SeqCst);
        lock.contended.store(false, Ordering::SeqCst);
        let failed = set
            .coalesced_refresh(
                &entry,
                &access_only,
                committed.cred_gen,
                committed.identity_gen,
                intent,
            )
            .await;
        assert!(matches!(
            failed,
            WakeOutcome::KeepServing(KeepReason::ReadFailed(error))
                if error.code() == ErrorCode::Transient
        ));
        assert_eq!(driver.store.lock().pair, durable);
        assert!(
            entry
                .state
                .lock()
                .pending_access_only_cleanup
                .is_some_and(|cleanup| { cleanup.committed == committed })
        );
        assert_eq!(driver.loads(), loads + 1);
        assert!(driver.refresh_inputs.lock().is_empty());

        driver.delete_fails.store(false, Ordering::SeqCst);
        let settled = set
            .coalesced_refresh(
                &entry,
                &access_only,
                committed.cred_gen,
                committed.identity_gen,
                intent,
            )
            .await;
        assert!(matches!(
            settled,
            WakeOutcome::KeepServing(KeepReason::Gone)
        ));
        assert_eq!(driver.deletes(), 2);
        assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
        assert!(driver.store.lock().pair.is_none());
        assert_eq!(driver.loads(), loads + 2);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert!(driver.refresh_inputs.lock().is_empty());
        assert_eq!(entry.state.lock().credentials, access_only);
        assert_eq!(driver.live.snapshot(), live);
        assert!(entry.state.lock().pending_access_only_cleanup.is_none());
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_bringup_settles_access_only_cleanup_without_redeeming_the_old_identity() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    let driver = &entry.driver;
    let id = entry.state.lock().connection.id.clone();
    let access_only = activation_bundle("interactive-access", None, None, None);
    driver.install_new_identity(&access_only);
    set.commit_interactive_credentials(&entry, access_only.clone(), None, None, &detached_cell())
        .unwrap();
    set.park_awaiting(&entry, AuthReason::BackendUnreachable);
    let durable = driver.store.lock().pair.clone();
    let loads = driver.loads();
    let grants = driver.validates();
    let persists = driver.persist_calls.load(Ordering::SeqCst);

    assert_eq!(
        set.bring_up(&id, true, None).await.unwrap_err().code(),
        ErrorCode::Transient
    );
    assert_eq!(driver.deletes(), 0);
    assert_eq!(driver.loads(), loads);
    assert_eq!(driver.store.lock().pair, durable);

    lock.contended.store(false, Ordering::SeqCst);
    assert_eq!(
        set.bring_up(&id, true, None).await.unwrap_err().code(),
        ErrorCode::AuthRequired
    );
    assert_eq!(driver.deletes(), 1);
    assert_eq!(*driver.delete_saw_lock_held.lock(), Some(true));
    assert!(driver.store.lock().pair.is_none());
    assert_eq!(driver.loads(), loads + 1);
    assert_eq!(driver.validates(), grants);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(set.credentials(&id), Some(access_only));
    assert!(entry.state.lock().pending_access_only_cleanup.is_none());
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_cannot_delete_after_removal_or_a_newer_sign_in() {
    for removed in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let access_only = activation_bundle("interactive-access", None, None, None);
        driver.install_new_identity(&access_only);
        let old = set
            .commit_interactive_credentials(
                &entry,
                access_only.clone(),
                None,
                None,
                &detached_cell(),
            )
            .unwrap();
        if removed {
            set.unregister_connection(&id).await.unwrap();
        } else {
            let newer = named_bundle("newer-interactive");
            driver.install_new_identity(&newer);
            set.commit_interactive_credentials(&entry, newer, None, None, &detached_cell())
                .unwrap();
        }
        let durable = driver.store.lock().pair.clone();
        let loads = driver.loads();
        lock.contended.store(false, Ordering::SeqCst);
        let cleaned = set
            .under_store_lock(&entry, |held| {
                let (set, entry) = (&set, &entry);
                async move {
                    let _mutation = entry.credential_mutation.lock().await;
                    set.cleanup_access_only_credentials(entry, old, held).await
                }
            })
            .await
            .unwrap();
        assert!(!cleaned);
        assert_eq!(driver.deletes(), 0);
        assert_eq!(driver.store.lock().pair, durable);
        assert_eq!(driver.loads(), loads);
        if !removed {
            let state = entry.state.lock();
            assert!(state.pending_sign_in);
            assert!(state.pending_interactive_sign_in.is_some());
            assert!(state.persist_debt);
            assert!(state.pending_access_only_cleanup.is_none());
        }
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_only_cleanup_waits_for_shared_stable_siblings_to_unregister() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    let driver = &entry.driver;
    let mut sibling = MockDriver::new();
    sibling.stable = driver.stable.clone();
    sibling.store = driver.store.clone();
    let sibling_id = ConnectionId("interactive-sibling".into());
    set.add_connection(
        conn("interactive-sibling"),
        Arc::new(sibling),
        named_bundle("sibling"),
        None,
    )
    .await
    .unwrap();
    let access_only = activation_bundle("interactive-access", None, None, None);
    driver.install_new_identity(&access_only);
    let committed = set
        .commit_interactive_credentials(&entry, access_only.clone(), None, None, &detached_cell())
        .unwrap();
    // A deletion recorded before this sign-in cannot prove its cleanup ran.
    entry.durable_secret_deleted.store(true, Ordering::SeqCst);
    let durable = driver.store.lock().pair.clone();
    let loads = driver.loads();
    lock.contended.store(false, Ordering::SeqCst);
    let skipped = set
        .coalesced_refresh(
            &entry,
            &access_only,
            committed.cred_gen,
            committed.identity_gen,
            RefreshIntent::Observe,
        )
        .await;
    assert!(matches!(
        skipped,
        WakeOutcome::KeepServing(KeepReason::Unchanged)
    ));
    assert_eq!(driver.deletes(), 0);
    assert_eq!(driver.loads(), loads + 1);
    assert_eq!(driver.store.lock().pair, durable);
    assert!(
        entry
            .state
            .lock()
            .pending_access_only_cleanup
            .is_some_and(|cleanup| { cleanup.committed == committed })
    );

    set.unregister_connection(&sibling_id).await.unwrap();
    let settled = set
        .coalesced_refresh(
            &entry,
            &access_only,
            committed.cred_gen,
            committed.identity_gen,
            RefreshIntent::Observe,
        )
        .await;
    assert!(matches!(
        settled,
        WakeOutcome::KeepServing(KeepReason::Gone)
    ));
    assert_eq!(driver.deletes(), 1);
    assert!(driver.store.lock().pair.is_none());
    assert_eq!(driver.loads(), loads + 2);
    assert!(entry.state.lock().pending_access_only_cleanup.is_none());
    assert_eq!(entry.state.lock().credentials, access_only);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contended_interactive_success_preserves_removal_and_supersession_fences() {
    for removed in [false, true] {
        for with_bundle in [false, true] {
            let (set, entry, _) = interactive_contention_setup(false).await;
            let driver = &entry.driver;
            let id = entry.state.lock().connection.id.clone();
            *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
                connection: Box::new(conn("interactive-contention")),
                credentials: with_bundle.then(|| named_bundle("superseded")),
            })]);
            let stream = set
                .authenticate(&id, InteractiveAuthCapability::Browser, None)
                .await
                .unwrap();
            if removed {
                set.unregister_connection(&id).await.unwrap();
            } else {
                let newer = named_bundle("newer");
                driver.install_new_identity(&newer);
                set.commit_interactive_credentials(&entry, newer, None, None, &detached_cell())
                    .expect("the newer sign-in commits before the queued event");
            }
            // The newer sign-in owns a deferred write. Rejecting the older
            // event must preserve that intent and debt; removal creates neither.
            let expected_pending = !removed;
            {
                let state = entry.state.lock();
                assert_eq!(state.pending_sign_in, expected_pending);
                assert_eq!(
                    state.pending_interactive_sign_in.is_some(),
                    expected_pending
                );
                assert_eq!(state.persist_debt, expected_pending);
            }
            let credentials = entry.state.lock().credentials.clone();
            let live = driver.live.snapshot();
            let durable = driver.store.lock().pair.clone();
            let loads = driver.loads();
            let persists = driver.persist_calls.load(Ordering::SeqCst);
            let hooks = driver.on_authenticateds();
            let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                events.last(),
                Some(AuthEvent::Failed { error }) if error.code() == ErrorCode::AuthCancelled
            ));
            assert_eq!(entry.state.lock().credentials, credentials);
            assert_eq!(driver.live.snapshot(), live);
            assert_eq!(driver.on_authenticateds(), hooks);
            assert_eq!(driver.loads(), loads);
            assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
            assert_eq!(driver.store.lock().pair, durable);
            {
                let state = entry.state.lock();
                assert_eq!(state.pending_sign_in, expected_pending);
                assert_eq!(
                    state.pending_interactive_sign_in.is_some(),
                    expected_pending
                );
                assert_eq!(state.persist_debt, expected_pending);
            }
            entry.cancel.cancel();
        }
    }
}

impl CrossProcessRefreshLock for ContendedRefreshLock {
    fn with_lock(
        &self,
        _backend_kind: &str,
        _stable: &ConnectionId,
        _freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.contended.load(Ordering::SeqCst) {
            return Ok(RefreshLockOutcome::Contended);
        }
        let _guard = self.serial.lock().unwrap();
        self.held.store(true, Ordering::SeqCst);
        let result = run();
        self.held.store(false, Ordering::SeqCst);
        result?;
        Ok(RefreshLockOutcome::Ran)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_refresh_lock_retains_pre_existing_credential() {
    // Initial validation cannot report an authenticated connection without a
    // grant. It parks observably while the peer still holds the lock.
    let initial_lock = Arc::new(ContendedRefreshLock::default());
    initial_lock.contended.store(true, Ordering::SeqCst);
    let mut initial_driver = MockDriver::new();
    initial_driver.stable = Some(ConnectionId("host-initial-contended".into()));
    let initial_driver = Arc::new(initial_driver);
    let initial_set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        initial_lock,
    ));
    let initial_id = ConnectionId("initial-contended".into());
    let initial_state = tokio::time::timeout(
        Duration::from_secs(10),
        initial_set.add_connection(
            conn("initial-contended"),
            initial_driver.clone(),
            named_bundle("initial"),
            None,
        ),
    )
    .await
    .expect("contended initial validation returns within the bound")
    .unwrap();
    assert!(matches!(
        initial_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            ..
        }
    ));
    assert!(initial_set.in_cooldown(&initial_id));
    assert_eq!(initial_driver.validates(), 0);
    assert_eq!(initial_driver.refreshes(), 0);
    assert_eq!(initial_driver.persist_calls.load(Ordering::SeqCst), 0);
    initial_set.entry(&initial_id).unwrap().cancel.cancel();

    let lock = Arc::new(ContendedRefreshLock::default());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-contended".into()));
    d.store = store.clone();
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("contended".into());
    set.add_connection(conn("contended"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    let before = {
        let state = entry.state.lock();
        (
            state.credentials.clone(),
            state.connection.auth_state.clone(),
            state.cred_gen,
            state.stored,
            state.history.len(),
            state.attempts,
        )
    };
    let persists_after_add = driver.persist_calls.load(Ordering::SeqCst);
    let loads_after_add = driver.loads();
    let activates_after_add = driver.activate_calls.load(Ordering::SeqCst);
    let stored_before = store.lock().pair.clone();
    let locks_after_add = lock.attempts.load(Ordering::SeqCst);
    lock.contended.store(true, Ordering::SeqCst);

    let attempts = AtomicUsize::new(0);
    let error = tokio::time::timeout(
        Duration::from_secs(10),
        set.with_recovery(&id, || {
            assert_eq!(set.credentials(&id).unwrap(), before.0);
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        }),
    )
    .await
    .expect("contention must retain the credential within the bound")
    .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(driver.refreshes(), 0);
    assert!(driver.refresh_inputs.lock().is_empty());
    assert_eq!(lock.attempts.load(Ordering::SeqCst) - locks_after_add, 1);
    assert_eq!(driver.loads(), loads_after_add);
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persists_after_add
    );
    assert_eq!(
        driver.activate_calls.load(Ordering::SeqCst),
        activates_after_add
    );
    assert_eq!(store.lock().pair, stored_before);
    let state = entry.state.lock();
    assert_eq!(state.credentials, before.0);
    assert_eq!(state.connection.auth_state, before.1);
    assert_eq!(state.cred_gen, before.2);
    assert_eq!(state.stored, before.3);
    assert_eq!(state.history.len(), before.4);
    assert_eq!(state.attempts, before.5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bring_up_does_not_redeem_a_retained_stored_seed_after_peer_deletion() {
    let lock = Arc::new(ContendedRefreshLock::default());
    lock.contended.store(true, Ordering::SeqCst);
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-retained-seed".into()));
    d.rotate_grants.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    driver.peer_replace(named_bundle("r0"));
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("retained-seed".into());
    let parked = set
        .add_connection(
            conn("retained-seed"),
            driver.clone(),
            SecretBundle::default(),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        parked,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            ..
        }
    ));
    assert_eq!(set.credentials(&id).unwrap(), named_bundle("r0"));
    assert_eq!(driver.loads(), 1, "only the warm-continue seed was read");
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);

    // The peer rotates and signs out while validation is still waiting for
    // coordination. The retained cached seed cannot authorize a later grant.
    driver.peer_replace(named_bundle("r1"));
    driver.peer_delete();
    let error = set.bring_up(&id, true, None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(set.auth_state(&id).unwrap(), parked);
    assert_eq!(driver.loads(), 1, "contention must not reload the head");
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);

    lock.contended.store(false, Ordering::SeqCst);
    let error = set.bring_up(&id, true, None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::AuthRequired);
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            ..
        }
    ));
    assert_eq!(driver.loads(), 2, "the acquired transaction sees deletion");
    assert_eq!(driver.validates(), 0, "a deleted seed must not be redeemed");
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    assert!(driver.store.lock().pair.is_none());
    set.entry(&id).unwrap().cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_does_not_redeem_a_retained_stored_seed_after_peer_deletion() {
    let lock = Arc::new(ContendedRefreshLock::default());
    lock.contended.store(true, Ordering::SeqCst);
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-recovery-retained-seed".into()));
    d.rotate_grants.store(true, Ordering::SeqCst);
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    driver.peer_replace(named_bundle("r0"));
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("recovery-retained-seed".into());
    let parked = set
        .add_connection(
            conn("recovery-retained-seed"),
            driver.clone(),
            SecretBundle::default(),
            None,
        )
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }
    {
        let state = entry.state.lock();
        assert_eq!(state.credentials, named_bundle("r0"));
        assert!(state.pending_stored_seed);
        assert_eq!(state.stored, StoredLineage::Never);
    }
    assert!(matches!(
        parked,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            ..
        }
    ));
    assert_eq!(driver.loads(), 1);

    // Recovery must recheck the durable head after the peer consumes and
    // deletes the seed, even though no coordinated lineage was observed yet.
    driver.peer_replace(named_bundle("r1"));
    driver.peer_delete();
    lock.contended.store(false, Ordering::SeqCst);
    let attempts = AtomicUsize::new(0);
    let error = set
        .with_recovery(&id, || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(cred_error(ErrorCode::AuthExpired)) }
        })
        .await
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::AuthExpired);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(driver.loads(), 2, "the acquired recovery sees deletion");
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.refreshes(), 0, "a deleted seed must not be redeemed");
    assert!(driver.refresh_inputs.lock().is_empty());
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    assert!(driver.store.lock().pair.is_none());
    assert_eq!(entry.state.lock().stored, StoredLineage::Lost);
    assert_eq!(set.auth_state(&id).unwrap(), parked);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_nonpersistable_replacement_retires_a_retained_stored_seed() {
    let lock = Arc::new(ContendedRefreshLock::default());
    lock.contended.store(true, Ordering::SeqCst);
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-retained-replacement".into()));
    let driver = Arc::new(d);
    driver.peer_replace(named_bundle("r0"));
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("retained-replacement".into());
    set.add_connection(
        conn("retained-replacement"),
        driver.clone(),
        SecretBundle::default(),
        None,
    )
    .await
    .unwrap();
    driver.peer_delete();
    lock.contended.store(false, Ordering::SeqCst);

    let fresh = crate::connection::credential_conformance::activation_bundle(
        "fresh-access",
        None,
        None,
        None,
    );
    let replaced = set
        .update_credentials(&id, fresh.clone(), None)
        .await
        .unwrap();
    assert!(matches!(
        replaced,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert!(driver.store.lock().pair.is_none());
    let entry = set.entry(&id).unwrap();
    set.park_awaiting(&entry, AuthReason::NeverAuthenticated);
    let obtains_before = driver.validates();

    set.bring_up(&id, true, None).await.unwrap();
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(driver.validates(), obtains_before + 1);
    assert_eq!(set.credentials(&id).unwrap(), fresh);
    assert!(driver.store.lock().pair.is_none());
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_recovery_requires_a_separate_accepted_request_to_promote() {
    for accepted_later in [false, true] {
        let lock = Arc::new(ContendedRefreshLock::default());
        lock.contended.store(true, Ordering::SeqCst);
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-retained-promotion".into()));
        let driver = Arc::new(d);
        let set = Arc::new(ConnectionSet::new_with_refresh_lock(
            ConnectionSetConfig::default(),
            lock.clone(),
        ));
        let id = ConnectionId("retained-promotion".into());
        let parked = set
            .add_connection(
                conn("retained-promotion"),
                driver.clone(),
                named_bundle("r0"),
                None,
            )
            .await
            .unwrap();
        assert!(matches!(parked, ConnectionAuthState::AwaitingAuth { .. }));
        assert!(set.in_cooldown(&id));
        let entry = set.entry(&id).unwrap();
        let cred_gen = entry.state.lock().cred_gen;
        let identity_gen = driver.identity_gen();
        let refresh_gen = set.refresh_gen(&id);
        let live_before = driver.live.snapshot();
        let stored_before = driver.store.lock().pair.clone();
        let locks_after_add = lock.attempts.load(Ordering::SeqCst);
        let mut updates = set.subscribe();
        let attempts = AtomicUsize::new(0);
        let accepted = AtomicBool::new(false);

        let result = set
            .with_recovery_promoting_if(
                &id,
                || accepted.load(Ordering::SeqCst),
                || {
                    assert_eq!(set.credentials(&id).unwrap(), named_bundle("r0"));
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    let accepted = &accepted;
                    async move {
                        if n == 0 {
                            Err(cred_error(ErrorCode::AuthExpired))
                        } else {
                            accepted.store(accepted_later, Ordering::SeqCst);
                            Ok("ok")
                        }
                    }
                },
            )
            .await;

        assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(!accepted.load(Ordering::SeqCst));
        assert_eq!(set.auth_state(&id).unwrap(), parked);
        assert!(set.in_cooldown(&id));
        assert!(futures::FutureExt::now_or_never(updates.next()).is_none());

        // A later independent request can prove acceptance; contention alone
        // cannot replay the rejected request or promote the connection.
        let result = set
            .with_recovery_promoting_if(
                &id,
                || accepted.load(Ordering::SeqCst),
                || async {
                    accepted.store(accepted_later, Ordering::SeqCst);
                    Ok("ok")
                },
            )
            .await;
        assert_eq!(result.unwrap(), "ok");
        assert_eq!(lock.attempts.load(Ordering::SeqCst) - locks_after_add, 1);
        if accepted_later {
            assert!(matches!(
                set.auth_state(&id).unwrap(),
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ));
            assert!(!set.in_cooldown(&id));
            match futures::FutureExt::now_or_never(updates.next()) {
                Some(Some(Ok(ConnectionChange::Updated(view)))) => {
                    assert_eq!(view.id, id);
                    assert!(matches!(
                        view.auth_state,
                        ConnectionAuthState::Authenticated { .. }
                    ));
                }
                other => panic!("expected a promoted connection update, got {other:?}"),
            }
        } else {
            assert_eq!(set.auth_state(&id).unwrap(), parked);
            assert!(set.in_cooldown(&id));
        }
        assert!(futures::FutureExt::now_or_never(updates.next()).is_none());
        assert_eq!(driver.validates(), 0);
        assert_eq!(driver.refreshes(), 0);
        assert_eq!(driver.loads(), 0);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
        assert_eq!(driver.activate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(driver.live.snapshot(), live_before);
        assert_eq!(driver.store.lock().pair, stored_before);
        assert_eq!(set.credentials(&id).unwrap(), named_bundle("r0"));
        assert_eq!(entry.state.lock().cred_gen, cred_gen);
        assert_eq!(driver.identity_gen(), identity_gen);
        assert_eq!(set.refresh_gen(&id), refresh_gen);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_zero_window_refresh_retains_credential_after_freshness_skip() {
    struct SkipFreshnessLock {
        lock: Arc<ContendedRefreshLock>,
        skips: AtomicUsize,
    }

    impl CrossProcessRefreshLock for SkipFreshnessLock {
        fn with_lock(
            &self,
            backend_kind: &str,
            stable: &ConnectionId,
            freshness: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            if self.lock.contended.load(Ordering::SeqCst) && !freshness.is_zero() {
                self.skips.fetch_add(1, Ordering::SeqCst);
                return Ok(RefreshLockOutcome::Skipped);
            }
            self.lock.with_lock(backend_kind, stable, freshness, run)
        }
    }

    let lock = Arc::new(ContendedRefreshLock::default());
    let skipping_lock = Arc::new(SkipFreshnessLock {
        lock: lock.clone(),
        skips: AtomicUsize::new(0),
    });
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-contended".into()));
    d.store = store.clone();
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        skipping_lock.clone(),
    ));
    let id = ConnectionId("skipped".into());
    set.add_connection(conn("skipped"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    let creds = set.credentials(&id).unwrap();
    let auth_state = set.auth_state(&id).unwrap();
    let cred_gen = entry.state.lock().cred_gen;
    let persists_after_add = driver.persist_calls.load(Ordering::SeqCst);
    let loads_after_add = driver.loads();
    let locks_after_add = lock.attempts.load(Ordering::SeqCst);
    // A peer changes the durable pair. Contention must retain this process's
    // pre-attempt credential rather than adopt or grant the uncoordinated head.
    driver.peer_replace(named_bundle("successor"));
    let stored_before = store.lock().pair.clone();
    lock.contended.store(true, Ordering::SeqCst);

    let attempts = AtomicUsize::new(0);
    let error = tokio::time::timeout(
        Duration::from_secs(10),
        set.with_recovery(&id, || {
            assert_eq!(set.credentials(&id).unwrap(), creds);
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        }),
    )
    .await
    .expect("zero-window contention must retain the credential")
    .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(skipping_lock.skips.load(Ordering::SeqCst), 1);
    assert_eq!(lock.attempts.load(Ordering::SeqCst) - locks_after_add, 1);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.loads(), loads_after_add);
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persists_after_add
    );
    assert_eq!(store.lock().pair, stored_before);
    assert_eq!(set.credentials(&id).unwrap(), creds);
    assert_eq!(set.auth_state(&id).unwrap(), auth_state);
    assert_eq!(entry.state.lock().cred_gen, cred_gen);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_obtain_retains_credential_and_persist_debt() {
    for persist_debt in [false, true] {
        let lock = Arc::new(ContendedRefreshLock::default());
        let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
        let grant_log = Arc::new(Mutex::new(Vec::new()));
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-contended".into()));
        d.store = store.clone();
        d.shared_grant_log = Some(grant_log.clone());
        let driver = Arc::new(d);
        let set = Arc::new(ConnectionSet::new_with_refresh_lock(
            ConnectionSetConfig::default(),
            lock.clone(),
        ));
        let id = ConnectionId("contended".into());
        set.add_connection(conn("contended"), driver.clone(), named_bundle("r0"), None)
            .await
            .unwrap();
        let persists_after_add = driver.persist_calls.load(Ordering::SeqCst);
        let loads_after_add = driver.loads();
        let obtains_after_add = driver.validates();
        let locks_after_add = lock.attempts.load(Ordering::SeqCst);
        let entry = set.entry(&id).unwrap();
        entry.state.lock().persist_debt = persist_debt;
        driver.rotate_grants.store(true, Ordering::SeqCst);
        driver.peer_replace(named_bundle(if persist_debt {
            "consumed"
        } else {
            "successor"
        }));
        let stored_before = store.lock().pair.clone();
        let creds = set.credentials(&id).unwrap();
        let auth_state = set.auth_state(&id).unwrap();
        let cred_gen = entry.state.lock().cred_gen;
        let stored = entry.state.lock().stored;
        lock.contended.store(true, Ordering::SeqCst);

        let bringup_lock = set.bringup_lock_for(&id);
        let guard = bringup_lock.lock().await;
        let commit = tokio::time::timeout(
            Duration::from_secs(10),
            set.obtain_under_lock(&entry, &creds, Lineage::Stored, false, None),
        )
        .await
        .expect("contended obtain must retain the pre-attempt credential")
        .unwrap();
        assert!(matches!(commit.outcome, GrantOutcome::Retained(_)));
        drop(guard);

        let error = set
            .update_credentials(&id, named_bundle("replacement"), None)
            .await
            .expect_err("a supplied replacement cannot be silently discarded");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(grant_log.lock().is_empty());
        assert_eq!(lock.attempts.load(Ordering::SeqCst) - locks_after_add, 2);
        assert_eq!(driver.validates(), obtains_after_add);
        assert_eq!(driver.loads(), loads_after_add);
        assert_eq!(
            driver.persist_calls.load(Ordering::SeqCst),
            persists_after_add
        );
        assert_eq!(store.lock().pair, stored_before);
        assert_eq!(set.credentials(&id).unwrap(), creds);
        assert_eq!(set.auth_state(&id).unwrap(), auth_state);
        assert_eq!(entry.state.lock().cred_gen, cred_gen);
        assert_eq!(entry.state.lock().stored, stored);
        assert_eq!(entry.state.lock().persist_debt, persist_debt);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_refresh_lock_proceeds_on_pre_existing_credential_without_grant() {
    for persist_debt in [false, true] {
        let lock = Arc::new(ContendedRefreshLock::default());
        lock.contended.store(true, Ordering::SeqCst);
        let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle(
            "stored-head",
        )))));
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-contended".into()));
        d.store = store.clone();
        d.rotate_grants.store(true, Ordering::SeqCst);
        d.rotate_refresh.store(true, Ordering::SeqCst);
        let driver = Arc::new(d);
        let set = Arc::new(ConnectionSet::new_with_refresh_lock(
            ConnectionSetConfig::default(),
            lock.clone(),
        ));
        let id = ConnectionId("contended".into());
        tokio::time::timeout(Duration::from_secs(10), async {
            set.add_connection(conn("contended"), driver.clone(), named_bundle("r0"), None)
                .await
                .unwrap();
            set.entry(&id).unwrap().state.lock().persist_debt = persist_debt;
            assert_retained_credentials(&set, &driver, &id, &store, persist_debt).await;
        })
        .await
        .expect("contention retains the existing credential without waiting for a peer");
        assert_eq!(lock.attempts.load(Ordering::SeqCst), 5);
        set.entry(&id).unwrap().cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_credential_update_reports_retry_and_preserves_authenticated_credential() {
    struct ToggleRefreshLock(std::sync::atomic::AtomicBool);
    impl CrossProcessRefreshLock for ToggleRefreshLock {
        fn with_lock(
            &self,
            _backend: &str,
            _stable: &ConnectionId,
            _freshness: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            if self.0.load(Ordering::SeqCst) {
                return Ok(RefreshLockOutcome::Contended);
            }
            run()?;
            Ok(RefreshLockOutcome::Ran)
        }
    }
    let lock = Arc::new(ToggleRefreshLock(std::sync::atomic::AtomicBool::new(false)));
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("old")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("update-contended".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("update-contended".into());
    set.add_connection(
        conn("update-contended"),
        driver.clone(),
        named_bundle("old"),
        None,
    )
    .await
    .unwrap();
    let state = set.auth_state(&id).unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    let entry = set.entry(&id).unwrap();
    let cred_gen = entry.state.lock().cred_gen;
    let identity_gen = driver.identity_gen();
    let live_before = driver.live.snapshot();
    let validates = driver.validates();
    let supplied_notes = driver.supplied_notes.load(Ordering::SeqCst);
    let verifies = driver.verify_calls.load(Ordering::SeqCst);
    let activates = driver.activates();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let history_len = entry.state.lock().history.len();
    let attempts = entry.state.lock().attempts;
    lock.0.store(true, Ordering::SeqCst);
    let error = set
        .update_credentials(&id, named_bundle("replacement"), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(set.auth_state(&id).unwrap(), state);
    assert_eq!(entry.state.lock().cred_gen, cred_gen);
    assert_eq!(driver.identity_gen(), identity_gen);
    assert_eq!(driver.live.snapshot(), live_before);
    assert_eq!(entry.state.lock().history.len(), history_len);
    assert_eq!(entry.state.lock().attempts, attempts);
    assert!(!set.in_cooldown(&id));
    assert_eq!(driver.validates(), validates);
    assert!(driver.supplied_notes.load(Ordering::SeqCst) > supplied_notes);
    assert_eq!(driver.verify_calls.load(Ordering::SeqCst), verifies);
    assert_eq!(driver.activates(), activates);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("old")
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("old")
    );

    lock.0.store(false, Ordering::SeqCst);
    let retried = set
        .update_credentials(&id, named_bundle("replacement"), None)
        .await
        .unwrap();
    assert!(matches!(retried, ConnectionAuthState::Authenticated { .. }));
    assert_eq!(driver.validates(), validates + 1);
    assert_eq!(driver.verify_calls.load(Ordering::SeqCst), verifies + 1);
    assert_eq!(driver.activates(), activates + 1);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("replacement")
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("replacement")
    );
    assert_eq!(
        bundle_refresh(&driver.installed().unwrap()).as_deref(),
        Some("replacement")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_refresh_lock_retains_existing_credential_after_bound() {
    struct BoundedLock {
        held: std::sync::Mutex<()>,
        timeout: Duration,
    }
    impl CrossProcessRefreshLock for BoundedLock {
        fn with_lock(
            &self,
            _backend: &str,
            _stable: &ConnectionId,
            _freshness: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            let started = Instant::now();
            loop {
                if let Ok(_guard) = self.held.try_lock() {
                    run()?;
                    return Ok(RefreshLockOutcome::Ran);
                }
                if started.elapsed() >= self.timeout {
                    return Ok(RefreshLockOutcome::Contended);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let timeout = Duration::from_millis(20);
    let lock = Arc::new(BoundedLock {
        held: std::sync::Mutex::new(()),
        timeout,
    });
    let store = Arc::new(Mutex::new(MockStore::new(None)));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("held".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("held".into());
    set.add_connection(conn("held"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let state = set.auth_state(&id).unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    let entry = set.entry(&id).unwrap();
    let cred_gen = entry.state.lock().cred_gen;
    let identity_gen = driver.identity_gen();
    let loads = driver.loads();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let activates = driver.activates();
    let hooks = driver.on_authenticateds();
    let history_len = entry.state.lock().history.len();
    let auth_attempts = entry.state.lock().attempts;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_lock = lock.clone();
    let holder = std::thread::spawn(move || {
        let _guard = holder_lock.held.lock().unwrap();
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    driver.peer_replace(named_bundle("peer-successor"));
    let attempts = AtomicUsize::new(0);
    let started = Instant::now();
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        set.with_recovery(&id, || {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
                Some("r0")
            );
            async move {
                if attempt == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        }),
    )
    .await
    .expect("held peer reports contention after the bound")
    .unwrap_err();
    assert!(started.elapsed() >= timeout);
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.loads(), loads);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(driver.activates(), activates);
    assert_eq!(driver.on_authenticateds(), hooks);
    assert_eq!(set.auth_state(&id).unwrap(), state);
    assert_eq!(entry.state.lock().cred_gen, cred_gen);
    assert_eq!(driver.identity_gen(), identity_gen);
    assert_eq!(entry.state.lock().history.len(), history_len);
    assert_eq!(entry.state.lock().attempts, auth_attempts);
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("peer-successor")
    );
    // The same live guard prevents an unbounded acquisition from returning.
    let (tx, rx) = std::sync::mpsc::channel();
    let peer_lock = lock.clone();
    let waiter = std::thread::spawn(move || {
        let _guard = peer_lock.held.lock().unwrap();
        tx.send(()).unwrap();
    });
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    waiter.join().unwrap();
}

/// 3539557134: the freshness-skip recovery grant reloads the sibling's
/// persisted successor UNDER the cross-process lock and persists its own
/// successor BEFORE the lock releases — so of two "processes" that both hit
/// the freshness skip, the second grants with the FIRST's persisted successor,
/// never with the pre-lock (already-consumed) token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_process_freshness_skip_reloads_persisted_successor() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r2"))))); // sibling's persisted token
    lock.stamp_now("mock", "host-X"); // a sibling refreshed just now → both skip

    let mk = |gated: bool| {
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-X".into()));
        d.store = store.clone();
        d.rotate_refresh.store(true, Ordering::SeqCst);
        d.store_refresh_only.store(true, Ordering::SeqCst);
        let d = Arc::new(d);
        let gate = Arc::new(tokio::sync::Notify::new());
        if gated {
            *d.refresh_gate.lock() = Some(gate.clone());
        }
        (d, gate)
    };
    let (driver_a, gate_a) = mk(true);
    let (driver_b, _gate_b) = mk(false);
    let set_a = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let set_b = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    set_a
        .add_connection(conn("a"), driver_a.clone(), named_bundle("r2"), None)
        .await
        .unwrap();
    set_b
        .add_connection(conn("b"), driver_b.clone(), named_bundle("r2"), None)
        .await
        .unwrap();

    let failing_once = || {
        let attempts = AtomicUsize::new(0);
        move || {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        }
    };

    let sa = set_a.clone();
    let ta = tokio::spawn(async move {
        sa.with_recovery(&ConnectionId("a".into()), failing_once())
            .await
    });
    // Wait until A is inside its (gated) zero-window grant, HOLDING the lock.
    while driver_a.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let entered = lock.entered();
    let sb = set_b.clone();
    let tb = tokio::spawn(async move {
        sb.with_recovery(&ConnectionId("b".into()), failing_once())
            .await
    });
    // B blocks on the lock A holds: any `with_lock` call B makes waits there.
    while lock.entered() == entered {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    gate_a.notify_one(); // A grants with "r2" → persists "r2+" before unlocking
    assert!(ta.await.unwrap().is_ok());
    assert!(tb.await.unwrap().is_ok());

    // A granted with the reloaded sibling token; B granted with A's PERSISTED
    // successor (reloaded under the lock), never the stale pre-lock "r2".
    assert_eq!(
        bundle_refresh(&driver_a.refresh_inputs.lock()[0]).as_deref(),
        Some("r2")
    );
    assert_eq!(
        bundle_refresh(&driver_b.refresh_inputs.lock()[0]).as_deref(),
        Some("r2+"),
        "the second skipped process must grant with the first's persisted successor"
    );
    assert_eq!(
        bundle_refresh(store.lock().credentials().unwrap()).as_deref(),
        Some("r2++"),
        "each grant persisted its successor before releasing the lock"
    );
}

/// 3539838239 (part 2): the data-path refresh ALWAYS reloads the secret store's
/// persisted head under the lock, so a STALE in-memory `entry.credentials` —
/// left on a consumed predecessor by a rotation during a prior failed validate
/// — is never replayed. The grant must consume the successor from the secret store,
/// not the stale entry token, or a rotating IdP revokes the token family.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_path_refresh_reloads_keyring_head_not_stale_entry_creds() {
    let lock = Arc::new(MockRefreshLock::new());
    // The store holds the rotated successor; `entry.credentials` is stale.
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-Y".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("y".into());
    set.add_connection(
        conn("y"),
        driver.clone(),
        named_bundle("stale-consumed"),
        None,
    )
    .await
    .unwrap();
    // A rotation elsewhere advanced the persisted head PAST `entry.credentials`
    // (which still holds the now-consumed "stale-consumed" token).
    let mut successor = named_bundle("successor");
    if let Some(SecretValue::OAuthToken { expires_at, .. }) = successor.fields.get_mut("oauth") {
        *expires_at = Some(SystemTime::now() - Duration::from_secs(1));
    }
    driver.peer_replace(successor);

    let attempts = AtomicUsize::new(0);
    set.with_recovery(&id, || {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(
        bundle_refresh(&driver.refresh_inputs.lock()[0]).as_deref(),
        Some("successor"),
        "the data-path grant must reload the secret store head, never replay the stale consumed entry token",
    );
    assert_ne!(
        bundle_refresh(&driver.refresh_inputs.lock()[0]).as_deref(),
        Some("stale-consumed"),
        "a consumed predecessor must never be replayed",
    );
    assert_eq!(driver.refreshes(), 1);
}

/// 3539858459: on the locked (cross-process) refresh path the successor is
/// persisted exactly ONCE — inside the lock — and `record_refreshed` does NOT
/// re-persist out-of-lock (a stale out-of-lock persist could overwrite a peer's
/// freshly-rotated token with a now-consumed predecessor).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coalesced_refresh_persists_exactly_once_under_lock() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-Z".into()));
    d.store = store.clone();
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("z".into());
    set.add_connection(conn("z"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let persists_after_add = driver.persist_calls.load(Ordering::SeqCst);

    let attempts = AtomicUsize::new(0);
    set.with_recovery(&id, || {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst) - persists_after_add,
        1,
        "the locked refresh persists the successor exactly once (in-lock); \
         record_refreshed must not re-persist out-of-lock",
    );
}

/// On the hostless refresh fallback the grant reloads the secret store head, so a stale
/// `entry.credentials` (a consumed predecessor after a rotation) is never
/// replayed. Without a cross-process provider, `coalesced_refresh` takes the
/// unlocked fallback.
#[tokio::test]
async fn unlocked_fallback_refresh_reloads_head_not_stale_creds() {
    let set = set(); // no cross-process provider
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-U".into()));
    d.store = store.clone();
    let driver = Arc::new(d);
    let id = ConnectionId("u".into());
    set.add_connection(
        conn("u"),
        driver.clone(),
        named_bundle("stale-consumed"),
        None,
    )
    .await
    .unwrap();
    // A rotation advanced the persisted head past `entry.credentials`.
    let mut successor = named_bundle("successor");
    if let Some(SecretValue::OAuthToken { expires_at, .. }) = successor.fields.get_mut("oauth") {
        *expires_at = Some(SystemTime::now() - Duration::from_secs(1));
    }
    driver.peer_replace(successor);

    let attempts = AtomicUsize::new(0);
    set.with_recovery(&id, || {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(
        bundle_refresh(&driver.refresh_inputs.lock()[0]).as_deref(),
        Some("successor"),
        "the unlocked fallback grant must reload the secret store head, not replay the stale consumed token",
    );
}

/// (3539838324): two ConnectionSets sharing ONE cross-process lock + store
/// (two processes) warm-continuing the SAME stable concurrently must drive
/// exactly one grant PER refresh token — the seed grant the driver drives inside
/// `validate` is serialized on the stable-keyed cross-process lock
/// (`validate_under_lock`), so a reuse-detecting IdP never sees a token consumed
/// twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_warm_continue_validate_serializes_seed_grant() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let grant_log = Arc::new(Mutex::new(Vec::new()));
    let mk = || {
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("host-X".into()));
        d.store = store.clone();
        d.shared_grant_log = Some(grant_log.clone());
        d.validate_seed_grants.store(true, Ordering::SeqCst);
        Arc::new(d)
    };
    let set_a = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let set_b = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let (da, db) = (mk(), mk());
    let ta = {
        let s = set_a.clone();
        tokio::spawn(async move {
            s.add_connection(conn("a"), da, named_bundle("r0"), None)
                .await
        })
    };
    let tb = {
        let s = set_b.clone();
        tokio::spawn(async move {
            s.add_connection(conn("b"), db, named_bundle("r0"), None)
                .await
        })
    };
    ta.await.unwrap().unwrap();
    tb.await.unwrap().unwrap();

    let log = grant_log.lock().clone();
    assert_eq!(log.len(), 2, "both warm-continue seeds granted: {log:?}");
    let mut distinct = log.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        2,
        "no refresh token consumed by two grants (IdP reuse-detection): {log:?}",
    );
    assert!(
        log.contains(&"r0".to_string()) && log.contains(&"r0+".to_string()),
        "the second seed grant consumed the first's persisted successor: {log:?}",
    );
}

/// A store READ error during the reload must fail CLOSED —
/// the grant must NOT fire on the stale in-memory token (a possibly-consumed
/// predecessor). The op surfaces the error and retries later, rather than
/// replaying a token into IdP reuse-detection.
#[tokio::test]
async fn keyring_read_error_fails_closed_not_replay() {
    let set = set(); // no provider → unlocked `refresh_from_head` reload path
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-R".into()));
    let driver = Arc::new(d);
    let id = ConnectionId("r".into());
    // entry.credentials holds a (possibly-consumed) token.
    set.add_connection(conn("r"), driver.clone(), named_bundle("consumed"), None)
        .await
        .unwrap();
    // The store read now ERRORS (locked store / D-Bus timeout).
    driver.load_error.store(true, Ordering::SeqCst);

    let attempts = AtomicUsize::new(0);
    let r: Result<()> = set
        .with_recovery(&id, || {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            }
        })
        .await;

    assert!(
        r.is_err(),
        "a store read error must surface, not silently replay a stale token",
    );
    assert_eq!(
        driver.refreshes(),
        0,
        "the grant must NOT fire on the stale in-memory token when the head can't be read",
    );
}

/// Removal during a locked persist unregisters immediately, then waits for the
/// transaction to release the store lock before completing its durable delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_during_in_lock_persist_leaves_no_orphan_secret() {
    let lock = Arc::new(MockRefreshLock::new());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("r0")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("host-W".into()));
    d.store = store.clone();
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("w".into());
    set.add_connection(conn("w"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let persists_after_add = driver.persist_calls.load(Ordering::SeqCst);
    // Gate the recovery refresh's grant AND its in-lock persist.
    let refresh_gate = Arc::new(tokio::sync::Notify::new());
    let persist_gate = Arc::new(tokio::sync::Notify::new());
    *driver.refresh_gate.lock() = Some(refresh_gate.clone());
    *driver.persist_gate.lock() = Some(persist_gate.clone());

    let s = set.clone();
    let idc = id.clone();
    let t = tokio::spawn(async move {
        let r: Result<()> = s
            .with_recovery(&idc, || async { Err(cred_error(ErrorCode::AuthExpired)) })
            .await;
        r
    });
    // Wait for the in-lock grant to be in flight, then let it finish so the
    // closure proceeds (past its liveness check) into the gated persist.
    while driver.refreshes() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    refresh_gate.notify_one();
    while driver.persist_calls.load(Ordering::SeqCst) == persists_after_add {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Removal unregisters before waiting for the same store lock. Release the
    // gated persist before joining removal so the transaction can finish and
    // drop the lock that protects both the CAS and the durable delete.
    let removal = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move { set.remove_connection(&id).await })
    };
    let unregistered = tokio::time::timeout(Duration::from_secs(5), async {
        while set.is_registered(&id) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let deletion_waited = !removal.is_finished();
    persist_gate.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        let _ = t.await.unwrap();
        removal.await.unwrap().unwrap();
    })
    .await
    .expect("persist and removal complete after the store lock is released");
    unregistered.expect("removal unregisters while persistence is pending");
    assert!(
        deletion_waited,
        "durable removal must wait for the store lock"
    );

    assert!(
        store.lock().pair.is_none(),
        "an in-lock persist racing a removal must not leave a live orphan secret",
    );
}

/// 3539858972: after a failed bring-up sets the cooldown, an UNFORCED bring_up
/// during the window is rejected without re-validating, but once the cooldown
/// ELAPSES an unforced bring_up validates again.
#[tokio::test]
async fn cooldown_expiry_allows_unforced_bring_up_to_revalidate() {
    let config = ConnectionSetConfig {
        bringup_cooldown: Duration::from_millis(30),
        ..ConnectionSetConfig::default()
    };
    let set = Arc::new(ConnectionSet::new(config));
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked + cooldown
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert_eq!(driver.validates(), 1);
    // Unforced during the cooldown → rejected without re-validating.
    assert!(set.bring_up(&id, false, None).await.is_err());
    assert_eq!(
        driver.validates(),
        1,
        "cooldown blocks the unforced re-validate"
    );
    // After the cooldown elapses, an unforced bring_up validates again (the next
    // validate takes the default → Authenticated).
    tokio::time::sleep(Duration::from_millis(50)).await;
    set.bring_up(&id, false, None).await.unwrap();
    assert_eq!(
        driver.validates(),
        2,
        "cooldown expiry permits an unforced re-validate"
    );
}

/// 3539858972: removing a connection whose bring-up `validate` is still in
/// flight must not persist an orphan or emit `Updated` for the removed id when
/// the delayed validate finally completes (the bring-up success path is fenced
/// like `record_refreshed`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_during_in_flight_bring_up_does_not_persist_or_emit() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // add → parked
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: None,
    })); // the in-flight bring_up would authenticate
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let persists_before = driver.persist_calls.load(Ordering::SeqCst);
    let mut updates = set.subscribe();
    // Hold the second validate open until the removal has committed.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.obtain_gate.lock() = Some(gate.clone());

    let s1 = set.clone();
    let id1 = id.clone();
    let bring = tokio::spawn(async move { s1.bring_up(&id1, true, None).await });
    while !driver.obtain_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    set.remove_connection(&id).await.unwrap();
    // The Removed event is emitted; the held validate then completes.
    assert!(matches!(
        updates.next().await,
        Some(Ok(ConnectionChange::Removed { .. }))
    ));
    assert!(driver.obtain_is_parked());
    *driver.obtain_gate.lock() = None;
    gate.notify_one();
    let _ = bring.await.unwrap();
    assert_eq!(
        driver.persist_calls.load(Ordering::SeqCst),
        persists_before,
        "a bring-up completing after removal must not persist an orphan secret",
    );
}

#[tokio::test]
async fn interactive_failure_and_its_backoff_start_commit_with_the_update() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Cancelled)]);
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(
        set.auth_state_with_interactive_failure(&id)
            .unwrap()
            .1
            .is_none()
    );

    let updates = Mutex::new(set.entries.subscribe());
    let observer = set.clone();
    let observed_id = id.clone();
    let start = Instant::now();
    let stream = set
        .authenticate_recording_interruptions(
            &id,
            InteractiveAuthCapability::Browser,
            None,
            move |succeeded| {
                assert!(!succeeded);
                let (parked, failure) = observer
                    .auth_state_with_interactive_failure(&observed_id)
                    .unwrap();
                assert!(failure.is_some_and(|at| at >= start && at <= Instant::now()));
                assert!(matches!(updates.lock().try_recv(),
                    Ok(ConnectionChange::Updated(connection))
                        if connection.id == observed_id && connection.auth_state == parked
                ));
            },
        )
        .await
        .unwrap();
    assert!(matches!(stream.last(), Some(Ok(AuthEvent::Cancelled))));

    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Failed {
        error: cred_error(ErrorCode::AuthRequired),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    assert!(matches!(stream.last(), Some(Ok(AuthEvent::Failed { .. }))));
    assert!(
        set.auth_state_with_interactive_failure(&id)
            .unwrap()
            .1
            .is_none()
    );
}

#[tokio::test]
async fn interactive_failure_parks_by_error_class() {
    for (code, class_override, expected_reason) in [
        (ErrorCode::Transient, None, AuthReason::BackendUnreachable),
        (
            ErrorCode::DeadlineExceeded,
            None,
            AuthReason::BackendUnreachable,
        ),
        (
            ErrorCode::BrokerUnavailable,
            None,
            AuthReason::BackendUnreachable,
        ),
        (
            ErrorCode::InvalidArgument,
            None,
            AuthReason::ManuallyRequested,
        ),
        (ErrorCode::Internal, None, AuthReason::ManuallyRequested),
        (ErrorCode::Unsupported, None, AuthReason::ManuallyRequested),
        (
            ErrorCode::ResourceExhausted,
            None,
            AuthReason::ManuallyRequested,
        ),
        (
            ErrorCode::AuthExpired,
            Some(AuthErrorClass::Revoked),
            AuthReason::RefreshTokenRevoked,
        ),
        (
            ErrorCode::AuthExpired,
            None,
            AuthReason::RefreshTokenExpired,
        ),
        (ErrorCode::AuthRequired, None, AuthReason::ManuallyRequested),
        (
            ErrorCode::AuthExpired,
            Some(AuthErrorClass::NeedsInteractive),
            AuthReason::ManuallyRequested,
        ),
        (
            ErrorCode::PermissionDenied,
            None,
            AuthReason::RefreshTokenRevoked,
        ),
        (
            ErrorCode::AuthCancelled,
            None,
            AuthReason::ManuallyRequested,
        ),
        (
            ErrorCode::AuthCancelled,
            Some(AuthErrorClass::Revoked),
            AuthReason::ManuallyRequested,
        ),
    ] {
        let set = set();
        let driver = Arc::new(MockDriver::new());
        driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
            .await
            .unwrap();
        *driver.classify_override.lock() = class_override;
        let error = cred_error(code);
        *driver.interactive.lock() = Some(vec![
            Ok(AuthEvent::Progress {
                message: "Signing in".into(),
            }),
            Ok(AuthEvent::Failed {
                error: error.clone(),
            }),
        ]);

        let events = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [AuthEvent::Progress { .. }, AuthEvent::Failed { error: forwarded }]
                if forwarded == &error
        ));
        match set.auth_state(&id) {
            Some(ConnectionAuthState::AwaitingAuth {
                reason,
                last_attempt: Some(attempt),
            }) => {
                assert_eq!(reason, expected_reason, "{code:?}, {class_override:?}");
                assert_eq!(attempt.error, Some(error));
            }
            other => {
                panic!("expected AwaitingAuth for {code:?}, {class_override:?}, got {other:?}")
            }
        }
    }
}

/// 3539558910: a `Failed` interactive event arriving AFTER `remove_connection`
/// must not park the removed entry or emit `Updated` for an id subscribers just
/// saw `Removed` (mirrors the `Succeeded` fence).
#[tokio::test]
async fn interactive_failed_after_remove_does_not_park_or_emit() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // parked
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Failed {
        error: cred_error(ErrorCode::AuthCancelled),
    })]);
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    set.remove_connection(&id).await.unwrap();
    let mut updates = set.subscribe();
    // Drain the stream — the Failed event arrives after removal.
    let _events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();
    // Sentinel: if the Failed arm had emitted Updated it would arrive first.
    set.add_connection(
        conn("sentinel"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    match futures::StreamExt::next(&mut updates).await {
        Some(Ok(ConnectionChange::Added(c))) => assert_eq!(
            c.id,
            ConnectionId("sentinel".into()),
            "no Updated may be emitted for a removed id"
        ),
        other => panic!("expected the sentinel Added first, got {other:?}"),
    }
}

#[tokio::test]
async fn interactive_failed_after_credential_replacement_does_not_park_or_emit() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("initial"), None)
        .await
        .unwrap();
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Failed {
        error: cred_error(ErrorCode::CredentialUnavailable),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    set.update_credentials(&id, named_bundle("winner"), None)
        .await
        .unwrap();
    let auth_state = set.auth_state(&id);
    let held = set.credentials(&id);
    let entry = set.entry(&id).unwrap();
    let attempts = entry.state.lock().attempts;
    let history_len = entry.state.lock().history.len();
    let mut updates = set.subscribe();

    let events = stream.collect::<Vec<_>>();
    assert!(matches!(
        events.as_slice(),
        [Err(error)] if error.code() == ErrorCode::AuthCancelled
    ));
    assert_eq!(set.auth_state(&id), auth_state);
    assert_eq!(set.credentials(&id), held);
    assert_eq!(entry.state.lock().attempts, attempts);
    assert_eq!(entry.state.lock().history.len(), history_len);
    set.add_connection(
        conn("sentinel"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(
        futures::StreamExt::next(&mut updates).await,
        Some(Ok(ConnectionChange::Added(connection)))
            if connection.id == ConnectionId("sentinel".into())
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_hook_failure_parks_and_emits_once() {
    let set = Arc::new(ConnectionSet::new(ConnectionSetConfig {
        max_auth_attempts: 2,
        ..ConnectionSetConfig::default()
    }));
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    driver.on_authenticated_fails.store(true, Ordering::SeqCst);
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    let mut updates = set.subscribe();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();

    assert!(matches!(events.last(), Some(AuthEvent::Failed { .. })));
    let entry = set.entry(&id).unwrap();
    {
        let state = entry.state.lock();
        assert_eq!(state.attempts, 1, "the hook failure is counted once");
        assert_eq!(state.history.len(), 1, "the hook failure is recorded once");
        assert!(matches!(
            state.connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ));
    }
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(1),
            futures::StreamExt::next(&mut updates)
        )
        .await,
        Ok(Some(Ok(ConnectionChange::Updated(_))))
    ));
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            futures::StreamExt::next(&mut updates)
        )
        .await
        .is_err(),
        "the hook failure must not emit a duplicate update"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_persist_racing_removal_scrubs_and_deletes_orphan() {
    let store = Arc::new(Mutex::new(MockStore::new(None)));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("interactive-remove".into()));
    d.store = store.clone();
    d.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    d.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("winner")),
    })]);
    let persist_gate = Arc::new(tokio::sync::Notify::new());
    *d.persist_gate.lock() = Some(persist_gate.clone());
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let drain = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    while driver.persist_calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    set.remove_connection(&id).await.unwrap();
    persist_gate.notify_one();
    let events = drain.await.unwrap().unwrap();

    assert!(matches!(
        events.last(),
        Some(AuthEvent::Failed { error }) if error.code() == ErrorCode::AuthCancelled
    ));
    assert!(
        store.lock().pair.is_none(),
        "persistence completing after removal must delete its orphan"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_warm_continue_failure_does_not_purge_interactive_winner() {
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("old")))));
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("purge-fence".into()));
    d.store = store.clone();
    d.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();

    driver.push_validate(Err(cred_error(ErrorCode::AuthExpired)));
    // Hold the failing grant open until the interactive winner has committed.
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.obtain_gate.lock() = Some(gate.clone());
    let bring_set = set.clone();
    let bring_id = id.clone();
    let bring = tokio::spawn(async move { bring_set.bring_up(&bring_id, true, None).await });
    while !driver.obtain_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("winner")),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert!(
        driver.obtain_is_parked(),
        "the interactive winner commits while the failing grant is still held"
    );
    *driver.obtain_gate.lock() = None;
    gate.notify_one();
    assert!(bring.await.unwrap().is_err());

    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("winner"),
        "a superseded failed grant must not delete the newer durable lineage"
    );
    assert_eq!(driver.deletes(), 0);
}

/// 3539559086: when `update_credentials` validates successfully but the
/// `on_authenticated` session-establishment hook fails, the surfaced error is
/// the HOOK's error (retryable) — not `AuthRequired`/"interactive sign-in
/// required", which would send rotation automation down a futile re-auth.
#[tokio::test]
async fn update_credentials_hook_failure_is_not_reported_as_auth_required() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver.on_authenticated_fails.store(true, Ordering::SeqCst);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: None,
    }));
    let err = set
        .update_credentials(&id, oauth_bundle(None), None)
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::Internal,
        "the hook's own error surfaces (credentials were accepted), got {err:?}"
    );
    assert_ne!(err.code(), ErrorCode::AuthRequired);
}

/// A failing credential-update hook owns only its own commit, even when an
/// interactive sign-in finishes while the old hook is suspended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_update_hook_cannot_park_an_interactive_winner() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    let id = ConnectionId("hook-race".into());
    set.add_connection(conn("hook-race"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver
        .on_authenticated_honors_cancel
        .store(true, Ordering::SeqCst);
    driver.push_validate(Ok(MockValidated::Authenticated {
        credentials: None,
        expires_at: None,
    }));
    let cancel = crate::CancellationToken::new();
    let update = {
        let (set, id, cancel) = (set.clone(), id.clone(), cancel.clone());
        tokio::spawn(async move {
            set.update_credentials(&id, named_bundle("timer"), Some(cancel))
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while driver.on_authenticated_entered.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    driver
        .on_authenticated_honors_cancel
        .store(false, Ordering::SeqCst);
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("hook-race")),
        credentials: Some(named_bundle("winner")),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(events.last(), Some(AuthEvent::Succeeded { connection, .. })
        if matches!(connection.auth_state, ConnectionAuthState::Authenticated { .. }))
    );
    let winner = set.connection(&id).unwrap().auth_state;
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), update)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let entry = set.entry(&id).unwrap();
    let state = entry.state.lock();
    assert_eq!(state.connection.auth_state, winner);
    assert_eq!(
        bundle_refresh(&state.credentials).as_deref(),
        Some("winner")
    );
    assert_eq!(state.attempts, 0);
    assert!(
        state.history.is_empty(),
        "a stale hook failure is not the winner's failed attempt"
    );
}

/// 3539557932 (generic half): interactive success runs the `on_authenticated`
/// session-establishment hook — the extension point a layer uses to re-apply
/// credential-gated roots/routes after sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_success_runs_on_authenticated_hook() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // parked (no hook yet)
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    driver
        .on_authenticated_spawns_task
        .store(true, Ordering::SeqCst);
    assert_eq!(driver.on_authenticateds(), 0);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let _events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.on_authenticateds(),
        1,
        "interactive success must finish the session-establishment hook before forwarding"
    );
    let task = driver
        .on_authenticated_task
        .lock()
        .take()
        .expect("hook cached a runtime-owned task");
    assert!(
        !task.is_finished(),
        "the hook's runtime-owned resource must outlive the terminal event"
    );
    task.abort();
}

/// Finding 1: a completed interactive sign-in drained on a CURRENT-THREAD
/// runtime commits successfully — the freshly minted bundle is persisted and
/// installed, not dropped. (The regressed guard converted this into
/// `Failed(Internal)` and lost the bundle before it could persist.)
#[tokio::test]
async fn interactive_success_on_current_thread_commits_and_keeps_bundle() {
    let store = Arc::new(Mutex::new(MockStore::new(None)));
    let mut d = MockDriver::new();
    d.store = store.clone();
    d.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // parked
    d.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("fresh")),
    })]);
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    // Drain synchronously ON the current-thread test runtime (ambient current
    // thread); the commit must still progress on its own runtime.
    let events = stream.collect::<Result<Vec<_>>>().unwrap();
    assert!(
        matches!(
            events.last(),
            Some(AuthEvent::Succeeded {
                credentials: None,
                ..
            })
        ),
        "the terminal event is a scrubbed success, got {:?}",
        events.last()
    );
    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("fresh"),
        "the freshly minted bundle is persisted, not dropped"
    );
    let entry = set.entry(&id).unwrap();
    let state = entry.state.lock();
    assert!(matches!(
        state.connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(
        bundle_refresh(&state.credentials).as_deref(),
        Some("fresh"),
        "the committed live credentials are the interactive winner"
    );
}

/// Finding 1 (false-deadlock half): draining on a current-thread runtime while
/// the flow was created on a DIFFERENT multi-thread runtime is not a real
/// self-deadlock and must commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_success_drained_cross_runtime_commits() {
    let store = Arc::new(Mutex::new(MockStore::new(None)));
    let mut d = MockDriver::new();
    d.store = store.clone();
    d.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    d.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("fresh")),
    })]);
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    // Flow created on THIS multi-thread runtime.
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    // Drain inside a distinct current-thread runtime, off a blocking thread so it
    // does not sit on this runtime's workers.
    let events = tokio::task::spawn_blocking(move || {
        let rt_a = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt_a.block_on(async move { stream.collect::<Result<Vec<_>>>() })
    })
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded {
            credentials: None,
            ..
        })
    ));
    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("fresh")
    );
}

/// Finding 2: the interactive commit progresses even when the thread draining
/// the stream has no ambient runtime (the natural blocking-iterator / sync-
/// wrapper pattern) and the flow's origin runtime sits idle. The commit runs on
/// its own runtime, so it completes rather than hanging forever.
#[test]
fn interactive_commit_progresses_when_origin_runtime_idle() {
    // A current-thread "app" runtime that goes idle the moment `authenticate`
    // returns — nothing drives it while the stream is drained.
    let app_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let store = Arc::new(Mutex::new(MockStore::new(None)));
    let (set, id, stream) = app_rt.block_on(async {
        let mut d = MockDriver::new();
        d.store = store.clone();
        d.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
        d.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("c1")),
            credentials: Some(named_bundle("fresh")),
        })]);
        let driver = Arc::new(d);
        let set = set();
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap();
        (set, id, stream)
    });
    // Drain on a plain thread with NO ambient runtime, while `app_rt` is idle.
    // Watchdog: fail loudly instead of hanging the suite if the commit stalls.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(stream.collect::<Result<Vec<_>>>());
    });
    let events = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("interactive commit must not hang when the origin runtime is idle")
        .unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded {
            credentials: None,
            ..
        })
    ));
    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("fresh")
    );
    assert!(set.entry(&id).is_ok());
    drop(app_rt);
}

/// Finding 3: a removal that cancels a cancel-honoring `on_authenticated` hook
/// must NOT emit `Updated` for an id subscribers just saw `Removed`. Mirrors
/// `interactive_failed_after_remove_does_not_park_or_emit` for the hook path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_hook_cancelled_by_removal_does_not_emit_updated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // parked (Added emitted)
    driver
        .on_authenticated_honors_cancel
        .store(true, Ordering::SeqCst);
    driver
        .interactive
        .lock()
        .replace(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("c1")),
            credentials: Some(named_bundle("fresh")),
        })]);
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    // Subscribe AFTER Added(c1): the only c1 event we may see is Removed; any
    // Updated(c1) is the fence violation.
    let mut updates = set.subscribe();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let drain = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    // Remove only once the hook is in flight (blocked on its cancel token).
    while driver.on_authenticated_entered.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    set.remove_connection(&id).await.unwrap();
    let events = drain.await.unwrap().unwrap();
    assert!(
        matches!(events.last(), Some(AuthEvent::Failed { .. })),
        "the cancelled hook surfaces a terminal Failed, got {:?}",
        events.last()
    );
    let mut saw_removed = false;
    while let Ok(Some(Ok(change))) = tokio::time::timeout(
        Duration::from_millis(200),
        futures::StreamExt::next(&mut updates),
    )
    .await
    {
        match change {
            ConnectionChange::Removed { id: rid } if rid == id => saw_removed = true,
            ConnectionChange::Updated(c) => panic!(
                "Updated emitted for {:?} after Removed (removed-connection fence violated)",
                c.id
            ),
            _ => {}
        }
    }
    assert!(saw_removed, "the removal must still emit Removed(c1)");
}

/// Finding 4: a NON-purging `unregister_connection` racing the awaited persist
/// preserves the durable head (the next warm continuation needs it); a purging
/// `remove_connection` still deletes the just-written orphan. Deletion follows
/// the remover's intent, not bare unregistration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_persist_racing_unregister_preserves_credential() {
    async fn race_persist_with_removal(purge: bool) -> Option<String> {
        let store = Arc::new(Mutex::new(MockStore::new(None)));
        let mut d = MockDriver::new();
        d.stable = Some(ConnectionId("interactive-unregister".into()));
        d.store = store.clone();
        d.push_validate(Ok(MockValidated::AwaitingInteractive {
            reason: AuthReason::NeverAuthenticated,
        }));
        d.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("c1")),
            credentials: Some(named_bundle("winner")),
        })]);
        let persist_gate = Arc::new(tokio::sync::Notify::new());
        *d.persist_gate.lock() = Some(persist_gate.clone());
        let driver = Arc::new(d);
        let set = set();
        let id = ConnectionId("c1".into());
        set.add_connection(conn("c1"), driver.clone(), SecretBundle::default(), None)
            .await
            .unwrap();
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap();
        let drain = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
        while driver.persist_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if purge {
            set.remove_connection(&id).await.unwrap();
        } else {
            set.unregister_connection(&id).await.unwrap();
        }
        persist_gate.notify_one();
        let events = drain.await.unwrap().unwrap();
        assert!(matches!(
            events.last(),
            Some(AuthEvent::Failed { error }) if error.code() == ErrorCode::AuthCancelled
        ));
        store.lock().credentials().and_then(bundle_refresh)
    }

    assert_eq!(
        race_persist_with_removal(false).await.as_deref(),
        Some("winner"),
        "a non-purging unregistration must preserve the durable head"
    );
    assert_eq!(
        race_persist_with_removal(true).await,
        None,
        "a purging removal must delete the just-written orphan"
    );
}

// ---------------------------------------------------------------------------
// Deferred-announce two-phase commit (Added-after-route-install)
// ---------------------------------------------------------------------------

/// `add_connection_deferred` registers + validates but emits NO `Added`; the
/// deferred `Added` fires only at `announce_connection`, and a pre-announce
/// `set_addresses` is folded into it rather than emitting a premature
/// `Updated`-before-`Added`.
#[tokio::test]
async fn deferred_add_defers_added_until_announced() {
    let set = set();
    let mut updates = set.subscribe();
    set.add_connection_deferred(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    // Pre-announce: the layer publishes its route addresses. This must NOT emit
    // `Updated` (nothing has seen `Added` yet) — it rides the pending `Added`.
    let root = crate::Url::parse("mock://root/").unwrap();
    set.set_addresses(
        &ConnectionId("c1".into()),
        vec![root.clone()],
        Capabilities::empty(),
    );
    // Announce (route now installed). The FIRST event a subscriber sees is the
    // `Added`, carrying the pre-announce addresses — proving nothing leaked
    // before it.
    set.announce_connection(&ConnectionId("c1".into()));
    match updates.next().await {
        Some(Ok(ConnectionChange::Added(c))) => {
            assert_eq!(c.id, ConnectionId("c1".into()));
            assert_eq!(
                c.current_addresses,
                vec![root],
                "the deferred Added must carry the pre-announce set_addresses"
            );
        }
        other => panic!("expected Added(c1) first, got {other:?}"),
    }
}

/// A connection removed while still deferred was never visible to subscribers,
/// so it emits neither `Added` nor a paired `Removed` — closing the race
/// where a remove-on-`Added` consumer could act before route installation.
#[tokio::test]
async fn remove_before_announce_emits_no_events() {
    let set = set();
    let mut updates = set.subscribe();
    set.add_connection_deferred(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    set.remove_connection(&ConnectionId("c1".into()))
        .await
        .unwrap();
    // Sentinel: if the deferred c1 had emitted anything, it would arrive before
    // the sentinel's `Added`.
    set.add_connection(
        conn("sentinel"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    match updates.next().await {
        Some(Ok(ConnectionChange::Added(c))) => assert_eq!(
            c.id,
            ConnectionId("sentinel".into()),
            "a connection removed before announce must emit no Added/Removed"
        ),
        other => panic!("expected the sentinel Added first, got {other:?}"),
    }
}

/// The single-shot `add_connection` wrapper stays backward-compatible: it
/// announces immediately (emits `Added`), after which a `set_addresses` emits
/// `Updated` normally.
#[tokio::test]
async fn add_connection_wrapper_announces_immediately() {
    let set = set();
    let mut updates = set.subscribe();
    set.add_connection(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    assert!(
        matches!(updates.next().await, Some(Ok(ConnectionChange::Added(c))) if c.id == ConnectionId("c1".into())),
        "the wrapper must emit Added immediately"
    );
    // Announced → a later set_addresses emits Updated (suppression applies only while deferred).
    set.set_addresses(
        &ConnectionId("c1".into()),
        vec![crate::Url::parse("mock://root/").unwrap()],
        Capabilities::empty(),
    );
    assert!(
        matches!(updates.next().await, Some(Ok(ConnectionChange::Updated(_)))),
        "a post-announce set_addresses must emit Updated"
    );
}

/// A deferred connection is invisible to `list_connections` (the only
/// host-facing enumerator), so its id cannot leak pre-announce — closing the
/// snapshot side of the deferred-announce invariant. Internal routing (`connection()`) still
/// resolves it, and it becomes enumerable once announced.
#[tokio::test]
async fn deferred_connection_hidden_from_list_connections() {
    let set = set();
    set.add_connection_deferred(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    assert!(
        set.list_connections().connections.is_empty(),
        "a deferred connection must not be enumerable (no pre-announce id leak)"
    );
    // Internal routing can still resolve the (deferred) connection by id.
    assert!(set.connection(&ConnectionId("c1".into())).is_some());
    // Announcing makes it enumerable.
    set.announce_connection(&ConnectionId("c1".into()));
    let listed = set.list_connections().connections;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, ConnectionId("c1".into()));
}

/// The `Succeeded` event's `connection` payload must reflect the committed
/// post-transition view, not the driver's pre-transition clone. A driver seeds
/// the event from the connection captured at flow start (here `Anonymous`); the
/// adapter commits the authenticated transition, then must refresh the event's
/// connection from the entry so a consumer (e.g. an AliasWrapper projecting the
/// delegated connection) sees `Authenticated`, not the stale snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_succeeded_event_carries_committed_connection() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired))); // start parked
    // The driver emits `Succeeded` carrying the pre-transition (Anonymous) clone.
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(oauth_bundle(None)),
    })]);
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let events: Vec<_> = stream.collect::<Result<Vec<_>>>().unwrap();
    let succeeded = events
        .iter()
        .find_map(|event| match event {
            AuthEvent::Succeeded { connection, .. } => Some(connection),
            _ => None,
        })
        .expect("a Succeeded event");
    assert!(
        matches!(
            succeeded.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "Succeeded event's connection must be the committed Authenticated view, got {:?}",
        succeeded.auth_state
    );
}

// ---------------------------------------------------------------------------
// Commit-ordered emission
// ---------------------------------------------------------------------------

/// Drain every `ConnectionChange` currently queued on `updates`.
async fn drain_changes(updates: &mut ConnectionUpdateStream) -> Vec<ConnectionChange> {
    let mut seen = Vec::new();
    while let Ok(Some(Ok(change))) = tokio::time::timeout(
        Duration::from_millis(200),
        futures::StreamExt::next(updates),
    )
    .await
    {
        seen.push(change);
    }
    seen
}

/// `announce_connection` and `remove_inner` must agree on whether a
/// connection was announced, or a subscriber is left holding a phantom.
///
/// The seam parks `announce_connection` once it has resolved the entry but
/// before it commits the announce decision, and the removal runs to completion
/// in that window. The announce decision and the unregistration are both
/// commits on the `entries` map, so they must serialize: the subscriber sees
/// `Added` then `Removed`, never an `Added` for a connection that is already
/// gone and for which no `Removed` will ever follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn announce_racing_removal_never_strands_an_added() {
    let set = set();
    let id = ConnectionId("c1".into());
    let driver = Arc::new(MockDriver::new());
    set.add_connection_deferred(conn("c1"), driver, oauth_bundle(None), None)
        .await
        .unwrap();
    let mut updates = set.subscribe();

    let (reached_tx, reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let resume_rx = Mutex::new(resume_rx);
    set.set_announce_seam(Arc::new(move || {
        reached_tx.send(()).expect("the test awaits the seam");
        // Bounded: when the announce decision is serialized against the
        // removal, the removal is parked behind the same guard and never
        // signals, so the announce completes on its own and the removal
        // follows it.
        let _ = resume_rx.lock().recv_timeout(Duration::from_secs(1));
    }));

    let announcer = {
        let set = set.clone();
        let id = id.clone();
        tokio::task::spawn_blocking(move || set.announce_connection(&id))
    };
    reached_rx
        .recv()
        .expect("announce_connection reaches the seam");
    set.remove_connection(&id).await.unwrap();
    let _ = resume_tx.send(());
    announcer.await.unwrap();

    assert!(!set.is_registered(&id), "the removal unregistered c1");
    let seen = drain_changes(&mut updates).await;
    let for_c1: Vec<_> = seen
        .iter()
        .filter(|change| match change {
            ConnectionChange::Added(c) | ConnectionChange::Updated(c) => c.id == id,
            ConnectionChange::Removed { id: rid } => *rid == id,
            ConnectionChange::Snapshot(_) => false,
        })
        .collect();
    assert!(
        matches!(
            for_c1.as_slice(),
            [ConnectionChange::Added(c), ConnectionChange::Removed { id: rid }]
                if c.id == id && *rid == id
        ),
        "an Added racing the removal must be followed by its Removed, got {for_c1:?}"
    );
}

/// `Removed` reports the unregistration, which is committed the moment the
/// `entries` section ends — so it must reach subscribers there, not after the
/// durable credential purge that follows it. The purge does remote I/O; a
/// subscriber told only afterwards reads a set that no longer contains the
/// connection for the whole of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_is_emitted_at_the_commit_point_not_after_the_purge() {
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("purge-fence".into()));
    let delete_gate = Arc::new(tokio::sync::Notify::new());
    *d.delete_gate.lock() = Some(delete_gate.clone());
    let driver = Arc::new(d);
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let mut updates = set.subscribe();

    let removal = {
        let set = set.clone();
        let id = id.clone();
        tokio::spawn(async move { set.remove_connection(&id).await })
    };
    // Hold the durable purge open. The unregistration is already committed.
    // Spin on the purge being PARKED, not merely entered: `delete_calls` is
    // bumped before the gate, so entry alone would not prove the purge is still
    // in flight when the assertion below runs.
    while !driver.delete_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !set.is_registered(&id),
        "the unregistration commits before the purge"
    );
    let seen = tokio::time::timeout(
        Duration::from_millis(500),
        futures::StreamExt::next(&mut updates),
    )
    .await
    .expect("Removed must not wait on the durable purge")
    .expect("the stream is live")
    .expect("no lag");
    assert!(
        matches!(&seen, ConnectionChange::Removed { id: rid } if *rid == id),
        "expected Removed(c1) while the purge is still in flight, got {seen:?}"
    );

    delete_gate.notify_one();
    removal.await.unwrap().unwrap();
}

/// A connection removed while a credential update is in flight must not then
/// emit `Updated`: subscribers already saw `Removed`, and nothing follows it, so
/// a consumer keyed by connection resurrects a dead entry permanently.
///
/// `commit_authenticated` already fences the state WRITE on registration, so the
/// grant's result is correctly discarded — but the emission reporting it has to
/// be fenced on the same guard, or the discarded grant still reaches subscribers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_credentials_racing_removal_emits_no_updated_after_removed() {
    let driver = Arc::new(MockDriver::new());
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    // Arm the gate only AFTER bring-up. Arming it earlier and releasing the
    // bring-up's own grant with `notify_one` would leave a stored permit behind
    // (`Notify` keeps one when nobody is waiting), and the update's grant would
    // consume it and never park — the race would go unexercised.
    let obtain_gate = Arc::new(tokio::sync::Notify::new());
    *driver.obtain_gate.lock() = Some(obtain_gate.clone());
    let mut updates = set.subscribe();

    let updater = {
        let set = set.clone();
        let id = id.clone();
        tokio::spawn(async move {
            set.update_credentials(&id, named_bundle("rotated"), None)
                .await
        })
    };
    // Spin until the grant is genuinely PARKED, not merely entered.
    while !driver.obtain_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    set.remove_connection(&id).await.unwrap();
    assert!(
        driver.obtain_is_parked(),
        "the removal must land while the grant is still held open, or this test \
         is not exercising the update-vs-removal race"
    );
    obtain_gate.notify_one();
    let _ = updater.await.unwrap();

    let seen = drain_changes(&mut updates).await;
    let removed_at = seen
        .iter()
        .position(|change| matches!(change, ConnectionChange::Removed { .. }))
        .expect("the removal emits Removed(c1)");
    assert!(
        !seen
            .iter()
            .skip(removed_at)
            .any(|change| matches!(change, ConnectionChange::Updated(_))),
        "Updated emitted after Removed for a connection that is gone: {seen:?}"
    );
}

/// A queued interactive success must not overwrite the credentials a newer
/// commit already installed.
///
/// The flow is fenced before its terminal event is QUEUED, not when the
/// consumer drains it. Between those two points another commit can land on the
/// live cell — a second sign-in, or a rotation of the same identity, which by
/// design does not move `identity_gen`. Draining the older event then swaps the
/// connection's credentials back to a bundle the live cell no longer holds, and
/// the next refresh seeds its grant from exactly that bundle: a token the
/// provider's rotation has already consumed, replayed into its reuse detection.
///
/// The durable write refuses the stale bundle, but it cannot undo the in-memory
/// regression — which is why the compare has to happen at the commit too.
#[tokio::test]
async fn a_queued_interactive_success_does_not_regress_newer_credentials() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();

    // Flow A completes and its terminal event is queued, carrying A's bundle.
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("flow-a")),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();

    // A newer commit lands on the live cell while A's event sits in the queue,
    // and takes the set-side credentials with it.
    driver.install_same_identity(&named_bundle("newer"));
    set.commit_interactive_credentials(
        &set.entry(&id).unwrap(),
        named_bundle("newer"),
        None,
        None,
        &detached_cell(),
    )
    .expect("the newer credentials commit");

    // A's event now drains.
    let _ = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>()).await;

    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("newer"),
        "the queued flow's bundle must not regress the credentials a newer \
         commit installed",
    );
}

/// A subscriber that reacts to `Removed` by re-registering the same
/// `ConnectionId` must not have its state destroyed by the removal's own tail.
///
/// Everything the removal cleans up after unregistering — the single-flight
/// bring-up lock, the cooldown, the generation counters — is keyed by `id`, not
/// by the entry. Publishing `Removed` before that cleanup makes the window
/// reachable from the event: the re-add installs a fresh single-flight mutex and
/// the removal then drops it from the map, so the NEXT grant for the re-added
/// connection takes a different mutex and no longer excludes the in-flight one.
/// Two concurrent grants on one rotating refresh token is the IdP
/// reuse-detection failure this module's rotation-safety discipline exists to
/// prevent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_tail_does_not_evict_a_re_added_connections_single_flight_lock() {
    let set = set();
    let id = ConnectionId("c1".into());
    set.add_connection(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();

    let (reached_tx, reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let resume_rx = Mutex::new(resume_rx);
    set.set_remove_seam(Arc::new(move || {
        reached_tx.send(()).expect("the test awaits the seam");
        let _ = resume_rx.lock().recv_timeout(Duration::from_secs(5));
    }));

    let removal = {
        let set = set.clone();
        let id = id.clone();
        tokio::spawn(async move { set.remove_connection(&id).await })
    };
    reached_rx.recv().expect("remove_inner reaches the seam");

    // The subscriber's reaction: re-register the same id while the removal's
    // tail is still to run.
    set.add_connection_deferred(
        conn("c1"),
        Arc::new(MockDriver::new()),
        oauth_bundle(None),
        None,
    )
    .await
    .unwrap();
    let readded_lock = set.bringup_lock_for(&id);
    // The rationale covers the cooldown and generation counters too, not just
    // the single-flight lock, so pin those as well.
    set.set_cooldown(&id);
    set.record_bringup_outcome(&id, None);
    let readded_gen = set.bringup_gen(&id);

    let _ = resume_tx.send(());
    removal.await.unwrap().unwrap();

    assert!(
        Arc::ptr_eq(&readded_lock, &set.bringup_lock_for(&id)),
        "the removal's tail evicted the re-added connection's single-flight \
         lock, so its next grant would not exclude the in-flight one"
    );
    assert!(
        set.in_cooldown(&id),
        "the removal's tail wiped the re-added connection's failure cooldown"
    );
    assert_eq!(
        set.bringup_gen(&id),
        readded_gen,
        "the removal's tail reset the re-added connection's bring-up generation, \
         so a queued waiter would re-run validate instead of sharing the outcome"
    );
}

/// The durable purge is keyed by the driver's STABLE id, not by the connection,
/// so it must be serialized against a re-registration of that same identity.
///
/// `Removed` is published at the commit point; the purge that follows it runs
/// outside that section and awaits remote I/O. A subscriber reacting to
/// `Removed` by registering a connection that resolves to the SAME stable
/// credential key can therefore load or persist a credential that the outgoing
/// removal then deletes — destroying a live secret, not a stale one. The
/// membership decision taken inside the commit section is necessary but not
/// sufficient: it is stale by the time the delete actually fires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_purge_does_not_delete_a_re_added_identitys_credential() {
    let stable = ConnectionId("shared-identity".into());
    let store = Arc::new(Mutex::new(MockStore::new(Some(named_bundle("old")))));

    let mut d1 = MockDriver::new();
    d1.stable = Some(stable.clone());
    d1.store = store.clone();
    let delete_gate = Arc::new(tokio::sync::Notify::new());
    *d1.delete_gate.lock() = Some(delete_gate.clone());
    let driver1 = Arc::new(d1);

    let set = set();
    let id1 = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver1.clone(), oauth_bundle(None), None)
        .await
        .unwrap();

    // Purging removal: parks inside `delete_credentials`, holding the durable
    // secret for `shared-identity` open.
    let removal = {
        let set = set.clone();
        let id1 = id1.clone();
        tokio::spawn(async move { set.remove_connection(&id1).await })
    };
    while !driver1.delete_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // The subscriber's reaction: register a connection resolving to the SAME
    // stable credential key, and persist a credential under it.
    let mut d2 = MockDriver::new();
    d2.stable = Some(stable.clone());
    d2.store = store.clone();
    let driver2 = Arc::new(d2);
    let readd = {
        let set = set.clone();
        tokio::spawn(async move {
            set.add_connection(conn("c2"), driver2, named_bundle("new"), None)
                .await
        })
    };

    // Give the re-add every chance to land its credential BEFORE the purge
    // fires. Where the purge is serialized against registration the re-add is
    // parked here and this simply expires; where it is not, the new credential
    // lands and the outgoing purge then destroys it.
    let landed_before_delete = tokio::time::timeout(Duration::from_secs(1), async {
        while bundle_refresh(store.lock().credentials().unwrap()).as_deref() != Some("new") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok();

    delete_gate.notify_one();
    removal.await.unwrap().unwrap();
    readd.await.unwrap().unwrap();

    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("new"),
        "the outgoing removal's purge deleted the credential the re-added \
         identity had already persisted (re-add landed before the delete: \
         {landed_before_delete})"
    );
    // Whichever way the two serialized, the re-add's credential is the one that
    // survives; record which order actually ran so a green result cannot hide
    // the registration simply never having been scheduled.
    assert!(
        set.credentials(&ConnectionId("c2".into())).is_some(),
        "the re-added connection must be registered with its credentials \
         (landed before delete: {landed_before_delete})"
    );
}

/// The orphan-cleanup paths delete the same stable-id-keyed secret as
/// `remove_inner`, so they need the same serialization.
///
/// This drives the interactive-commit orphan delete: a sign-in whose persist
/// lands after its connection was removed writes a durable head, then deletes it
/// as an orphan. That delete is awaited, so a registration resolving to the same
/// stable identity can land between the shared-identity check and the delete —
/// and lose the credential it just persisted. Guarding only `remove_inner`
/// leaves this reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_orphan_delete_does_not_destroy_a_re_added_identitys_credential() {
    let stable = ConnectionId("shared-identity".into());
    let store = Arc::new(Mutex::new(MockStore::new(None)));

    let mut d1 = MockDriver::new();
    d1.stable = Some(stable.clone());
    d1.store = store.clone();
    d1.push_validate(Ok(MockValidated::AwaitingInteractive {
        reason: AuthReason::NeverAuthenticated,
    }));
    d1.interactive.lock().replace(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("orphan")),
    })]);
    let persist_gate = Arc::new(tokio::sync::Notify::new());
    *d1.persist_gate.lock() = Some(persist_gate.clone());
    let driver1 = Arc::new(d1);

    let set = set();
    let id1 = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver1.clone(), SecretBundle::default(), None)
        .await
        .unwrap();
    let stream = set
        .authenticate(&id1, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let drain = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    while driver1.persist_calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Purging removal while the sign-in's persist is parked. Its own purge runs
    // (and finds nothing) before the gate below is armed, so only the interactive
    // orphan delete parks.
    set.remove_connection(&id1).await.unwrap();

    let delete_gate = Arc::new(tokio::sync::Notify::new());
    *driver1.delete_gate.lock() = Some(delete_gate.clone());
    // The parked persist now writes its orphan and moves to delete it.
    persist_gate.notify_one();
    while !driver1.delete_is_parked() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // A registration resolving to the SAME stable identity, under a different
    // connection id, lands while that orphan delete is in flight.
    let mut d2 = MockDriver::new();
    d2.stable = Some(stable.clone());
    d2.store = store.clone();
    let readd = {
        let set = set.clone();
        tokio::spawn(async move {
            set.add_connection(conn("c2"), Arc::new(d2), named_bundle("new"), None)
                .await
        })
    };
    let landed_before_delete = tokio::time::timeout(Duration::from_secs(1), async {
        while store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref()
            != Some("new")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok();

    delete_gate.notify_one();
    let _ = drain.await.unwrap();
    readd.await.unwrap().unwrap();

    assert_eq!(
        store
            .lock()
            .credentials()
            .and_then(bundle_refresh)
            .as_deref(),
        Some("new"),
        "the interactive orphan delete destroyed the re-added identity's \
         credential (re-add landed before the delete: {landed_before_delete})"
    );
}

/// Every durable-credential delete must go through
/// [`ConnectionSet::purge_durable_credential`], which holds the stable
/// identity's lock across the orphan check and the delete.
///
/// This is a source guard rather than a type gate because `entry.driver` is
/// reachable throughout the module and the verbs are plain trait methods, so
/// nothing in the type system stops a bare call. The invariant recurred at six
/// sites over three review rounds — each fix addressed the sites named rather
/// than the shape — so it is enforced mechanically here: a new bare call fails
/// this test with instructions instead of shipping as the seventh instance.
#[test]
fn every_durable_credential_delete_goes_through_the_chokepoint() {
    const SENTINEL: &str = "// purge-chokepoint";
    let source = include_str!("../set.rs");

    let offenders: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            line.contains(".delete_credentials()") || line.contains(".purge_credentials()")
        })
        .filter(|(_, line)| !line.trim_end().ends_with(SENTINEL))
        .map(|(n, line)| format!("  set.rs:{}: {}", n + 1, line.trim()))
        .collect();

    assert!(
        offenders.is_empty(),
        "durable credential deletes must be routed through \
         `ConnectionSet::purge_durable_credential`, which serializes the orphan \
         check and the delete against a registration of the same stable id. \
         A bare call here deletes a live connection's credential when a \
         registration lands in that window.\n\
         Offending call sites:\n{}\n\
         If this really is the chokepoint itself, mark the line `{SENTINEL}`.",
        offenders.join("\n"),
    );

    // The chokepoint itself must still exist, or the check above passes for the
    // wrong reason once every call site is gone.
    let marked = source
        .lines()
        .filter(|line| line.trim_end().ends_with(SENTINEL))
        .count();
    assert_eq!(
        marked, 2,
        "expected exactly the chokepoint's two marked verbs (delete + purge)"
    );
}

/// A completed bounded attempt that retains the credential. The optional gate
/// lets recoveries queue deterministically behind another credential operation.
struct QueuedRetentionLock {
    contended: AtomicBool,
    attempts: AtomicUsize,
    bound: Duration,
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl CrossProcessRefreshLock for QueuedRetentionLock {
    fn with_lock(
        &self,
        _backend_kind: &str,
        _stable: &ConnectionId,
        _freshness: Duration,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<RefreshLockOutcome> {
        if !self.contended.load(Ordering::SeqCst) {
            run()?;
            return Ok(RefreshLockOutcome::Ran);
        }
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if let Some(entered) = self.entered.lock().take() {
            entered.send(()).unwrap();
        }
        if let Some(release) = self.release.lock().take() {
            release
                .recv_timeout(Duration::from_secs(5))
                .expect("release the bounded attempt after queuing recoveries");
        }
        std::thread::sleep(self.bound);
        Ok(RefreshLockOutcome::Contended)
    }
}

#[derive(Clone, Copy)]
enum QueuedRecoveryLeader {
    Recovery,
    Background,
    FreshUpdate,
}

async fn assert_queued_recoveries_share_retained_attempt(
    leader: QueuedRecoveryLeader,
    invalid_access: Option<bool>,
) {
    let lock = Arc::new(QueuedRetentionLock {
        contended: AtomicBool::new(false),
        attempts: AtomicUsize::new(0),
        bound: Duration::from_millis(100),
        entered: Mutex::new(None),
        release: Mutex::new(None),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("queued-retention".into()));
    d.rotate_refresh.store(true, Ordering::SeqCst);
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig {
            min_refresh_delay: Duration::from_secs(1),
            ..ConnectionSetConfig::default()
        },
        lock.clone(),
    ));
    let id = ConnectionId("queued-retention".into());
    set.add_connection(
        conn("queued-retention"),
        driver.clone(),
        named_bundle("r0"),
        None,
    )
    .await
    .unwrap();
    let entry = set.entry(&id).unwrap();
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }
    if let Some(missing) = invalid_access {
        let expired = SystemTime::now() - Duration::from_secs(1);
        let mut state = entry.state.lock();
        state.credentials.update(&*entry.driver, |credentials| {
            if let Some(SecretValue::OAuthToken {
                token, expires_at, ..
            }) = credentials.fields.get_mut("oauth")
            {
                *expires_at = Some(expired);
                if missing {
                    token.0.clear();
                }
            } else {
                panic!("the retained credential must be an OAuth token");
            }
        });
        if let ConnectionAuthState::Authenticated { expires_at, .. } =
            &mut state.connection.auth_state
        {
            *expires_at = Some(expired);
        }
    }
    let before = {
        let state = entry.state.lock();
        (
            state.credentials.clone(),
            state.connection.auth_state.clone(),
            state.cred_gen,
            state.stored,
            state.history.len(),
            state.attempts,
        )
    };
    let refresh_gen = set.refresh_gen(&id);
    let retained_gen = entry.retained_refresh_gen.load(Ordering::SeqCst);
    let loads = driver.loads();
    let obtains = driver.validates();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let activates = driver.activate_calls.load(Ordering::SeqCst);
    let stored = driver.store.lock().pair.clone();
    let live = driver.live.snapshot();
    lock.contended.store(true, Ordering::SeqCst);

    let single_flight = set.bringup_lock_for(&id);
    let mut queue_guard = None;
    let mut release_leader = None;
    let mut fresh_update = None;
    if !matches!(leader, QueuedRecoveryLeader::Recovery) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *lock.entered.lock() = Some(entered_tx);
        *lock.release.lock() = Some(release_rx);
        release_leader = Some(release_tx);
        if matches!(leader, QueuedRecoveryLeader::FreshUpdate) {
            let updating_set = set.clone();
            let updating_id = id.clone();
            fresh_update = Some(tokio::spawn(async move {
                updating_set
                    .update_credentials(&updating_id, named_bundle("replacement"), None)
                    .await
            }));
        } else {
            set.spawn_refresh(&entry, Some(SystemTime::now()));
        }
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("the leading credential operation starts")
            .unwrap();
    } else {
        queue_guard = Some(single_flight.lock().await);
    }

    let mut recoveries = Vec::new();
    let mut operation_calls = Vec::new();
    for _ in 0..5 {
        let recovering_set = set.clone();
        let recovering_id = id.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        operation_calls.push(calls.clone());
        let mut recovery = Box::pin(async move {
            recovering_set
                .with_recovery(&recovering_id, || {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if attempt == 0 {
                            Err(cred_error(ErrorCode::AuthExpired))
                        } else {
                            Ok(())
                        }
                    }
                })
                .await
        });
        // Poll through the first failed operation and into the held mutex so
        // every waiter captures its generation before the winner completes.
        assert!(futures::poll!(recovery.as_mut()).is_pending());
        recoveries.push(tokio::spawn(recovery));
    }
    let started = Instant::now();
    drop(queue_guard);
    if let Some(release) = release_leader {
        release.send(()).unwrap();
    }
    for result in tokio::time::timeout(
        Duration::from_secs(5),
        futures::future::join_all(recoveries),
    )
    .await
    .expect("queued operations share one bounded acquisition")
    {
        let error = result
            .unwrap()
            .expect_err("a rejected credential must not be retried without replacement");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.message().contains("refresh-lock contention"));
    }
    if let Some(update) = fresh_update {
        let error = update.await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
    }
    entry.cancel.cancel();

    let recovery_attempts = if invalid_access.is_some() {
        REFRESH_LOCK_ATTEMPTS
    } else {
        1
    };
    let acquisition_attempts =
        recovery_attempts + usize::from(matches!(leader, QueuedRecoveryLeader::FreshUpdate));
    assert!(started.elapsed() >= lock.bound * acquisition_attempts as u32);
    assert_eq!(lock.attempts.load(Ordering::SeqCst), acquisition_attempts);
    for calls in operation_calls {
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    assert_eq!(
        entry.retained_refresh_gen.load(Ordering::SeqCst),
        retained_gen + 1
    );
    assert_eq!(set.refresh_gen(&id), refresh_gen);
    assert_eq!(driver.loads(), loads);
    assert_eq!(driver.validates(), obtains);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    assert_eq!(driver.activate_calls.load(Ordering::SeqCst), activates);
    assert_eq!(driver.store.lock().pair, stored);
    assert_eq!(driver.live.snapshot(), live);
    let state = entry.state.lock();
    assert_eq!(state.credentials, before.0);
    assert_eq!(state.connection.auth_state, before.1);
    assert_eq!(state.cred_gen, before.2);
    assert_eq!(state.stored, before.3);
    assert_eq!(state.history.len(), before.4);
    assert_eq!(state.attempts, before.5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_recoveries_share_one_retained_lock_attempt() {
    assert_queued_recoveries_share_retained_attempt(QueuedRecoveryLeader::Recovery, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_recoveries_share_a_retained_background_lock_attempt() {
    assert_queued_recoveries_share_retained_attempt(QueuedRecoveryLeader::Background, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_expired_recoveries_share_the_contention_budget_without_retrying_operations() {
    for missing in [false, true] {
        assert_queued_recoveries_share_retained_attempt(
            QueuedRecoveryLeader::Recovery,
            Some(missing),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_expired_recoveries_share_the_background_contention_budget() {
    for missing in [false, true] {
        assert_queued_recoveries_share_retained_attempt(
            QueuedRecoveryLeader::Background,
            Some(missing),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_update_contention_preserves_the_queued_recovery_acquisition_budget() {
    for invalid_access in [None, Some(false), Some(true)] {
        assert_queued_recoveries_share_retained_attempt(
            QueuedRecoveryLeader::FreshUpdate,
            invalid_access,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_parked_bring_ups_share_contention_without_reporting_authenticated() {
    let lock = Arc::new(QueuedRetentionLock {
        contended: AtomicBool::new(true),
        attempts: AtomicUsize::new(0),
        bound: Duration::from_millis(10),
        entered: Mutex::new(None),
        release: Mutex::new(None),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("queued-parked-bring-up".into()));
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("queued-parked-bring-up".into());
    set.add_connection(
        conn("queued-parked-bring-up"),
        driver.clone(),
        named_bundle("r0"),
        None,
    )
    .await
    .unwrap();
    let entry = set.entry(&id).unwrap();
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }
    let before = {
        let state = entry.state.lock();
        assert!(matches!(
            state.connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert!(retained_access_is_valid(&state));
        (
            state.credentials.clone(),
            state.connection.auth_state.clone(),
            state.cred_gen,
            state.history.len(),
            state.attempts,
        )
    };
    let retained_gen = entry.retained_refresh_gen.load(Ordering::SeqCst);
    let lock_attempts = lock.attempts.load(Ordering::SeqCst);
    let single_flight = set.bringup_lock_for(&id);
    let queue_guard = single_flight.lock().await;
    let mut bring_ups = Vec::new();
    for _ in 0..5 {
        let queued_set = set.clone();
        let queued_id = id.clone();
        let mut bring_up =
            Box::pin(async move { queued_set.bring_up(&queued_id, true, None).await });
        assert!(futures::poll!(bring_up.as_mut()).is_pending());
        bring_ups.push(tokio::spawn(bring_up));
    }
    drop(queue_guard);
    for result in tokio::time::timeout(Duration::from_secs(5), futures::future::join_all(bring_ups))
        .await
        .expect("queued bring-ups share one bounded acquisition")
    {
        let error = result.unwrap().expect_err("the connection remains parked");
        assert_eq!(error.code(), ErrorCode::Transient);
    }
    assert_eq!(lock.attempts.load(Ordering::SeqCst), lock_attempts + 1);
    assert_eq!(
        entry.retained_refresh_gen.load(Ordering::SeqCst),
        retained_gen + 1
    );
    assert_eq!(driver.validates(), 0);
    assert_eq!(driver.loads(), 0);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), 0);
    assert_eq!(driver.activates(), 0);
    let state = entry.state.lock();
    assert_eq!(state.credentials, before.0);
    assert_eq!(state.connection.auth_state, before.1);
    assert_eq!(state.cred_gen, before.2);
    assert_eq!(state.history.len(), before.3);
    assert_eq!(state.attempts, before.4);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freshness_skip_counts_toward_the_expired_credential_acquisition_budget() {
    struct SkipThenContend {
        active: AtomicBool,
        attempts: AtomicUsize,
    }
    impl CrossProcessRefreshLock for SkipThenContend {
        fn with_lock(
            &self,
            _backend_kind: &str,
            _stable: &ConnectionId,
            freshness: Duration,
            run: &mut dyn FnMut() -> Result<()>,
        ) -> Result<RefreshLockOutcome> {
            if !self.active.load(Ordering::SeqCst) {
                run()?;
                return Ok(RefreshLockOutcome::Ran);
            }
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                assert!(!freshness.is_zero());
                Ok(RefreshLockOutcome::Skipped)
            } else {
                assert!(freshness.is_zero());
                Ok(RefreshLockOutcome::Contended)
            }
        }
    }
    let lock = Arc::new(SkipThenContend {
        active: AtomicBool::new(false),
        attempts: AtomicUsize::new(0),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("budget".into()));
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("budget".into());
    set.add_connection(conn("budget"), driver.clone(), named_bundle("r0"), None)
        .await
        .unwrap();
    let entry = set.entry(&id).unwrap();
    if let ConnectionAuthState::Authenticated { expires_at, .. } =
        &mut entry.state.lock().connection.auth_state
    {
        *expires_at = Some(SystemTime::now() - Duration::from_secs(1));
    }
    let loads = driver.loads();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    lock.active.store(true, Ordering::SeqCst);
    let operations = AtomicUsize::new(0);
    let result: Result<()> = set
        .with_recovery(&id, || {
            operations.fetch_add(1, Ordering::SeqCst);
            async { Err(cred_error(ErrorCode::AuthExpired)) }
        })
        .await;
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(error.message().contains("refresh-lock contention"));
    assert_eq!(lock.attempts.load(Ordering::SeqCst), REFRESH_LOCK_ATTEMPTS);
    assert_eq!(operations.load(Ordering::SeqCst), 1);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(driver.loads(), loads);
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_persist_completion_preserves_a_newer_contended_interactive_sign_in() {
    for (candidate, peer_changed) in [
        ("initial", false),
        ("older-successor", false),
        ("older-successor", true),
    ] {
        let (set, entry, _) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let expected = expectation(&entry.state.lock().stored);
        let old_identity_gen = driver.identity_gen();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let old_candidate = named_bundle(candidate);
        let gate = Arc::new(tokio::sync::Notify::new());
        *driver.persist_gate.lock() = Some(gate.clone());
        let mut old_persist = Box::pin(set.persist_with_debt_policy(
            &entry,
            &old_candidate,
            expected,
            old_identity_gen,
        ));
        assert!(futures::poll!(old_persist.as_mut()).is_pending());
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);

        if peer_changed {
            driver.peer_replace(named_bundle("peer"));
        }
        let signed_in = named_bundle("new-interactive");
        *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("interactive-contention")),
            credentials: Some(signed_in.clone()),
        })]);
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap();
        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            events.last(),
            Some(AuthEvent::Succeeded {
                connection,
                credentials: None,
            }) if matches!(connection.auth_state, ConnectionAuthState::Authenticated { .. })
        ));
        if let Some(task) = entry.refresh_task.lock().take() {
            task.abort();
        }
        let committed = {
            let state = entry.state.lock();
            assert_eq!(state.credentials, signed_in);
            assert!(state.pending_sign_in);
            assert!(state.pending_interactive_sign_in.is_some());
            assert!(state.persist_debt);
            (
                state.connection.auth_state.clone(),
                state.cred_gen,
                state.stored,
                state.sign_in_generation,
            )
        };
        let new_identity_gen = driver.identity_gen();
        assert!(new_identity_gen > old_identity_gen);

        // The delayed driver result exercises the set-side completion fence
        // for unchanged, written, and conflicting durable outcomes.
        gate.notify_one();
        let old_result = tokio::time::timeout(Duration::from_secs(5), old_persist)
            .await
            .expect("the older persistence completion returns");
        assert!(old_result.outcome.is_none());
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
        assert_eq!(driver.installed(), Some(signed_in.clone()));
        assert_eq!(driver.identity_gen(), new_identity_gen);
        let state = entry.state.lock();
        assert_eq!(state.credentials, signed_in);
        assert_eq!(state.connection.auth_state, committed.0);
        assert_eq!(state.cred_gen, committed.1);
        assert_eq!(state.stored, committed.2);
        assert_eq!(state.sign_in_generation, committed.3);
        assert!(state.pending_sign_in);
        assert!(state.pending_interactive_sign_in.is_some());
        assert!(state.persist_debt);
        entry.cancel.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_commit_publishes_predecessor_before_a_refresh_sees_its_rotation() {
    let (set, entry, lock) = interactive_contention_setup(false).await;
    let driver = &entry.driver;
    let prior_cred_gen = entry.state.lock().cred_gen;
    let loads = driver.loads();
    let persists = driver.persist_calls.load(Ordering::SeqCst);
    let marker = entry.state.lock().sign_in_generation.unwrap();
    driver.peer_replace(marked_bundle("peer-rotation", marker));
    let peer_generation = driver.store_generation().unwrap();
    let signed_in = named_bundle("interactive");
    driver.install_new_identity(&signed_in);

    let commit = set
        .commit_interactive_credentials(&entry, signed_in.clone(), None, None, &detached_cell())
        .expect("the published interactive identity commits");
    {
        let state = entry.state.lock();
        assert_eq!(state.credentials, signed_in);
        assert_eq!(state.cred_gen, prior_cred_gen + 1);
        assert_eq!(state.cred_gen, commit.cred_gen);
        assert!(state.pending_sign_in);
        assert!(state.pending_interactive_sign_in.is_some());
        assert!(state.persist_debt);
    }

    // A refresh can run as soon as the credential commit is visible, before
    // the interactive transition performs its remaining work.
    lock.contended.store(false, Ordering::SeqCst);
    driver.push_refresh(Ok(Refreshed {
        credentials: signed_in.clone(),
        expires_at: None,
    }));
    let outcome = set
        .coalesced_refresh(
            &entry,
            &signed_in,
            commit.cred_gen,
            commit.identity_gen,
            RefreshIntent::Required,
        )
        .await;
    assert!(matches!(outcome, WakeOutcome::Refreshed(_, true)));
    assert_eq!(
        driver.loads(),
        loads + 2,
        "the published predecessor authorizes a generation-checked replacement"
    );
    assert_eq!(refresh_input_tokens(driver), vec!["interactive"]);
    assert_eq!(
        driver.last_expect(),
        Some(Expect::Generation(peer_generation))
    );
    assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists + 1);
    assert_stored_sign_in(driver, &signed_in);
    assert_eq!(driver.installed(), Some(signed_in.clone()));
    let state = entry.state.lock();
    assert_eq!(state.credentials, signed_in);
    assert!(!state.pending_sign_in);
    assert!(state.pending_interactive_sign_in.is_none());
    assert!(!state.persist_debt);
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_commit_preserves_access_only_debt_and_coordination_intent() {
    for (refresh, persistable) in [
        (None, false),
        (Some(""), false),
        (Some("interactive"), true),
    ] {
        for lock in [None, Some(StoreLock::Held)] {
            for prior_debt in [false, true] {
                let (set, entry, _) = interactive_contention_setup(false).await;
                let mut signed_in = named_bundle("interactive");
                if let Some(SecretValue::OAuthToken { refresh: token, .. }) =
                    signed_in.fields.get_mut("oauth")
                {
                    *token = refresh.map(|value| SecretBytes(value.as_bytes().to_vec()));
                }
                let (predecessor, sign_in_generation) = {
                    let mut state = entry.state.lock();
                    state.persist_debt = prior_debt;
                    (state.stored, state.sign_in_generation)
                };
                entry.driver.install_new_identity(&signed_in);
                let commit = set
                    .commit_interactive_credentials(
                        &entry,
                        signed_in.clone(),
                        None,
                        lock,
                        &detached_cell(),
                    )
                    .expect("the published interactive identity commits");
                let state = entry.state.lock();
                assert_eq!(state.credentials, signed_in);
                assert_eq!(state.cred_gen, commit.cred_gen);
                assert_eq!(state.pending_sign_in, persistable);
                assert_eq!(state.pending_interactive_sign_in.is_some(), persistable);
                if let Some(pending) = state.pending_interactive_sign_in {
                    assert_eq!(pending.stored, predecessor);
                    assert_eq!(pending.sign_in_generation, sign_in_generation);
                }
                assert_eq!(
                    state.pending_access_only_cleanup.is_some(),
                    !persistable && lock.is_none()
                );
                if let Some(cleanup) = state.pending_access_only_cleanup {
                    assert!(cleanup.committed == commit);
                    assert_eq!(cleanup.predecessor, predecessor);
                    assert_eq!(cleanup.sign_in_generation, sign_in_generation);
                }
                assert_eq!(
                    state.persist_debt,
                    prior_debt || (lock.is_none() && persistable)
                );
                entry.cancel.cancel();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_recovery_retries_when_an_interactive_commit_replaces_the_rejected_token() {
    let lock = Arc::new(QueuedRetentionLock {
        contended: AtomicBool::new(false),
        attempts: AtomicUsize::new(0),
        bound: Duration::ZERO,
        entered: Mutex::new(None),
        release: Mutex::new(None),
    });
    let mut d = MockDriver::new();
    d.stable = Some(ConnectionId("contended-replacement".into()));
    let driver = Arc::new(d);
    let set = Arc::new(ConnectionSet::new_with_refresh_lock(
        ConnectionSetConfig::default(),
        lock.clone(),
    ));
    let id = ConnectionId("contended-replacement".into());
    set.add_connection(
        conn("contended-replacement"),
        driver.clone(),
        background_pair("initial"),
        None,
    )
    .await
    .unwrap();
    let entry = set.entry(&id).unwrap();
    if let Some(task) = entry.refresh_task.lock().take() {
        task.abort();
    }
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    *lock.entered.lock() = Some(entered_tx);
    *lock.release.lock() = Some(release_rx);
    lock.contended.store(true, Ordering::SeqCst);
    let operation_calls = Arc::new(AtomicUsize::new(0));
    let recovery = {
        let set = set.clone();
        let id = id.clone();
        let calls = operation_calls.clone();
        tokio::spawn(async move {
            set.with_recovery(&id, || {
                let attempt = calls.fetch_add(1, Ordering::SeqCst);
                let current = set.credentials(&id).unwrap();
                async move {
                    if attempt == 0 {
                        assert_eq!(bundle_refresh(&current).as_deref(), Some("initial"));
                        Err(cred_error(ErrorCode::AuthExpired))
                    } else {
                        assert_eq!(bundle_refresh(&current).as_deref(), Some("interactive"));
                        Ok("ok")
                    }
                }
            })
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("recovery starts its bounded acquisition")
        .unwrap();
    let replacement = background_pair("interactive");
    driver.install_new_identity(&replacement);
    set.commit_interactive_credentials(
        &entry,
        replacement.clone(),
        oauth_expiry(&replacement),
        None,
        &detached_cell(),
    )
    .expect("the newer interactive credential commits during acquisition");
    release_tx.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), recovery)
        .await
        .expect("recovery observes the newer credential")
        .unwrap()
        .unwrap();
    assert_eq!(result, "ok");
    assert_eq!(operation_calls.load(Ordering::SeqCst), 2);
    assert_eq!(lock.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(driver.refreshes(), 0);
    assert_eq!(set.credentials(&id), Some(replacement));
    entry.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_conflict_blocks_requests_until_the_peer_is_adopted() {
    for refresh_only in [false, true] {
        let (set, entry, lock) = interactive_contention_setup(false).await;
        let driver = &entry.driver;
        let id = entry.state.lock().connection.id.clone();
        let before_generation = entry.state.lock().cred_gen;
        let hooks = driver.on_authenticateds();
        let persists = driver.persist_calls.load(Ordering::SeqCst);
        let mut peer = marked_bundle("peer", 10);
        if refresh_only
            && let Some(SecretValue::OAuthToken { token, .. }) = peer.fields.get_mut("oauth")
        {
            token.0.clear();
        }
        driver.peer_replace(peer.clone());
        let durable = driver.store.lock().stored().unwrap();
        *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("interactive-contention")),
            credentials: Some(named_bundle("losing-interactive")),
        })]);
        lock.contended.store(false, Ordering::SeqCst);
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Browser, None)
            .await
            .unwrap();
        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(events.last(), Some(AuthEvent::Failed { error })
            if error.code() == ErrorCode::AuthCancelled));
        assert!(!lock.held.load(Ordering::SeqCst));
        assert_eq!(driver.on_authenticateds(), hooks);
        assert_eq!(driver.persist_calls.load(Ordering::SeqCst), persists);
        assert_eq!(driver.store.lock().credentials(), Some(&peer));
        assert_eq!(driver.store_generation(), Some(durable.generation));
        assert_eq!(driver.deletes(), 0);
        assert_eq!(set.credentials(&id), None);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));
        assert!(entry.state.lock().interactive_superseded);
        assert!(
            entry
                .refresh_task
                .lock()
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        );
        entry.refresh_task.lock().take().unwrap().abort();

        let operations = AtomicUsize::new(0);
        let error = set
            .with_recovery(&id, || async {
                operations.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthCancelled);
        let error = set
            .with_promotion_if(&id, || true, async {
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
        set.note_backend_accepted(&entry);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));

        // A completion captured after publication but before the conflict
        // cannot reopen dispatch for the losing identity.
        let identity_gen = driver.identity_gen();
        set.record_refreshed(
            &entry,
            Refreshed {
                credentials: named_bundle("stale-local-grant"),
                expires_at: None,
            },
            before_generation + 1,
            identity_gen,
            true,
        )
        .await;
        assert!(entry.state.lock().interactive_superseded);
        assert_eq!(driver.on_authenticateds(), hooks);
        let generation = entry.state.lock().cred_gen;
        assert!(
            set.set_authenticated_keep_creds(
                &entry,
                None,
                generation,
                identity_gen,
                &detached_cell()
            )
            .is_none()
        );

        // Read failures retain the block; no request can promote it from
        // evidence collected using the superseded bearer.
        driver.load_error.store(true, Ordering::SeqCst);
        let outcome = set
            .coalesced_refresh(
                &entry,
                &named_bundle("losing-interactive"),
                generation,
                identity_gen,
                RefreshIntent::Observe,
            )
            .await;
        assert!(matches!(
            outcome,
            WakeOutcome::KeepServing(KeepReason::ReadFailed(_))
        ));
        assert!(entry.state.lock().interactive_superseded);
        driver.load_error.store(false, Ordering::SeqCst);
        let winner = if refresh_only {
            // This driver shape installs the same successor it returns, as
            // session drivers do before record_refreshed commits set state.
            driver.rotate_refresh.store(true, Ordering::SeqCst);
            driver.refresh_commits_live.store(true, Ordering::SeqCst);
            named_bundle("peer+")
        } else {
            peer.clone()
        };
        set.record_adopted(&entry, durable, generation, identity_gen)
            .await;
        assert!(!entry.state.lock().interactive_superseded);
        assert_eq!(set.credentials(&id), Some(winner.clone()));
        assert_eq!(driver.installed(), Some(winner.clone()));
        let durable_winner = if refresh_only {
            marked_bundle("peer+", 10)
        } else {
            winner.clone()
        };
        assert_eq!(driver.store.lock().credentials(), Some(&durable_winner));
        assert_eq!(driver.on_authenticateds(), hooks + 1);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        set.ensure_credential_dispatch_allowed(&id).unwrap();
        set.with_recovery(&id, || async {
            operations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(operations.load(Ordering::SeqCst), 1);
        assert_eq!(driver.deletes(), 0);
        entry.cancel.cancel();
    }
}

// ---------------------------------------------------------------------
// Access-token reports and `current_access_token`
// ---------------------------------------------------------------------

/// A bundle whose ACCESS token is `access`, so each rotation is a new token.
fn token_bundle(access: &str, expires_at: Option<SystemTime>) -> SecretBundle {
    let mut b = SecretBundle::default();
    b.fields.insert(
        "oauth".into(),
        SecretValue::OAuthToken {
            token: SecretBytes(access.as_bytes().to_vec()),
            refresh: Some(SecretBytes(format!("refresh-{access}").into_bytes())),
            expires_at,
        },
    );
    b
}

/// A set bound to a target unique to the calling test, so the process-wide
/// report log can be filtered per test.
fn token_set(target: &str) -> Arc<ConnectionSet<MockDriver>> {
    let set = set();
    set.bind_token_target(target);
    set
}

fn token_changes(target: &str, id: &str) -> Vec<(u64, crate::TokenChangeReason)> {
    crate::token_events::test_log::changes(target, id)
}

use crate::TokenChangeReason::{Revoked, Rotated};

#[tokio::test]
async fn retiring_a_single_use_id_reports_revocation_and_releases_its_generation() {
    let target = "single-use-token-generation";
    let set = token_set(target);
    for seq in 0..3 {
        let connection = conn(&format!("ephemeral-{seq}"));
        let id = connection.id.clone();
        set.add_fresh_connection_deferred(
            connection,
            Arc::new(MockDriver::new()),
            token_bundle("issued", None),
            None,
        )
        .await
        .unwrap();
        set.announce_connection(&id);
        assert_eq!(crate::token_events::generation(target, &id.0), 1);
        set.unregister_connection_now(&id).unwrap();
        assert_eq!(token_changes(target, &id.0), [(1, Rotated), (2, Revoked)]);
        assert_eq!(crate::token_events::generation(target, &id.0), 0);
    }
}

#[tokio::test]
async fn sign_in_refresh_and_removal_report_token_changes() {
    let target = "token-sign-in-refresh-removal";
    let set = token_set(target);
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), token_bundle("a1", None), None)
        .await
        .unwrap();
    assert_eq!(token_changes(target, "c1"), vec![(1, Rotated)]);

    let token = set.current_access_token(&id).await.unwrap();
    assert_eq!(token.access_token.as_bytes(), b"a1");
    assert_eq!(token.generation, 1);

    // A data-path recovery refresh that mints a new access token.
    driver.push_refresh(Ok(Refreshed {
        credentials: token_bundle("a2", None),
        expires_at: None,
    }));
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    set.with_recovery(&id, || {
        let a = a.clone();
        async move {
            if a.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(cred_error(ErrorCode::AuthExpired))
            } else {
                Ok(())
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Rotated)]
    );
    let token = set.current_access_token(&id).await.unwrap();
    assert_eq!(token.access_token.as_bytes(), b"a2");
    assert_eq!(token.generation, 2);

    set.remove_connection(&id).await.unwrap();
    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Rotated), (3, Revoked)]
    );
    assert_eq!(
        set.current_access_token(&id).await.unwrap_err().code(),
        ErrorCode::NotFound
    );

    // A re-add of the same key continues the generation.
    set.add_connection(
        conn("c1"),
        Arc::new(MockDriver::new()),
        token_bundle("a3", None),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        token_changes(target, "c1").last(),
        Some(&(4, Rotated)),
        "a re-added key continues its generation"
    );
}

#[tokio::test]
async fn credential_update_and_re_sign_in_rotate_and_sign_out_revokes() {
    let target = "token-update-sign-in-sign-out";
    let set = token_set(target);
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), token_bundle("a1", None), None)
        .await
        .unwrap();

    set.update_credentials(&id, token_bundle("b1", None), None)
        .await
        .unwrap();
    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Rotated)]
    );

    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(token_bundle("c1-sign-in", None)),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Rotated), (3, Rotated)]
    );
    assert_eq!(
        set.current_access_token(&id)
            .await
            .unwrap()
            .access_token
            .as_bytes(),
        b"c1-sign-in"
    );

    // Sign-out drops the local session.
    set.unregister_connection(&id).await.unwrap();
    assert_eq!(token_changes(target, "c1").last(), Some(&(4, Revoked)));
}

/// A credential the driver cannot renew is served by `current_access_token`
/// whether its own expiry is near or past: the read reports no expiry, starts
/// no refresh and leaves the connection's state as it was.
#[tokio::test]
async fn unrenewable_token_near_or_past_expiry_is_served_without_a_refresh() {
    for (case, expires_at) in [
        ("near", SystemTime::now() + Duration::from_secs(5)),
        ("past", SystemTime::now() - Duration::from_secs(1)),
    ] {
        let target = format!("token-unrenewable-{case}");
        let set = token_set(&target);
        let driver = Arc::new(MockDriver::new());
        driver.renews.store(false, Ordering::SeqCst);
        let id = ConnectionId(format!("unrenewable-{case}"));
        let mut access_only = token_bundle("host-access", Some(expires_at));
        if let Some(SecretValue::OAuthToken { refresh, .. }) = access_only.fields.get_mut("oauth") {
            *refresh = None;
        }
        driver.push_validate(Ok(MockValidated::Authenticated {
            credentials: None,
            expires_at: Some(expires_at),
        }));
        set.add_connection(conn(&id.0), driver.clone(), access_only, None)
            .await
            .unwrap();
        let before = set.auth_state(&id).unwrap();
        assert!(
            matches!(
                before,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ),
            "{case}: {before:?}"
        );

        let token = set
            .current_access_token(&id)
            .await
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        assert_eq!(token.access_token.as_bytes(), b"host-access", "{case}");
        assert_eq!(token.expires_at, None, "{case}");
        assert_eq!(set.auth_state(&id).unwrap(), before, "{case}");
        assert_eq!(driver.refreshes(), 0, "{case}");
    }
}

#[tokio::test]
async fn a_rejected_refresh_parks_and_revokes() {
    let target = "token-rejected-refresh";
    let set = token_set(target);
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), token_bundle("a1", None), None)
        .await
        .unwrap();
    driver.push_refresh(Err(cred_error(ErrorCode::AuthExpired)));
    let result: Result<()> = set
        .with_recovery(&id, || async { Err(cred_error(ErrorCode::AuthExpired)) })
        .await;
    assert!(result.is_err());
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth { .. }
    ));
    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Revoked)]
    );
    assert_eq!(
        set.current_access_token(&id).await.unwrap_err().code(),
        ErrorCode::AuthRequired
    );
}

#[tokio::test]
async fn current_access_token_refreshes_inside_the_skew() {
    let target = "token-skew-refresh";
    let set = token_set(target);
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    let soon = SystemTime::now() + Duration::from_secs(5);
    set.add_connection(
        conn("c1"),
        driver.clone(),
        token_bundle("a1", Some(soon)),
        None,
    )
    .await
    .unwrap();
    let later = SystemTime::now() + Duration::from_secs(3600);
    driver.push_refresh(Ok(Refreshed {
        credentials: token_bundle("a2", Some(later)),
        expires_at: Some(later),
    }));
    let token = set.current_access_token(&id).await.unwrap();
    assert_eq!(token.access_token.as_bytes(), b"a2");
    assert_eq!(token.expires_at, Some(later));
    assert_eq!(token.generation, 2);
    assert_eq!(driver.refreshes(), 1);
}

#[tokio::test]
async fn current_access_token_reports_unsupported_and_unknown_connections() {
    let target = "token-unsupported";
    let set = token_set(target);
    // A static key is not an access token.
    let mut static_key = SecretBundle::default();
    static_key.fields.insert(
        "oauth".into(),
        SecretValue::Bytes(SecretBytes(b"static".to_vec())),
    );
    set.add_connection(
        conn("static"),
        Arc::new(MockDriver::new()),
        static_key,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        set.current_access_token(&ConnectionId("static".into()))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::Unsupported
    );
    assert!(token_changes(target, "static").is_empty());

    let anonymous = Arc::new(MockDriver::new());
    anonymous.push_validate(Ok(MockValidated::Anonymous));
    set.add_connection(conn("anon"), anonymous, SecretBundle::default(), None)
        .await
        .unwrap();
    assert_eq!(
        set.current_access_token(&ConnectionId("anon".into()))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::Unsupported
    );
    assert_eq!(
        set.current_access_token(&ConnectionId("missing".into()))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn an_unbound_set_reports_nothing_and_answers_unsupported() {
    let set = set();
    let id = ConnectionId("unbound-token-conn".into());
    set.add_connection(
        conn("unbound-token-conn"),
        Arc::new(MockDriver::new()),
        token_bundle("a1", None),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        set.current_access_token(&id).await.unwrap_err().code(),
        ErrorCode::Unsupported
    );
}

/// A subscriber that re-adds a connection id as soon as its removal commits
/// must see the incumbent's revocation reported before the successor's
/// token, and the successor's token must stay live after the removal's tail
/// runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_retires_the_incumbents_token_before_a_re_add_can_report() {
    let target = "token-removal-re-add";
    let set = token_set(target);
    let id = ConnectionId("c1".into());
    set.add_connection(
        conn("c1"),
        Arc::new(MockDriver::new()),
        token_bundle("old", None),
        None,
    )
    .await
    .unwrap();

    let (reached_tx, reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let resume_rx = Mutex::new(resume_rx);
    set.set_remove_seam(Arc::new(move || {
        reached_tx.send(()).expect("the test awaits the seam");
        let _ = resume_rx.lock().recv_timeout(Duration::from_secs(5));
    }));
    let removal = {
        let set = set.clone();
        let id = id.clone();
        tokio::spawn(async move { set.unregister_connection(&id).await })
    };
    reached_rx.recv().expect("the removal reaches the seam");

    // Re-add the same id while the removal's tail is still to run.
    set.add_connection(
        conn("c1"),
        Arc::new(MockDriver::new()),
        token_bundle("new", None),
        None,
    )
    .await
    .unwrap();
    let _ = resume_tx.send(());
    removal.await.unwrap().unwrap();

    assert_eq!(
        token_changes(target, "c1"),
        vec![(1, Rotated), (2, Revoked), (3, Rotated)]
    );
    let token = set.current_access_token(&id).await.unwrap();
    assert_eq!(token.access_token.as_bytes(), b"new");
    assert_eq!(token.generation, 3);
}

/// A token read never starts a grant or a sign-in: a parked connection whose
/// driver classifies `AuthRequired` as recoverable (a silent grant is
/// available) still answers `AuthRequired`, and no grant runs.
#[tokio::test]
async fn a_parked_connection_answers_auth_required_without_a_grant() {
    let target = "token-parked-silent-grant";
    let set = token_set(target);
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), token_bundle("a1", None), None)
        .await
        .unwrap();
    assert!(matches!(
        set.auth_state(&id).unwrap(),
        ConnectionAuthState::AwaitingAuth { .. }
    ));
    *driver.classify_override.lock() = Some(AuthErrorClass::RecoverableCredential);
    let (validates, refreshes) = (driver.validates(), driver.refreshes());
    assert_eq!(
        set.current_access_token(&id).await.unwrap_err().code(),
        ErrorCode::AuthRequired
    );
    assert_eq!(driver.validates(), validates, "no grant or sign-in");
    assert_eq!(driver.refreshes(), refreshes, "no refresh");
    assert!(token_changes(target, "c1").is_empty());
}

/// The first token report waits for the connection's announcement, so a
/// watcher that lists connections when the report arrives finds it.
#[tokio::test]
async fn the_first_token_report_waits_for_the_announcement() {
    let target = "token-deferred-announce";
    let set = token_set(target);
    let id = ConnectionId("c1".into());
    set.add_connection_deferred(
        conn("c1"),
        Arc::new(MockDriver::new()),
        token_bundle("a1", None),
        None,
    )
    .await
    .unwrap();
    assert!(
        token_changes(target, "c1").is_empty(),
        "an unannounced connection reports nothing"
    );
    set.announce_connection(&id);
    assert_eq!(token_changes(target, "c1"), vec![(1, Rotated)]);
    assert_eq!(set.current_access_token(&id).await.unwrap().generation, 1);
}

/// A token the host supplied itself (a static bearer on a direct endpoint)
/// is a static key: reads answer `Unsupported` and nothing is reported.
#[tokio::test]
async fn a_host_supplied_static_bearer_is_not_shared() {
    let target = "token-static-bearer";
    let set = token_set(target);
    let driver = MockDriver::new();
    driver.shares_token.store(false, Ordering::SeqCst);
    let id = ConnectionId("c1".into());
    set.add_connection(
        conn("c1"),
        Arc::new(driver),
        token_bundle("static", None),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        set.current_access_token(&id).await.unwrap_err().code(),
        ErrorCode::Unsupported
    );
    set.remove_connection(&id).await.unwrap();
    assert!(token_changes(target, "c1").is_empty());
}

// ---- the outward view while a session hook runs ---------------------------

fn is_authenticated(state: &ConnectionAuthState) -> bool {
    matches!(state, ConnectionAuthState::Authenticated { .. })
}

/// Wait until `driver`'s `on_authenticated` hook has been entered `calls`
/// times.
async fn hook_entered(driver: &MockDriver, calls: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while driver.on_authenticated_entered.load(Ordering::SeqCst) < calls {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the session hook was never entered");
}

/// The next change on `updates`, which must arrive.
async fn next_change(updates: &mut ConnectionUpdateStream) -> Connection {
    match tokio::time::timeout(Duration::from_secs(5), updates.next())
        .await
        .expect("no change arrived")
    {
        Some(Ok(ConnectionChange::Updated(connection) | ConnectionChange::Added(connection))) => {
            connection
        }
        other => panic!("expected a connection row, got {other:?}"),
    }
}

/// A parked connection resumed by a credential update shows `Authenticated`
/// only once its session hook has ended. Until then every outward view (the
/// listing, the row, the change stream, an attribute update's answer) keeps
/// the parked state, including the change that reports the addresses the
/// hook installs, so no observer sees an authenticated connection whose
/// roots are not installed yet. Once the hook ends, every view shows it, and
/// the stream says so.
#[tokio::test]
async fn authenticated_shows_only_once_the_session_hook_has_ended() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    assert!(
        matches!(parked, ConnectionAuthState::AwaitingAuth { .. }),
        "premise: the add parks the connection"
    );
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(gate.clone());
    let mut updates = set.subscribe();

    let update = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move { set.update_credentials(&id, oauth_bundle(None), None).await })
    };
    hook_entered(&driver, entered + 1).await;
    assert!(
        is_authenticated(&set.auth_state(&id).unwrap()),
        "premise: the commit is made before the hook runs"
    );
    let listed = set.list_connections().connections;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].auth_state, parked,
        "the listing ran ahead of the hook"
    );
    assert_eq!(set.connection(&id).unwrap().auth_state, parked);

    let root = crate::Url::parse("mock://c1/").unwrap();
    set.set_addresses(&id, vec![root.clone()], Capabilities::empty());
    let installed = next_change(&mut updates).await;
    assert_eq!(installed.current_addresses, vec![root.clone()]);
    assert_eq!(
        installed.auth_state, parked,
        "the roots' change showed the commit before the hook ended"
    );
    let renamed = set
        .update_attributes(&id, Some("renamed".into()), Vec::new())
        .unwrap();
    assert_eq!(renamed.auth_state, parked);
    assert_eq!(next_change(&mut updates).await.auth_state, parked);

    gate.notify_one();
    let state = update.await.unwrap().unwrap();
    assert!(is_authenticated(&state));
    let shown = next_change(&mut updates).await;
    assert!(is_authenticated(&shown.auth_state));
    assert_eq!(shown.current_addresses, vec![root.clone()]);
    let listed = set.list_connections().connections;
    assert!(is_authenticated(&listed[0].auth_state));
    assert_eq!(listed[0].current_addresses, vec![root]);
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
}

/// A session hook that fails parks the connection, and no observer ever
/// sees the `Authenticated` commit it was establishing.
#[tokio::test]
async fn a_failed_session_hook_never_shows_authenticated() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(gate.clone());
    driver.on_authenticated_fails.store(true, Ordering::SeqCst);
    let mut updates = set.subscribe();

    let update = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move { set.update_credentials(&id, oauth_bundle(None), None).await })
    };
    hook_entered(&driver, entered + 1).await;
    assert!(!is_authenticated(
        &set.list_connections().connections[0].auth_state
    ));
    gate.notify_one();
    let _ = update.await.unwrap();
    assert!(!is_authenticated(&set.connection(&id).unwrap().auth_state));
    while let Ok(Some(change)) =
        tokio::time::timeout(Duration::from_millis(50), updates.next()).await
    {
        if let Ok(ConnectionChange::Updated(connection) | ConnectionChange::Added(connection)) =
            change
        {
            assert!(
                !is_authenticated(&connection.auth_state),
                "a failed hook's commit was shown"
            );
        }
    }
}

/// A refresh of an authenticated connection runs the session hook too, and
/// the connection, already authenticated, stays so throughout: the hold
/// keeps exactly what the view showed before the commit, and the refreshed
/// expiry shows once the hook ends.
#[tokio::test]
async fn a_refresh_keeps_showing_an_authenticated_connection_while_its_hook_runs() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), named_bundle("initial"), None)
        .await
        .unwrap();
    let before = set.connection(&id).unwrap().auth_state;
    assert!(is_authenticated(&before));
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(gate.clone());
    let refreshed_expiry = SystemTime::now() + Duration::from_secs(7200);
    driver.push_refresh(Ok(Refreshed {
        credentials: named_bundle("refreshed"),
        expires_at: Some(refreshed_expiry),
    }));
    let recovery = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move {
            let attempts = AtomicUsize::new(0);
            set.with_recovery(&id, || async {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(cred_error(ErrorCode::AuthExpired))
                } else {
                    Ok(())
                }
            })
            .await
        })
    };
    hook_entered(&driver, entered + 1).await;
    assert_eq!(set.connection(&id).unwrap().auth_state, before);
    assert_eq!(set.list_connections().connections[0].auth_state, before);
    gate.notify_one();
    recovery.await.unwrap().unwrap();
    assert!(matches!(
        set.connection(&id).unwrap().auth_state,
        ConnectionAuthState::Authenticated {
            expires_at: Some(expiry),
            ..
        } if expiry == refreshed_expiry
    ));
}

/// A second commit made while the first one's hook still runs inherits the
/// first one's hold: every outward view keeps the state from before the
/// first commit until the hook of the last commit has ended, whichever hook
/// ends first. Here a credential update's hook is still running when an
/// interactive sign-in commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_made_during_an_earlier_hook_keeps_the_view_held_until_its_own_hook_ends() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    assert!(matches!(parked, ConnectionAuthState::AwaitingAuth { .. }));
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let mut updates = set.subscribe();

    let first_gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(first_gate.clone());
    let first = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move {
            set.update_credentials(&id, named_bundle("first"), None)
                .await
        })
    };
    hook_entered(&driver, entered + 1).await;
    let second_gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(second_gate.clone());
    // A failing assertion releases both hooks, so the blocking sign-in
    // collector ends and the runtime can shut down.
    struct ReleaseGates(Vec<Arc<tokio::sync::Notify>>);
    impl Drop for ReleaseGates {
        fn drop(&mut self) {
            self.0.iter().for_each(|gate| gate.notify_one());
        }
    }
    let _release = ReleaseGates(vec![first_gate.clone(), second_gate.clone()]);
    *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
        connection: Box::new(conn("c1")),
        credentials: Some(named_bundle("second")),
    })]);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let signing_in = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    hook_entered(&driver, entered + 2).await;
    assert_eq!(
        bundle_refresh(&set.credentials(&id).unwrap()).as_deref(),
        Some("second"),
        "premise: the sign-in committed while the first hook runs"
    );
    assert_eq!(set.list_connections().connections[0].auth_state, parked);
    assert_eq!(set.connection(&id).unwrap().auth_state, parked);

    first_gate.notify_one();
    let _ = first.await.unwrap();
    assert_eq!(
        set.list_connections().connections[0].auth_state,
        parked,
        "the first hook's end showed the sign-in before its hook ended"
    );
    while let Ok(Some(change)) =
        tokio::time::timeout(Duration::from_millis(50), updates.next()).await
    {
        if let Ok(ConnectionChange::Updated(connection)) = change {
            assert_eq!(connection.auth_state, parked);
        }
    }

    second_gate.notify_one();
    let events = signing_in.await.unwrap().unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded { connection, .. }) if is_authenticated(&connection.auth_state)
    ));
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
    assert!(is_authenticated(
        &next_change(&mut updates).await.auth_state
    ));
}

/// Two bundle-less interactive successes keep the same credential
/// generation, and a driver may keep its identity too; the hold still ends
/// only when the establishment that placed the current one ends.
#[tokio::test]
async fn an_earlier_establishment_cannot_end_a_later_ones_hold() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    let entry = set.entry(&id).unwrap();
    let (generation, identity_gen) = (entry.state.lock().cred_gen, driver.identity_gen());
    let earlier = EstablishingScope::new(&set, &entry);
    let later = EstablishingScope::new(&set, &entry);
    set.set_authenticated_keep_creds(&entry, None, generation, identity_gen, earlier.cell())
        .unwrap();
    set.set_authenticated_keep_creds(&entry, None, generation, identity_gen, later.cell())
        .unwrap();

    assert!(!earlier.end(&mut entry.state.lock()));
    assert_eq!(set.connection(&id).unwrap().auth_state, parked);
    drop(earlier);
    assert_eq!(set.connection(&id).unwrap().auth_state, parked);
    assert!(later.end(&mut entry.state.lock()));
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
}

/// Two bundle-less interactive sign-ins share both generations. When the
/// newer one has succeeded, the older one's failing hook ends only its own
/// establishment: the connection stays `Authenticated`, as the newer sign-in
/// reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_failed_hook_does_not_park_a_newer_sign_in() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    assert!(matches!(
        set.connection(&id).unwrap().auth_state,
        ConnectionAuthState::AwaitingAuth { .. }
    ));
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let first_gate = Arc::new(tokio::sync::Notify::new());
    let second_gate = Arc::new(tokio::sync::Notify::new());
    // A failing assertion releases both hooks, so the blocking sign-in
    // collectors end and the runtime can shut down.
    struct ReleaseGates(Vec<Arc<tokio::sync::Notify>>);
    impl Drop for ReleaseGates {
        fn drop(&mut self) {
            self.0.iter().for_each(|gate| gate.notify_one());
        }
    }
    let _release = ReleaseGates(vec![first_gate.clone(), second_gate.clone()]);
    let sign_in = |gate: &Arc<tokio::sync::Notify>| {
        *driver.on_authenticated_gate.lock() = Some(gate.clone());
        *driver.interactive.lock() = Some(vec![Ok(AuthEvent::Succeeded {
            connection: Box::new(conn("c1")),
            credentials: None,
        })]);
    };

    sign_in(&first_gate);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let older = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    hook_entered(&driver, entered + 1).await;
    let generation = set.entry(&id).unwrap().state.lock().cred_gen;

    sign_in(&second_gate);
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Browser, None)
        .await
        .unwrap();
    let newer = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>());
    hook_entered(&driver, entered + 2).await;
    assert_eq!(
        set.entry(&id).unwrap().state.lock().cred_gen,
        generation,
        "premise: the two sign-ins share the credential generation"
    );
    second_gate.notify_one();
    let events = newer.await.unwrap().unwrap();
    assert!(matches!(
        events.last(),
        Some(AuthEvent::Succeeded { connection, .. }) if is_authenticated(&connection.auth_state)
    ));
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));

    driver.on_authenticated_fails.store(true, Ordering::SeqCst);
    first_gate.notify_one();
    let _ = older.await.unwrap();
    assert!(
        is_authenticated(&set.connection(&id).unwrap().auth_state),
        "the older sign-in's failed hook parked the newer sign-in"
    );
}

/// A commit whose scope was abandoned places no hold of its own and leaves
/// a live establishment's hold in place: the view stays held until that
/// establishment's hook ends.
#[tokio::test]
async fn an_abandoned_commit_leaves_a_live_establishments_hold() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    let entry = set.entry(&id).unwrap();
    let (generation, identity_gen) = (entry.state.lock().cred_gen, driver.identity_gen());
    let live = EstablishingScope::new(&set, &entry);
    set.set_authenticated_keep_creds(&entry, None, generation, identity_gen, live.cell())
        .unwrap();
    set.set_authenticated_keep_creds(&entry, None, generation, identity_gen, &detached_cell())
        .unwrap();
    assert_eq!(
        set.connection(&id).unwrap().auth_state,
        parked,
        "the abandoned commit ended a live establishment's hold"
    );
    assert!(live.end(&mut entry.state.lock()));
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
}

/// A park ends any hold in place, so an acceptance by the backend after it
/// shows `Authenticated` at once, even while the scope that placed the hold
/// is still alive.
#[tokio::test]
async fn a_park_ends_the_hold_so_a_later_acceptance_shows_at_once() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    let entry = set.entry(&id).unwrap();
    let (generation, identity_gen) = (entry.state.lock().cred_gen, driver.identity_gen());
    let scope = EstablishingScope::new(&set, &entry);
    set.set_authenticated_keep_creds(&entry, None, generation, identity_gen, scope.cell())
        .unwrap();
    assert_eq!(set.connection(&id).unwrap().auth_state, parked);

    ConnectionSet::<MockDriver>::park_awaiting_state(
        &mut entry.state.lock(),
        crate::AuthReason::CredentialsRotated,
    );
    assert!(entry.state.lock().establishing.is_none());
    set.note_backend_accepted(&entry);
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
    drop(scope);
    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
}

/// A failed hook's hold ends together with the park its failure commits:
/// while that park waits for the set's commit section, the connection still
/// shows parked, never the commit the hook failed to establish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_hook_shows_parked_until_its_park_is_committed() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let parked = set.connection(&id).unwrap().auth_state;
    let entry = set.entry(&id).unwrap();
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(gate.clone());
    driver.on_authenticated_fails.store(true, Ordering::SeqCst);

    let update = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move { set.update_credentials(&id, oauth_bundle(None), None).await })
    };
    hook_entered(&driver, entered + 1).await;
    {
        // The failure's park needs the set's commit section; reading the
        // connections keeps it waiting while the hook fails.
        let _section = set.entries.read();
        gate.notify_one();
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        while std::time::Instant::now() < deadline {
            assert_eq!(
                entry.state.lock().view().auth_state,
                parked,
                "the failed commit showed before its park"
            );
            std::thread::yield_now();
        }
    }
    let _ = update.await.unwrap();
    let after = set.connection(&id).unwrap().auth_state;
    assert!(matches!(after, ConnectionAuthState::AwaitingAuth { .. }));
}

/// A caller that drops its credential update while the session hook runs
/// does not leave the connection's view held: the commit shows, and the
/// stream says so.
#[tokio::test]
async fn a_caller_dropped_during_the_session_hook_lets_the_commit_show() {
    let set = set();
    let driver = Arc::new(MockDriver::new());
    driver.push_validate(Err(cred_error(ErrorCode::AuthRequired)));
    let id = ConnectionId("c1".into());
    set.add_connection(conn("c1"), driver.clone(), oauth_bundle(None), None)
        .await
        .unwrap();
    let entered = driver.on_authenticated_entered.load(Ordering::SeqCst);
    let gate = Arc::new(tokio::sync::Notify::new());
    *driver.on_authenticated_gate.lock() = Some(gate);
    let mut updates = set.subscribe();

    let update = {
        let (set, id) = (set.clone(), id.clone());
        tokio::spawn(async move { set.update_credentials(&id, oauth_bundle(None), None).await })
    };
    hook_entered(&driver, entered + 1).await;
    assert!(!is_authenticated(&set.connection(&id).unwrap().auth_state));
    update.abort();
    assert!(update.await.unwrap_err().is_cancelled());

    assert!(is_authenticated(&set.connection(&id).unwrap().auth_state));
    assert!(is_authenticated(
        &set.list_connections().connections[0].auth_state
    ));
    assert!(is_authenticated(
        &next_change(&mut updates).await.auth_state
    ));
}
