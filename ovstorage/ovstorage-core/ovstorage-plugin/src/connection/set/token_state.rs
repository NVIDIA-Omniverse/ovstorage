// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The entry-state lock whose release reports the connection's access token.
//!
//! Every write to a connection's credentials or authentication state happens
//! under [`StateCell::lock`]. Releasing that guard compares the access token
//! the state now holds with the one last reported and, when they differ,
//! reports the change through [`crate::token_events`]. A refresh, a sign-in, a
//! credential update, an adoption of a peer's credential, and a park all
//! report themselves this way, including paths added later, because none of
//! them can change the state without releasing the guard.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use parking_lot::{Mutex, MutexGuard};

use super::EntryState;
use crate::{ConnectionAuthState, SecretBundle, SecretBytes, SecretValue};

/// The field of a connection's credential bundle that carries its access
/// token, shared with the rest of the connection lifecycle.
/// cbindgen:ignore
pub(super) const ACCESS_TOKEN_FIELD: &str = "oauth";

/// The access token `credentials` carry, if any: a non-empty OAuth token in
/// the [`ACCESS_TOKEN_FIELD`] slot. Static keys and other credential shapes
/// carry none.
pub(super) fn access_token_of(credentials: &SecretBundle) -> Option<(&[u8], Option<SystemTime>)> {
    match credentials.fields.get(ACCESS_TOKEN_FIELD) {
        Some(SecretValue::OAuthToken {
            token, expires_at, ..
        }) if !token.0.is_empty() => Some((token.0.as_slice(), *expires_at)),
        _ => None,
    }
}

/// The token the state makes available to other components: present only
/// while the connection is authenticated.
fn usable_token(state: &EntryState) -> Option<(&[u8], Option<SystemTime>)> {
    match state.connection.auth_state {
        ConnectionAuthState::Authenticated { .. } => access_token_of(&state.credentials),
        _ => None,
    }
}

/// A cheap identity for the token a state holds, so a guard release that
/// changed nothing token-related skips the fingerprint.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Probe {
    ptr: usize,
    len: usize,
    expires_at: Option<SystemTime>,
}

fn probe(state: &EntryState) -> Option<Probe> {
    usable_token(state).map(|(bytes, expires_at)| Probe {
        ptr: bytes.as_ptr() as usize,
        len: bytes.len(),
        expires_at,
    })
}

/// Per-entry reporting state. Its lock serializes reports for the entry, so
/// two releases racing on one connection report in the order they released.
pub(super) struct TokenObserver {
    target: Arc<OnceLock<String>>,
    /// The driver's [`shares_access_token`](super::ConnectionAuthDriver::shares_access_token):
    /// when `false` the token is a static key and nothing is reported.
    shares: bool,
    single_use_id: bool,
    retired: AtomicBool,
    last: Mutex<Option<Probe>>,
}

/// A snapshot of the token a connection holds, with its generation.
pub(crate) struct TokenSnapshot {
    pub token: SecretBytes,
    pub expires_at: Option<SystemTime>,
    pub generation: u64,
}

/// [`EntryState`] behind a lock whose release reports token changes.
pub(super) struct StateCell {
    inner: Mutex<EntryState>,
    observer: TokenObserver,
}

impl StateCell {
    pub(super) fn new(
        state: EntryState,
        target: Arc<OnceLock<String>>,
        shares: bool,
        single_use_id: bool,
    ) -> Self {
        Self {
            inner: Mutex::new(state),
            observer: TokenObserver {
                target,
                shares,
                single_use_id,
                retired: AtomicBool::new(false),
                last: Mutex::new(None),
            },
        }
    }

    pub(super) fn lock(&self) -> StateGuard<'_> {
        StateGuard {
            guard: Some(self.inner.lock()),
            cell: self,
        }
    }

    /// Report the token the state holds now and return it with its
    /// generation, read consistently with that report. `None` when the
    /// connection holds no usable access token.
    pub(super) fn token_snapshot(&self) -> Option<TokenSnapshot> {
        let guard = self.inner.lock();
        let token = usable_token(&guard)
            .map(|(bytes, expires_at)| (SecretBytes(bytes.to_vec()), expires_at));
        let generation = self.observe_and_release(guard, true);
        token.map(|(token, expires_at)| TokenSnapshot {
            token,
            expires_at,
            generation,
        })
    }

    /// The entry left its set: report the revocation once and stop
    /// reporting, so a later release of a removed entry cannot report its
    /// stale token as a rotation.
    pub(super) fn retire(&self) {
        // Locks nest state -> observer, as in `observe_and_release`.
        let guard = self.inner.lock();
        let mut last = self.observer.last.lock();
        if self.observer.retired.swap(true, Ordering::SeqCst) {
            return;
        }
        let id = guard.connection.id.0.clone();
        drop(guard);
        *last = None;
        if let Some(target) = self.observer.target.get() {
            crate::token_events::observe(target, &id, None, None);
            if self.observer.single_use_id {
                crate::token_events::forget_retired_key(target, &id);
            }
        }
    }

    /// Release `guard`, reporting the token it holds when that changed since
    /// the last report. With `want_generation`, returns the key's generation
    /// after the report, read before a later release can report again.
    fn observe_and_release(&self, guard: MutexGuard<'_, EntryState>, want_generation: bool) -> u64 {
        let Some(target) = self.observer.target.get() else {
            return 0;
        };
        if !self.observer.shares {
            return 0;
        }
        // A connection not yet announced is not listed, so a watcher could not
        // attribute its report: the first report waits for the announcement,
        // whose own release reports the token then.
        if !guard.announced {
            if !want_generation {
                return 0;
            }
            let id = guard.connection.id.0.clone();
            drop(guard);
            return crate::token_events::generation(target, &id);
        }
        // Taken before the state lock is released and held through the
        // report: a release that follows this one waits here and reports
        // after it.
        let mut last = self.observer.last.lock();
        let current = probe(&guard);
        if self.observer.retired.load(Ordering::SeqCst) || current == *last {
            if !want_generation {
                return 0;
            }
            let id = guard.connection.id.0.clone();
            drop(guard);
            return crate::token_events::generation(target, &id);
        }
        *last = current;
        let id = guard.connection.id.0.clone();
        let realm = guard.connection.realm.clone();
        let token = usable_token(&guard)
            .map(|(bytes, expires_at)| (SecretBytes(bytes.to_vec()), expires_at));
        drop(guard);
        crate::token_events::observe(
            target,
            &id,
            realm.as_deref(),
            token
                .as_ref()
                .map(|(bytes, expires_at)| (bytes.0.as_slice(), *expires_at)),
        );
        crate::token_events::generation(target, &id)
    }
}

/// Guard over [`EntryState`]; releasing it reports token changes.
pub(super) struct StateGuard<'a> {
    guard: Option<MutexGuard<'a, EntryState>>,
    cell: &'a StateCell,
}

impl Deref for StateGuard<'_> {
    type Target = EntryState;

    fn deref(&self) -> &EntryState {
        self.guard.as_ref().expect("state guard released")
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut EntryState {
        self.guard.as_mut().expect("state guard released")
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            self.cell.observe_and_release(guard, false);
        }
    }
}
