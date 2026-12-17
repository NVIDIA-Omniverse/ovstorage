// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Access-token generations and change reports for connection-owning layers.
//!
//! A layer that holds access tokens reports what each connection holds through
//! [`observe`]; this module compares it with what it last reported for that
//! connection key and, when the token changed, advances the key's generation
//! and calls the host's `token_rotated` callback. The comparison is by
//! fingerprint, so the caller does not need to know whether a write was a
//! refresh, a sign-in, a credential update, or a park: it reports the state it
//! observes and the change follows from it.
//!
//! Generations are per connection key (`target`, `id`) and live for the
//! process: they start at 1, increase by one with every rotation and
//! revocation, continue across a re-add of the same key, and continue from an
//! incumbent to its `replace_connection` successor through [`inherit`].
//! A connection registered under a single-use runtime ID releases its generation
//! after retirement reports the final revocation.
//!
//! The state is per linked image. A key belongs to the one layer that owns it,
//! and that layer lives in one image, so every report for a key passes through
//! one copy of this module.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::SystemTime;

use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::ffi::TokenChangeReasonV1;
use crate::{ConnectionKey, TokenChangeReason};

type Fingerprint = [u8; 32];

#[derive(Default)]
struct KeyState {
    generation: u64,
    current: Option<Fingerprint>,
    /// The realm of the connection holding `current`, which its revocation
    /// carries. A connection's realm is fixed for its id, so a successor in
    /// another realm reports under a key of its own.
    realm: Option<String>,
}

type Registry = Mutex<HashMap<(String, String), Arc<Mutex<KeyState>>>>;

/// Process-wide per-key report state; internal, not a C ABI symbol.
/// cbindgen:ignore
static REGISTRY: LazyLock<Registry> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn key_state(target: &str, id: &str) -> Arc<Mutex<KeyState>> {
    REGISTRY
        .lock()
        .entry((target.to_owned(), id.to_owned()))
        .or_default()
        .clone()
}

fn fingerprint(token: &[u8]) -> Fingerprint {
    Sha256::digest(token).into()
}

/// A change [`observe`] reported, for callers that also need it in-process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedChange {
    pub generation: u64,
    pub reason: TokenChangeReason,
}

/// Unix nanoseconds for `at`, saturating; 0 for `None` and for a time at or
/// before the epoch, matching the ABI's "does not expire" encoding.
pub fn unix_nanos(at: Option<SystemTime>) -> u64 {
    at.and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// Record that connection `target`/`id` holds `token` (with its expiry) or,
/// with `None`, no access token. Reports a change to the host when the token
/// differs from the one last reported for the key, and returns it.
///
/// `realm` is the realm of the connection instance holding `token`; a
/// rotation reports it, and the revocation that ends that token reports the
/// same realm, so every report is attributed to the instance it belongs to.
///
/// The host callback runs under the key's own lock, so reports for one key
/// reach the host in generation order. The host must not call back into the
/// layer from it.
pub fn observe(
    target: &str,
    id: &str,
    realm: Option<&str>,
    token: Option<(&[u8], Option<SystemTime>)>,
) -> Option<ObservedChange> {
    let state = if token.is_some() {
        key_state(target, id)
    } else {
        REGISTRY
            .lock()
            .get(&(target.to_owned(), id.to_owned()))
            .cloned()?
    };
    let mut state = state.lock();
    let (reason, expires_at, reported_realm) = match (state.current, token) {
        (None, None) => return None,
        (Some(current), Some((bytes, _))) if current == fingerprint(bytes) => return None,
        (_, Some((bytes, expires_at))) => {
            state.current = Some(fingerprint(bytes));
            state.realm = realm.map(str::to_owned);
            (TokenChangeReason::Rotated, expires_at, state.realm.clone())
        }
        (Some(_), None) => {
            state.current = None;
            (TokenChangeReason::Revoked, None, state.realm.take())
        }
    };
    state.generation += 1;
    let generation = state.generation;
    #[cfg(test)]
    test_log::record(target, id, generation, reason, reported_realm.as_deref());
    if let Some(host) = crate::marshal::host() {
        host.token_rotated(
            target,
            id,
            reported_realm.as_deref(),
            generation,
            unix_nanos(expires_at),
            match reason {
                TokenChangeReason::Rotated => TokenChangeReasonV1::Rotated,
                TokenChangeReason::Revoked => TokenChangeReasonV1::Revoked,
            },
        );
    }
    Some(ObservedChange { generation, reason })
}

/// [`observe`] for a [`ConnectionKey`].
pub fn observe_key(
    key: &ConnectionKey,
    realm: Option<&str>,
    token: Option<(&[u8], Option<SystemTime>)>,
) -> Option<ObservedChange> {
    observe(&key.target, &key.id.0, realm, token)
}

/// The generation last reported for `target`/`id`; 0 when none was.
pub fn generation(target: &str, id: &str) -> u64 {
    REGISTRY
        .lock()
        .get(&(target.to_owned(), id.to_owned()))
        .map_or(0, |state| state.lock().generation)
}

/// Release a retired runtime key whose owner guarantees it will never reappear.
pub(crate) fn forget_retired_key(target: &str, id: &str) {
    REGISTRY.lock().remove(&(target.to_owned(), id.to_owned()));
}

/// Continue `successor`'s generations from `incumbent`'s, for a
/// `replace_connection` that installs `successor` in place of `incumbent`.
/// Call it before the successor's first [`observe`]. A successor that already
/// counts higher keeps its own count.
pub fn inherit(incumbent: &ConnectionKey, successor: &ConnectionKey) {
    let from = generation(&incumbent.target, &incumbent.id.0);
    let state = key_state(&successor.target, &successor.id.0);
    let mut state = state.lock();
    state.generation = state.generation.max(from);
}

/// Every change this image reported, for unit tests that assert the sequence
/// a lifecycle path produces.
#[cfg(test)]
pub(crate) mod test_log {
    use super::*;

    type Entry = (String, String, u64, TokenChangeReason, Option<String>);

    static LOG: LazyLock<Mutex<Vec<Entry>>> = LazyLock::new(|| Mutex::new(Vec::new()));

    pub(super) fn record(
        target: &str,
        id: &str,
        generation: u64,
        reason: TokenChangeReason,
        realm: Option<&str>,
    ) {
        LOG.lock().push((
            target.to_owned(),
            id.to_owned(),
            generation,
            reason,
            realm.map(str::to_owned),
        ));
    }

    /// The realms reported for `target`/`id`, in order.
    pub(crate) fn realms(target: &str, id: &str) -> Vec<Option<String>> {
        LOG.lock()
            .iter()
            .filter(|(t, i, ..)| t == target && i == id)
            .map(|(.., realm)| realm.clone())
            .collect()
    }

    /// The `(generation, reason)` changes reported for `target`/`id`, in order.
    pub(crate) fn changes(target: &str, id: &str) -> Vec<(u64, TokenChangeReason)> {
        LOG.lock()
            .iter()
            .filter(|(t, i, ..)| t == target && i == id)
            .map(|(_, _, generation, reason, _)| (*generation, *reason))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectionId;

    fn key(target: &str, id: &str) -> ConnectionKey {
        ConnectionKey {
            target: target.into(),
            id: ConnectionId(id.into()),
        }
    }

    #[test]
    fn generations_advance_only_on_change() {
        let k = key("token-events-test", "a");
        assert_eq!(observe_key(&k, None, None), None);
        assert!(
            !REGISTRY
                .lock()
                .contains_key(&(k.target.clone(), k.id.0.clone()))
        );
        assert_eq!(
            observe_key(&k, None, Some((b"one", None))),
            Some(ObservedChange {
                generation: 1,
                reason: TokenChangeReason::Rotated
            })
        );
        assert_eq!(observe_key(&k, None, Some((b"one", None))), None);
        assert_eq!(
            observe_key(&k, None, Some((b"two", None))).map(|c| c.generation),
            Some(2)
        );
        assert_eq!(
            observe_key(&k, None, None),
            Some(ObservedChange {
                generation: 3,
                reason: TokenChangeReason::Revoked
            })
        );
        assert_eq!(observe_key(&k, None, None), None);
        // A re-add of the same key continues the count.
        assert_eq!(
            observe_key(&k, None, Some((b"one", None))).map(|c| c.generation),
            Some(4)
        );
    }

    #[test]
    fn a_successor_continues_the_incumbents_generation() {
        let incumbent = key("token-events-test", "incumbent");
        let successor = key("token-events-test", "successor");
        observe_key(&incumbent, None, Some((b"x", None)));
        observe_key(&incumbent, None, Some((b"y", None)));
        inherit(&incumbent, &successor);
        assert_eq!(
            observe_key(&successor, None, Some((b"z", None))).map(|c| c.generation),
            Some(3)
        );
        assert_eq!(
            observe_key(&incumbent, None, None).map(|c| c.generation),
            Some(3)
        );
    }

    #[test]
    fn a_revocation_carries_the_realm_of_the_token_it_ends() {
        let k = key("token-events-test", "realms");
        observe_key(&k, Some("nucleus:old.example/"), Some((b"one", None)));
        // A connection's realm is fixed for its id, so this covers a plugin
        // that breaks the rule and reports `k` in a new realm: the
        // revocation still carries the realm of the token it ends.
        observe_key(&k, Some("nucleus:new.example/"), None);
        observe_key(&k, Some("nucleus:new.example/"), Some((b"two", None)));
        assert_eq!(
            test_log::realms("token-events-test", "realms"),
            [
                Some("nucleus:old.example/".to_owned()),
                Some("nucleus:old.example/".to_owned()),
                Some("nucleus:new.example/".to_owned()),
            ]
        );
    }

    #[test]
    fn unix_nanos_encodes_no_expiry_as_zero() {
        assert_eq!(unix_nanos(None), 0);
        assert_eq!(unix_nanos(Some(SystemTime::UNIX_EPOCH)), 0);
        let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2);
        assert_eq!(unix_nanos(Some(at)), 2_000_000_000);
    }
}
