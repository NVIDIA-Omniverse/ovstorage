// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Durable account-key selection and shared OAuth pair access through a stub host.
//! Tests use distinct keys; the fixture serializes conditional store operations.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock, TryLockError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use ovstorage_plugin::oauth_secret_store::{
    Expect, PairWrite, StoredPair, conn_id_from_url_and_account, conn_id_from_url_and_client,
    delete_pair, read_pair, replace_pair, sign_in_generation_of, validate_persistence_id,
    with_store_lock, write_pair_if_unchanged, write_sign_in_if_unchanged,
};
use ovstorage_plugin::{ConnectionId, ErrorCode, SecretBytes, ffi};

const PLUGIN: &str = "test-plugin";
const KIND: &str = "test-backend";
const DISCOVERY: &str = "https://storage.example.com/discovery";

type Key = (String, String, String);

struct StubHost {
    secrets: Mutex<HashMap<Key, SecretBytes>>,
    refresh_lock: Mutex<()>,
    active_lock: Mutex<Option<(String, String)>>,
    lock_calls: Mutex<HashMap<(String, String), usize>>,
    lock_probes: Mutex<HashMap<(String, String), LockProbe>>,
    failed_reads: Mutex<HashSet<Key>>,
    failed_writes: Mutex<HashSet<Key>>,
    read_interleave: Mutex<Option<ReadInterleave>>,
}

struct LockProbe {
    timeout: Duration,
    requested_timeouts: Vec<u64>,
}

struct ReadInterleave {
    key: Key,
    skip: usize,
    observed: std::sync::mpsc::Sender<()>,
    peer_attempting: std::sync::mpsc::Receiver<()>,
    peer_finished: std::sync::mpsc::Receiver<()>,
    held: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

static HOST: OnceLock<&'static StubHost> = OnceLock::new();

fn registered_host() -> &'static StubHost {
    HOST.get_or_init(|| {
        let host = Box::leak(Box::new(StubHost {
            secrets: Mutex::new(HashMap::new()),
            refresh_lock: Mutex::new(()),
            active_lock: Mutex::new(None),
            lock_calls: Mutex::new(HashMap::new()),
            lock_probes: Mutex::new(HashMap::new()),
            failed_reads: Mutex::new(HashSet::new()),
            failed_writes: Mutex::new(HashSet::new()),
            read_interleave: Mutex::new(None),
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
            counter: None,
            metrics: std::ptr::null(),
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
        if host.failed_reads.lock().unwrap().contains(&key) {
            return store_error("injected store read failure");
        }
        let value = host.secrets.lock().unwrap().get(&key).cloned();
        let interleave = {
            let mut interleave = host.read_interleave.lock().unwrap();
            if let Some(gate) = interleave.as_mut()
                && gate.key == key
            {
                if gate.skip == 0 {
                    interleave.take()
                } else {
                    gate.skip -= 1;
                    None
                }
            } else {
                None
            }
        };
        if let Some(gate) = interleave {
            let held = host.active_lock.lock().unwrap().as_ref() == Some(&(key.0, key.1));
            gate.held.store(held, std::sync::atomic::Ordering::SeqCst);
            let _ = gate.observed.send(());
            let _ = gate.peer_attempting.recv_timeout(Duration::from_secs(5));
            if !held {
                // Force the unsafe ordering when the conditional read lacks
                // its host lock: the peer writes before this stale read returns.
                let _ = gate.peer_finished.recv_timeout(Duration::from_secs(5));
            }
        }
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
        let key = key_from_ffi(key);
        if host.failed_writes.lock().unwrap().contains(&key) {
            return store_error("injected store write failure");
        }
        let bytes = std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
        host.secrets.lock().unwrap().insert(key, SecretBytes(bytes));
        std::ptr::null_mut()
    }
}

fn store_error(message: &str) -> *mut ffi::Error {
    ffi::abi_alloc::abi_box(ovstorage_plugin::marshal::error::to_ffi(
        &ovstorage_plugin::Error::new(ErrorCode::CredentialUnavailable, message),
    ))
}

unsafe extern "C" fn secret_delete(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
) -> *mut ffi::Error {
    unsafe {
        let host = &*(state as *const StubHost);
        let key = key_from_ffi(key);
        host.secrets.lock().unwrap().remove(&key);
        std::ptr::null_mut()
    }
}

unsafe extern "C" fn auth_refresh_lock_with_refresh(
    state: *mut core::ffi::c_void,
    backend_kind: *const ffi::Str,
    connection_id: *const ffi::ConnectionId,
    _freshness_window_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
) -> *mut ffi::Error {
    let host = unsafe { &*(state as *const StubHost) };
    let _guard = host.refresh_lock.lock().unwrap();
    unsafe { refresh_under_lock(host, backend_kind, connection_id, refresh_state, refresh_fn) }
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
    let host = unsafe { &*(state as *const StubHost) };
    unsafe { *out_acquired = false };
    let timeout = {
        let key = unsafe {
            (
                ovstorage_plugin::marshal::primitive::str_borrow(&*backend_kind)
                    .unwrap()
                    .to_owned(),
                ovstorage_plugin::marshal::primitive::str_borrow(&(*connection_id).id)
                    .unwrap()
                    .to_owned(),
            )
        };
        let requested = Duration::from_millis(lock_timeout_ms);
        // Shorten only the probe key's wait, while recording the production
        // bound passed through the ABI. Other tests keep the requested bound.
        match host.lock_probes.lock().unwrap().get_mut(&key) {
            Some(probe) => {
                probe.requested_timeouts.push(lock_timeout_ms);
                requested.min(probe.timeout)
            }
            None => requested,
        }
    };
    let started = Instant::now();
    let _guard = loop {
        match host.refresh_lock.try_lock() {
            Ok(guard) => break guard,
            Err(TryLockError::WouldBlock) => {
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return std::ptr::null_mut();
                }
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(TryLockError::Poisoned(_)) => return store_error("test refresh lock poisoned"),
        }
    };
    unsafe { *out_acquired = true };
    unsafe { refresh_under_lock(host, backend_kind, connection_id, refresh_state, refresh_fn) }
}

unsafe fn refresh_under_lock(
    host: &StubHost,
    backend_kind: *const ffi::Str,
    connection_id: *const ffi::ConnectionId,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
) -> *mut ffi::Error {
    let key = unsafe {
        (
            ovstorage_plugin::marshal::primitive::str_borrow(&*backend_kind)
                .unwrap()
                .to_owned(),
            ovstorage_plugin::marshal::primitive::str_borrow(&(*connection_id).id)
                .unwrap()
                .to_owned(),
        )
    };
    *host
        .lock_calls
        .lock()
        .unwrap()
        .entry(key.clone())
        .or_default() += 1;
    *host.active_lock.lock().unwrap() = Some(key);
    let outcome = unsafe { refresh_fn(refresh_state) };
    *host.active_lock.lock().unwrap() = None;
    outcome
}

unsafe extern "C" fn log(
    _state: *mut core::ffi::c_void,
    _level: u8,
    _target: *const ffi::Str,
    _message: *const ffi::Str,
) {
}

#[test]
fn bounded_refresh_lock_does_not_invoke_callback_while_held() {
    use ovstorage_plugin::marshal::RefreshLockAttempt;

    let stub = registered_host();
    let host = ovstorage_plugin::marshal::host().unwrap();
    let key = conn_id_from_url_and_account(DISCOVERY, "cli", "bounded-fixture");
    let calls = std::cell::Cell::new(0);
    let guard = stub.refresh_lock.lock().unwrap();
    let started = Instant::now();
    let outcome = host
        .auth_refresh_lock_try_with_refresh(
            KIND,
            &key,
            Duration::ZERO,
            Duration::from_millis(20),
            || {
                calls.set(calls.get() + 1);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome, RefreshLockAttempt::Contended);
    assert!(started.elapsed() >= Duration::from_millis(20));
    assert_eq!(calls.get(), 0);
    assert!(
        !stub
            .lock_calls
            .lock()
            .unwrap()
            .contains_key(&(KIND.into(), key.0.clone()))
    );
    drop(guard);

    let outcome = host
        .auth_refresh_lock_try_with_refresh(
            KIND,
            &key,
            Duration::ZERO,
            Duration::from_secs(5),
            || {
                calls.set(calls.get() + 1);
                assert_eq!(
                    stub.active_lock.lock().unwrap().as_ref(),
                    Some(&(KIND.into(), key.0.clone())),
                );
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(outcome, RefreshLockAttempt::Acquired);
    assert_eq!(calls.get(), 1);
    assert_eq!(
        stub.lock_calls.lock().unwrap().get(&(KIND.into(), key.0)),
        Some(&1)
    );
}

#[test]
fn a_durable_account_discriminator_separates_same_endpoint_connections() {
    // Same endpoint, same OIDC client, different `persistence_id`: distinct
    // durable keys, so neither connection can reach the other's lineage.
    let alice = conn_id_from_url_and_account(DISCOVERY, "cli", "alice-work");
    let bob = conn_id_from_url_and_account(DISCOVERY, "cli", "bob-work");
    assert_ne!(alice, bob);

    // The discriminator is framed, so it cannot be forged from a client name.
    assert_ne!(
        conn_id_from_url_and_account(DISCOVERY, "cli@bob-work", ""),
        bob,
    );

    // An absent discriminator leaves the client-scoped key untouched, which is
    // what keeps configurations that never set one on their existing key.
    assert_eq!(
        conn_id_from_url_and_account(DISCOVERY, "cli", ""),
        conn_id_from_url_and_client(DISCOVERY, "cli"),
    );
}

#[test]
fn a_discriminator_with_stray_whitespace_is_rejected_not_normalized() {
    // Trimming would map `"alice"` and `"alice "` onto one key, merging two
    // connections the operator wrote as different. The error is raised while the
    // operator can still say which they meant.
    assert!(validate_persistence_id("alice").is_ok());
    assert!(validate_persistence_id("").is_ok(), "unset is valid");
    assert!(
        validate_persistence_id("alice bob").is_ok(),
        "interior is fine"
    );
    for bad in ["alice ", " alice", "\talice", "alice\n", " "] {
        let err = validate_persistence_id(bad).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}

#[test]
fn one_trailing_slash_is_cosmetic_but_two_are_a_different_path() {
    assert_eq!(
        conn_id_from_url_and_client("https://h.example/tenant", "cli"),
        conn_id_from_url_and_client("https://h.example/tenant/", "cli"),
    );
    assert_ne!(
        conn_id_from_url_and_client("https://h.example/tenant", "cli"),
        conn_id_from_url_and_client("https://h.example/tenant//", "cli"),
    );
}

#[test]
fn the_endpoint_component_cannot_forge_a_discriminator() {
    // A separator surviving in the URL's path must not let one connection
    // derive another's key: `…/a@b` with no discriminator is not `…/a` with
    // discriminator `b`.
    assert_ne!(
        conn_id_from_url_and_account("https://h.example/a@b", "", ""),
        conn_id_from_url_and_account("https://h.example/a", "", "b"),
    );
    // Same for the unparseable-URL fallback, which passes the string verbatim.
    assert_ne!(
        conn_id_from_url_and_account("h.example/a@b", "", ""),
        conn_id_from_url_and_account("h.example/a", "", "b"),
    );
    // And for the client separator.
    assert_ne!(
        conn_id_from_url_and_account("https://h.example/a#c", "", ""),
        conn_id_from_url_and_account("https://h.example/a", "c", ""),
    );
}

fn account_key(id: &str) -> ConnectionId {
    registered_host();
    conn_id_from_url_and_account(DISCOVERY, "cli", id)
}

fn pair(refresh: &str) -> StoredPair {
    StoredPair {
        refresh_token: refresh.into(),
        access_token: "opaque-access".into(),
        access_expires_at: Some(UNIX_EPOCH + Duration::from_secs(1_800_000_000)),
        refresh_expires_at: Some(UNIX_EPOCH + Duration::from_secs(1_900_000_000)),
        generation: 0,
        sign_in_generation: 0,
    }
}

fn write(key: &ConnectionId, pair: &StoredPair, expected: Expect) -> PairWrite {
    with_store_lock(KIND, key, || {
        write_pair_if_unchanged(PLUGIN, KIND, key, pair, expected)
    })
    .unwrap()
}

mod current_thread_connection {
    use super::*;
    use async_trait::async_trait;
    use ovstorage_plugin::connection::{
        ConnectionAuthDriver, ConnectionSet, ConnectionSetConfig, GrantPolicy, Obtained,
        PersistOutcome, Refreshed, StoredCredentials, WriteKind,
    };
    use ovstorage_plugin::{
        AuthEventStream, CancellationToken, Capabilities, Connection, ConnectionAuthState,
        ConnectionSource, Error, InteractiveAuthCapability, Result, SecretBundle, UserMetadata,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::SystemTime;

    struct Driver {
        key: ConnectionId,
        refreshed: StoredPair,
        refreshes: AtomicUsize,
    }

    fn credentials(pair: StoredPair) -> StoredCredentials {
        StoredCredentials {
            credentials: pair.to_bundle(),
            generation: pair.generation,
        }
    }

    #[async_trait]
    impl ConnectionAuthDriver for Driver {
        fn backend_kind(&self) -> &str {
            KIND
        }

        fn stable_id(&self) -> Option<ConnectionId> {
            Some(self.key.clone())
        }

        async fn obtain(
            &self,
            bundle: &SecretBundle,
            _: GrantPolicy,
            _: Option<CancellationToken>,
        ) -> Result<Obtained> {
            Ok(Obtained::Bearer {
                credentials: bundle.clone(),
                expires_at: StoredPair::from_bundle(bundle, 0)
                    .unwrap()
                    .access_expires_at,
            })
        }

        async fn verify(&self, _: &SecretBundle, _: Option<CancellationToken>) -> Result<()> {
            Ok(())
        }

        async fn refresh(
            &self,
            _: &SecretBundle,
            _: Option<CancellationToken>,
            _: u64,
        ) -> Result<Refreshed> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            Ok(Refreshed {
                credentials: self.refreshed.to_bundle(),
                expires_at: self.refreshed.access_expires_at,
            })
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
            Ok(read_pair(PLUGIN, KIND, &self.key)?.map(credentials))
        }

        async fn persist_stored_credentials(
            &self,
            bundle: &SecretBundle,
            expected: Expect,
            kind: WriteKind,
            _expected_identity_gen: u64,
        ) -> Result<PersistOutcome> {
            let pair = StoredPair::from_bundle(bundle, 0).unwrap();
            let write = match kind {
                WriteKind::Rotation => write_pair_if_unchanged,
                WriteKind::SignIn => write_sign_in_if_unchanged,
            };
            Ok(match write(PLUGIN, KIND, &self.key, &pair, expected)? {
                PairWrite::Written(generation) => PersistOutcome::Written { generation },
                PairWrite::Unchanged(generation) => PersistOutcome::Unchanged { generation },
                PairWrite::Conflict(pair) => PersistOutcome::Conflict {
                    stored: pair.map(credentials),
                },
                PairWrite::NotPersistable => PersistOutcome::NotPersistable,
            })
        }
    }

    #[tokio::test]
    async fn current_thread_conditional_refresh_holds_host_lock_against_peer_sign_in() {
        let key = account_key("current-thread-cas");
        let expiry = Some(SystemTime::now() + Duration::from_secs(3600));
        let initial = StoredPair {
            access_expires_at: expiry,
            refresh_expires_at: None,
            ..pair("initial-refresh")
        };
        write(&key, &initial, Expect::Absent);
        let driver = Arc::new(Driver {
            key: key.clone(),
            refreshed: StoredPair {
                access_token: "rotated-access".into(),
                refresh_token: "rotated-refresh".into(),
                ..initial.clone()
            },
            refreshes: AtomicUsize::new(0),
        });
        let set = Arc::new(ConnectionSet::new(ConnectionSetConfig::default()));
        let id = ConnectionId("current-thread-cas-connection".into());
        set.add_connection(
            Connection {
                id: id.clone(),
                backend_kind: KIND.into(),
                display_name: "current-thread CAS".into(),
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
            },
            driver.clone(),
            SecretBundle::default(),
            None,
        )
        .await
        .unwrap();

        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let (attempting_tx, attempting_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let held = Arc::new(AtomicBool::new(false));
        *registered_host().read_interleave.lock().unwrap() = Some(ReadInterleave {
            key: (KIND.into(), key.0.clone(), "oauth_pair".into()),
            // The first read classifies the head; the second is the CAS read.
            skip: 1,
            observed: observed_tx,
            peer_attempting: attempting_rx,
            peer_finished: finished_rx,
            held: held.clone(),
        });
        let signed_in = StoredPair {
            access_token: "signed-in-access".into(),
            refresh_token: "signed-in-refresh".into(),
            ..initial
        };
        let peer_key = key.clone();
        let peer_pair = signed_in.clone();
        let peer = std::thread::spawn(move || {
            observed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            attempting_tx.send(()).unwrap();
            let result = write(&peer_key, &peer_pair, Expect::Any);
            let _ = finished_tx.send(());
            result
        });
        let attempts = AtomicUsize::new(0);
        set.with_recovery(&id, || async {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(Error::new(ErrorCode::AuthExpired, "expired access"))
            } else {
                Ok(())
            }
        })
        .await
        .unwrap();
        assert!(matches!(peer.join().unwrap(), PairWrite::Written(3)));
        assert!(held.load(Ordering::SeqCst));
        let stored = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
        assert_eq!(stored.refresh_token, signed_in.refresh_token);
        assert_eq!(stored.access_token, signed_in.access_token);
        assert_eq!(stored.generation, 3);
        assert_eq!(driver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}

fn stored(pair: &StoredPair, generation: u64) -> StoredPair {
    StoredPair {
        generation,
        sign_in_generation: generation,
        ..pair.clone()
    }
}

fn plant_legacy_fields(key: &ConnectionId) {
    let mut secrets = registered_host().secrets.lock().unwrap();
    for field in ["refresh_token", "identity_binding"] {
        secrets.insert(
            (KIND.into(), key.0.clone(), field.into()),
            SecretBytes(b"legacy-value".to_vec()),
        );
    }
}

#[test]
fn a_pair_is_stored_as_one_field() {
    let key = account_key("single-field");
    let offered = pair("refresh-single-field");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    let expected = stored(&offered, 1);
    assert_eq!(
        read_pair(PLUGIN, KIND, &key).unwrap(),
        Some(expected.clone())
    );

    let secrets = registered_host().secrets.lock().unwrap();
    let fields: Vec<_> = secrets
        .iter()
        .filter(|((kind, id, _), _)| kind == KIND && id == &key.0)
        .collect();
    assert_eq!(fields.len(), 1);
    let ((_, _, field), value) = fields[0];
    assert_eq!(field, "oauth_pair");
    assert_eq!(StoredPair::decode(&value.0), Some(expected));
}

#[test]
fn a_conditional_write_detects_a_moved_generation() {
    let key = account_key("conditional");
    let offered = pair("refresh-conditional");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    let expected = stored(&offered, 1);
    assert_eq!(
        write(&key, &offered, Expect::Absent),
        PairWrite::Conflict(Some(expected.clone()))
    );
    assert_eq!(
        write(&key, &offered, Expect::Generation(1)),
        PairWrite::Unchanged(1)
    );
    assert_eq!(
        write(&key, &offered, Expect::Generation(0)),
        PairWrite::Conflict(Some(expected.clone()))
    );
    assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), Some(expected));
}

#[test]
fn bundle_round_trip_preserves_expirations_without_advancing_generation() {
    let key = account_key("bundle-expirations");
    let offered = StoredPair {
        access_expires_at: Some(UNIX_EPOCH + Duration::new(123, 456)),
        refresh_expires_at: Some(UNIX_EPOCH + Duration::new(789, 123)),
        ..pair("refresh-bundle-expirations")
    };
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    let loaded = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
    let round_trip = StoredPair::from_bundle(&loaded.to_bundle(), 0).unwrap();
    assert_eq!(sign_in_generation_of(&loaded.to_bundle()), Some(1));
    assert_eq!(round_trip.sign_in_generation, loaded.sign_in_generation);
    assert_eq!(
        write(&key, &round_trip, Expect::Generation(loaded.generation)),
        PairWrite::Unchanged(1)
    );
    assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), Some(loaded));
}

#[test]
fn conditional_rotations_preserve_the_sign_in_generation() {
    let key = account_key("rotation-sign-in-generation");
    let initial = pair("initial-refresh");
    assert_eq!(write(&key, &initial, Expect::Absent), PairWrite::Written(1));
    let rotated = StoredPair {
        generation: 99,
        sign_in_generation: 99,
        ..pair("rotated-refresh")
    };
    assert_eq!(
        write(&key, &rotated, Expect::Generation(1)),
        PairWrite::Written(2),
    );
    let expected = StoredPair {
        generation: 2,
        sign_in_generation: 1,
        ..rotated.clone()
    };
    assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), Some(expected));
    assert_eq!(
        write(&key, &rotated, Expect::Generation(2)),
        PairWrite::Unchanged(2),
    );
    assert_eq!(
        write(&key, &pair("rotated-again-refresh"), Expect::Generation(2)),
        PairWrite::Written(3),
    );
    let current = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
    assert_eq!(current.sign_in_generation, 1);
    assert_eq!(sign_in_generation_of(&current.to_bundle()), Some(1));
}

#[test]
fn a_conditional_sign_in_advances_the_lineage_without_clobbering_a_peer() {
    let key = account_key("conditional-sign-in-generation");
    let offered = pair("stable-refresh");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    assert_eq!(
        with_store_lock(KIND, &key, || {
            write_sign_in_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Generation(1))
        })
        .unwrap(),
        PairWrite::Written(2),
    );
    assert_eq!(
        read_pair(PLUGIN, KIND, &key).unwrap(),
        Some(stored(&offered, 2))
    );

    let peer = pair("peer-refresh");
    assert_eq!(write(&key, &peer, Expect::Any), PairWrite::Written(3));
    let winner = stored(&peer, 3);
    assert_eq!(
        with_store_lock(KIND, &key, || {
            write_sign_in_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Generation(2))
        })
        .unwrap(),
        PairWrite::Conflict(Some(winner.clone())),
    );
    assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), Some(winner));
}

#[test]
fn an_identical_unconditional_sign_in_establishes_a_new_lineage() {
    let key = account_key("identical-sign-in-generation");
    let offered = pair("stable-refresh");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    for generation in [2, 3] {
        let previous = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
        assert_eq!(
            write(&key, &previous, Expect::Any),
            PairWrite::Written(generation)
        );
        let current = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
        assert_eq!(current, stored(&offered, generation));
        assert!(current.sign_in_generation > previous.sign_in_generation);
    }
}

#[test]
fn an_unconditional_write_wins_over_a_peer_pair() {
    let key = account_key("unconditional");
    assert_eq!(
        write(&key, &pair("peer-refresh"), Expect::Absent),
        PairWrite::Written(1)
    );
    let offered = StoredPair {
        access_token: "interactive-access".into(),
        generation: 99,
        ..pair("interactive-refresh")
    };
    assert_eq!(write(&key, &offered, Expect::Any), PairWrite::Written(2));
    assert_eq!(
        read_pair(PLUGIN, KIND, &key).unwrap(),
        Some(stored(&offered, 2))
    );
}

#[test]
fn replace_bumps_the_generation() {
    let key = account_key("replace");
    let first = pair("first-refresh");
    let second = pair("second-refresh");
    assert_eq!(
        with_store_lock(KIND, &key, || replace_pair(PLUGIN, KIND, &key, &first)).unwrap(),
        Some(1)
    );
    assert_eq!(
        with_store_lock(KIND, &key, || replace_pair(PLUGIN, KIND, &key, &second)).unwrap(),
        Some(2)
    );
    assert_eq!(
        read_pair(PLUGIN, KIND, &key).unwrap(),
        Some(stored(&second, 2))
    );
}

#[test]
fn delete_removes_the_pair_and_legacy_fields() {
    let key = account_key("legacy-cleanup");
    plant_legacy_fields(&key);
    assert_eq!(
        write(&key, &pair("interactive-refresh"), Expect::Absent),
        PairWrite::Written(1)
    );
    with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
    assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
    let secrets = registered_host().secrets.lock().unwrap();
    for field in ["oauth_pair", "refresh_token", "identity_binding"] {
        assert!(!secrets.contains_key(&(KIND.into(), key.0.clone(), field.into())));
    }
    assert_eq!(
        secrets.get(&(KIND.into(), key.0, "oauth_pair_generation".into())),
        Some(&SecretBytes(b"1".to_vec())),
    );
}

#[test]
fn delete_and_recreate_rejects_an_in_flight_refresh_from_the_deleted_pair() {
    let key = account_key("recreated-sign-in-wins");
    let predecessor = pair("predecessor-refresh");
    assert_eq!(
        write(&key, &predecessor, Expect::Absent),
        PairWrite::Written(1)
    );
    with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();

    let sign_in = pair("new-sign-in-refresh");
    assert_eq!(write(&key, &sign_in, Expect::Any), PairWrite::Written(2));
    let replacement = stored(&sign_in, 2);
    assert_eq!(
        write(&key, &pair("stale-refreshed-token"), Expect::Generation(1)),
        PairWrite::Conflict(Some(replacement.clone())),
    );
    assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), Some(replacement));
}

#[test]
fn delete_and_recreate_changes_the_generation_even_when_the_pair_is_identical() {
    let key = account_key("recreated-parked-peer");
    let offered = pair("same-refresh");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    let held = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
    for expected_generation in [2, 3] {
        with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
        // Repeated deletion must preserve the last issued generation too.
        with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
        assert_eq!(
            write(&key, &offered, Expect::Absent),
            PairWrite::Written(expected_generation),
        );
        let current = read_pair(PLUGIN, KIND, &key).unwrap().unwrap();
        assert!(current.generation > held.generation);
        assert!(current.sign_in_generation > held.sign_in_generation);
        assert_eq!(current.refresh_token, held.refresh_token);
    }
}

#[test]
fn failed_generation_checkpoint_keeps_the_pair_and_still_cleans_legacy_fields() {
    let key = account_key("failed-generation-checkpoint");
    let offered = pair("retained-refresh");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    plant_legacy_fields(&key);
    let watermark = (KIND.into(), key.0.clone(), "oauth_pair_generation".into());
    registered_host()
        .failed_writes
        .lock()
        .unwrap()
        .insert(watermark.clone());

    let error = with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
    assert_eq!(
        read_pair(PLUGIN, KIND, &key).unwrap(),
        Some(stored(&offered, 1))
    );
    {
        let secrets = registered_host().secrets.lock().unwrap();
        for field in ["refresh_token", "identity_binding"] {
            assert!(!secrets.contains_key(&(KIND.into(), key.0.clone(), field.into())));
        }
    }

    registered_host()
        .failed_writes
        .lock()
        .unwrap()
        .remove(&watermark);
    with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
    assert_eq!(write(&key, &offered, Expect::Any), PairWrite::Written(2));
}

#[test]
fn deletion_repairs_a_malformed_watermark_without_reusing_a_generation() {
    for (suffix, watermark) in [
        ("malformed", b"garbage".to_vec()),
        ("invalid-utf8", vec![0xff]),
        ("exhausted", u64::MAX.to_string().into_bytes()),
    ] {
        let key = account_key(&format!("delete-{suffix}-watermark"));
        let offered = pair("refresh-to-forget");
        assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
        plant_legacy_fields(&key);
        registered_host().secrets.lock().unwrap().insert(
            (KIND.into(), key.0.clone(), "oauth_pair_generation".into()),
            SecretBytes(watermark),
        );

        // Deletion remains idempotent, even when a previous generation cannot
        // be recovered. Exhausting the counter prevents any stale CAS replay.
        for _ in 0..2 {
            with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
        }
        assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
        {
            let secrets = registered_host().secrets.lock().unwrap();
            for field in ["oauth_pair", "refresh_token", "identity_binding"] {
                assert!(!secrets.contains_key(&(KIND.into(), key.0.clone(), field.into())));
            }
            assert_eq!(
                secrets.get(&(KIND.into(), key.0.clone(), "oauth_pair_generation".into())),
                Some(&SecretBytes(u64::MAX.to_string().into_bytes())),
            );
        }
        let error = with_store_lock(KIND, &key, || {
            write_pair_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Any)
        })
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
        assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
    }
}

#[test]
fn an_unreadable_pair_is_neither_absent_nor_safe_to_replace() {
    let offered = pair("replacement-refresh");
    let future = String::from_utf8(stored(&offered, 7).encode())
        .unwrap()
        .replacen("ovstorage-oauth-pair-v2", "ovstorage-oauth-pair-v3", 1)
        .into_bytes();
    for (suffix, record) in [
        ("malformed", b"garbage".to_vec()),
        ("unknown-version", future),
        ("empty-refresh", stored(&pair(""), 7).encode()),
    ] {
        let key = account_key(&format!("unreadable-pair-{suffix}"));
        let pair_key = (KIND.into(), key.0.clone(), "oauth_pair".into());
        let record = SecretBytes(record);
        registered_host()
            .secrets
            .lock()
            .unwrap()
            .insert(pair_key.clone(), record.clone());
        assert_eq!(
            read_pair(PLUGIN, KIND, &key).unwrap_err().code(),
            ErrorCode::CredentialUnavailable,
        );
        for expected in [Expect::Absent, Expect::Generation(7), Expect::Any] {
            let error = with_store_lock(KIND, &key, || {
                write_pair_if_unchanged(PLUGIN, KIND, &key, &offered, expected)
            })
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
            assert_eq!(
                registered_host().secrets.lock().unwrap().get(&pair_key),
                Some(&record),
            );
        }

        with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
        assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
        assert_eq!(
            registered_host().secrets.lock().unwrap().get(&(
                KIND.into(),
                key.0.clone(),
                "oauth_pair_generation".into(),
            )),
            Some(&SecretBytes(u64::MAX.to_string().into_bytes())),
        );
        let error = with_store_lock(KIND, &key, || {
            write_pair_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Absent)
        })
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
    }
}

#[test]
fn recreation_refuses_an_unreadable_malformed_or_exhausted_generation_watermark() {
    let key = account_key("unreadable-generation-checkpoint");
    let offered = pair("replacement-refresh");
    assert_eq!(write(&key, &offered, Expect::Absent), PairWrite::Written(1));
    with_store_lock(KIND, &key, || delete_pair(PLUGIN, KIND, &key)).unwrap();
    let watermark = (KIND.into(), key.0.clone(), "oauth_pair_generation".into());
    registered_host()
        .failed_reads
        .lock()
        .unwrap()
        .insert(watermark.clone());
    let error = with_store_lock(KIND, &key, || {
        write_pair_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Any)
    })
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
    assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
    registered_host()
        .failed_reads
        .lock()
        .unwrap()
        .remove(&watermark);

    for value in ["invalid".to_owned(), u64::MAX.to_string()] {
        registered_host()
            .secrets
            .lock()
            .unwrap()
            .insert(watermark.clone(), SecretBytes(value.into_bytes()));
        let error = with_store_lock(KIND, &key, || {
            write_pair_if_unchanged(PLUGIN, KIND, &key, &offered, Expect::Any)
        })
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
        assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
    }
}

#[test]
fn a_legacy_only_entry_reads_as_absent() {
    let key = account_key("legacy-only");
    plant_legacy_fields(&key);
    assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
}

#[test]
fn with_store_lock_runs_under_the_host_lock() {
    let key = account_key("host-lock");
    let host = registered_host();
    let call_key = (KIND.into(), key.0.clone());
    assert!(!host.lock_calls.lock().unwrap().contains_key(&call_key));
    let mut calls = 0;
    let result = with_store_lock(KIND, &key, || {
        calls += 1;
        assert!(matches!(
            host.refresh_lock.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        assert_eq!(host.lock_calls.lock().unwrap().get(&call_key), Some(&1));
        Ok("operation-result")
    })
    .unwrap();
    assert_eq!(result, "operation-result");
    assert_eq!(calls, 1);
    assert_eq!(host.lock_calls.lock().unwrap().get(&call_key), Some(&1));
}

#[test]
fn store_lock_contention_is_retryable_without_running_persistence() {
    use ovstorage_plugin::oauth_secret_store::{
        EpochView, IdentityEpoch, IdentityLease, LeaseVerdict, delete_pair_under_lock,
        replace_pair_under_lock,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CurrentIdentity;
    impl IdentityEpoch for CurrentIdentity {
        fn with_identity_fence(
            &self,
            f: &mut dyn FnMut(EpochView<'_>) -> LeaseVerdict,
        ) -> LeaseVerdict {
            f(EpochView {
                generation: 1,
                published_credential: None,
            })
        }
    }

    let host = registered_host();
    let key = account_key("bounded-store-persistence");
    let call_key = (KIND.to_owned(), key.0.clone());
    with_store_lock(KIND, &key, || {
        replace_pair(PLUGIN, KIND, &key, &pair("original"))
    })
    .unwrap()
    .expect("the original pair is persisted");
    let original = read_pair(PLUGIN, KIND, &key).unwrap();
    assert!(original.is_some());
    let lock_calls = host.lock_calls.lock().unwrap()[&call_key];
    let bound = Duration::from_millis(20);
    host.lock_probes.lock().unwrap().insert(
        call_key.clone(),
        LockProbe {
            timeout: bound,
            requested_timeouts: Vec::new(),
        },
    );
    let calls = Arc::new(AtomicUsize::new(0));
    for operation in ["closure", "replace", "delete"] {
        let guard = host.refresh_lock.lock().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let worker_key = key.clone();
        let worker_calls = Arc::clone(&calls);
        let worker = std::thread::spawn(move || {
            let epoch: Arc<dyn IdentityEpoch> = Arc::new(CurrentIdentity);
            let lease = IdentityLease::at_generation(&epoch, 1);
            let publication = Mutex::new(());
            let started = Instant::now();
            let result = match operation {
                "closure" => with_store_lock(KIND, &worker_key, || {
                    worker_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
                "replace" => replace_pair_under_lock(
                    PLUGIN,
                    KIND,
                    &worker_key,
                    &lease,
                    &publication,
                    &pair("replacement"),
                ),
                "delete" => delete_pair_under_lock(PLUGIN, KIND, &worker_key, &lease, &publication),
                _ => unreachable!(),
            };
            send.send((result, started.elapsed())).unwrap();
        });
        let outcome = recv.recv_timeout(Duration::from_secs(5));
        // Release and join before asserting so a regression to the legacy
        // blocking callback fails the test instead of stranding its worker.
        drop(guard);
        worker.join().unwrap();
        let (result, elapsed) =
            outcome.expect("store attempt returns while the peer holds its lock");
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.message().contains("refresh-lock contention"));
        assert!(elapsed >= bound);
        assert!(elapsed < Duration::from_secs(5));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(host.lock_calls.lock().unwrap()[&call_key], lock_calls);
        assert_eq!(read_pair(PLUGIN, KIND, &key).unwrap(), original);
    }
    let probe = host.lock_probes.lock().unwrap().remove(&call_key).unwrap();
    assert_eq!(probe.requested_timeouts, [30_000, 30_000, 30_000]);

    let epoch: Arc<dyn IdentityEpoch> = Arc::new(CurrentIdentity);
    let lease = IdentityLease::at_generation(&epoch, 1);
    let publication = Mutex::new(());
    replace_pair_under_lock(
        PLUGIN,
        KIND,
        &key,
        &lease,
        &publication,
        &pair("replacement"),
    )
    .unwrap();
    assert_eq!(
        read_pair(PLUGIN, KIND, &key)
            .unwrap()
            .unwrap()
            .refresh_token,
        "replacement"
    );
    delete_pair_under_lock(PLUGIN, KIND, &key, &lease, &publication).unwrap();
    assert!(read_pair(PLUGIN, KIND, &key).unwrap().is_none());
    assert_eq!(host.lock_calls.lock().unwrap()[&call_key], lock_calls + 2);
}

#[test]
fn a_pair_debug_never_prints_tokens() {
    let offered = pair("sensitive-refresh-token");
    for debug in [format!("{offered:?}"), format!("{offered:#?}")] {
        assert!(!debug.contains(&offered.refresh_token));
        assert!(!debug.contains(&offered.access_token));
        assert!(debug.contains("<redacted>"));
    }
}

#[test]
fn removal_reaches_one_lineage_and_leaves_the_sibling_whole() {
    let first = account_key("separate-a");
    let second = account_key("separate-b");
    let first_pair = pair("first");
    let second_pair = StoredPair {
        access_token: "sibling-access".into(),
        ..pair("second")
    };
    assert_eq!(
        write(&first, &first_pair, Expect::Absent),
        PairWrite::Written(1)
    );
    assert_eq!(
        write(&second, &second_pair, Expect::Absent),
        PairWrite::Written(1)
    );
    with_store_lock(KIND, &first, || delete_pair(PLUGIN, KIND, &first)).unwrap();
    assert!(read_pair(PLUGIN, KIND, &first).unwrap().is_none());
    assert_eq!(
        read_pair(PLUGIN, KIND, &second).unwrap(),
        Some(stored(&second_pair, 1))
    );
}
