// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Atomic OAuth credential-pair persistence shared by plugins.
//!
//! The secret store is the source of truth. Each durable key holds one record
//! containing refresh and access tokens, their expirations, and generations
//! for the latest write and the sign-in that established the lineage.
//! Conditional writes compare generations under the host's refresh lock.
//! Refresh rotations preserve the sign-in generation, so observing peers can
//! distinguish them from a replacement sign-in without comparing identities.
//! Deletion retains a non-secret generation watermark so recreating a pair
//! cannot reuse a generation still held by another connection.
//! If a stored generation cannot be decoded, deletion exhausts that key's
//! watermark before clearing its secrets; subsequent writes fail closed.
//! Legacy fields are deleted only; they cannot seed a session, so upgrading
//! from a legacy entry requires one interactive sign-in.
//!
//! The host's keyring API takes a `(backend_kind, connection_id, field)`
//! triple. Callers pass a stable hostname-shaped key so the entry
//! survives across restarts (the host-issued `ConnectionId` is
//! `pid + nanos`, non-stable).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use crate::ErrorCode;
use crate::marshal;
use crate::types::{ConnectionId, SecretBundle, SecretBytes, SecretValue};

/// Compatibility re-export; the cross-cutting identity derivation lives in
/// [`crate::connection::identity`].
pub use crate::connection::identity::conn_id_from_request;
pub use crate::oauth_binding::{
    EpochView, IdentityEpoch, IdentityLease, LeaseVerdict, fingerprint, refresh_token_of,
    validate_persistence_id,
};

// Private legacy field names used only by delete_pair for cleanup.
/// cbindgen:ignore
const REFRESH_TOKEN_FIELD: &str = "refresh_token";
/// cbindgen:ignore
const IDENTITY_BINDING_FIELD: &str = "identity_binding";
/// cbindgen:ignore
const OAUTH_PAIR_FIELD: &str = "oauth_pair";
/// cbindgen:ignore
const OAUTH_PAIR_GENERATION_FIELD: &str = "oauth_pair_generation";
/// cbindgen:ignore
const REFRESH_EXPIRES_AT_FIELD: &str = "refresh_expires_at";
/// cbindgen:ignore
const SIGN_IN_GENERATION_FIELD: &str = "oauth_sign_in_generation";

/// One durable OAuth credential record, written as a single secret-store field.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPair {
    pub refresh_token: String,
    pub access_token: String,
    pub access_expires_at: Option<SystemTime>,
    pub refresh_expires_at: Option<SystemTime>,
    pub generation: u64,
    /// The write generation that established this sign-in's refresh lineage.
    pub sign_in_generation: u64,
}

impl std::fmt::Debug for StoredPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredPair")
            .field("refresh_token", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("generation", &self.generation)
            .field("sign_in_generation", &self.sign_in_generation)
            .finish()
    }
}

impl StoredPair {
    /// Encode a version tag followed by six newline-separated base64 fields.
    /// Each field is prefixed by its encoded byte length and `:`, so truncation
    /// is detectable even within the final field. Expirations are signed Unix
    /// nanoseconds; an empty field represents no expiration.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::from("ovstorage-oauth-pair-v2");
        for value in [
            self.refresh_token.as_str(),
            self.access_token.as_str(),
            &encode_pair_expiry(self.access_expires_at),
            &encode_pair_expiry(self.refresh_expires_at),
            &self.generation.to_string(),
            &self.sign_in_generation.to_string(),
        ] {
            let encoded = STANDARD_NO_PAD.encode(value.as_bytes());
            out.push_str(&format!("\n{}:{encoded}", encoded.len()));
        }
        out.into_bytes()
    }

    /// Refuse unknown versions, truncation, invalid UTF-8, malformed fields,
    /// and empty refresh credentials. An empty access token is valid for a
    /// refresh-only session credential.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.split('\n');
        let has_sign_in_generation = match lines.next()? {
            "ovstorage-oauth-pair-v1" => false,
            "ovstorage-oauth-pair-v2" => true,
            _ => return None,
        };
        let mut field = || -> Option<String> {
            let (length, encoded) = lines.next()?.split_once(':')?;
            if length.parse::<usize>().ok()? != encoded.len() {
                return None;
            }
            String::from_utf8(STANDARD_NO_PAD.decode(encoded).ok()?).ok()
        };
        let mut pair = Self {
            refresh_token: field()?,
            access_token: field()?,
            access_expires_at: decode_pair_expiry(&field()?)?,
            refresh_expires_at: decode_pair_expiry(&field()?)?,
            generation: field()?.parse().ok()?,
            sign_in_generation: 0,
        };
        pair.sign_in_generation = if has_sign_in_generation {
            field()?.parse().ok()?
        } else {
            pair.generation
        };
        (lines.next().is_none()
            && !pair.refresh_token.is_empty()
            && pair.sign_in_generation <= pair.generation)
            .then_some(pair)
    }

    /// Build the OAuth bundle, retaining refresh expiry and sign-in generation
    /// in separate bytes fields. Expiry uses signed Unix nanoseconds.
    pub fn to_bundle(&self) -> SecretBundle {
        let mut bundle = oauth_bundle(
            &self.access_token,
            Some(&self.refresh_token),
            self.access_expires_at,
        );
        if self.refresh_expires_at.is_some() {
            bundle.fields.insert(
                REFRESH_EXPIRES_AT_FIELD.into(),
                SecretValue::Bytes(SecretBytes(
                    encode_pair_expiry(self.refresh_expires_at).into_bytes(),
                )),
            );
        }
        bundle.fields.insert(
            SIGN_IN_GENERATION_FIELD.into(),
            SecretValue::Bytes(SecretBytes(
                self.sign_in_generation.to_string().into_bytes(),
            )),
        );
        bundle
    }

    /// Extract a pair with a non-empty refresh token, preserving an optional
    /// refresh expiry and sign-in generation. Refuse a malformed expiry field.
    pub fn from_bundle(bundle: &SecretBundle, generation: u64) -> Option<Self> {
        let refresh_token = refresh_token_of(bundle)?;
        let SecretValue::OAuthToken {
            token, expires_at, ..
        } = bundle.fields.get("oauth")?
        else {
            return None;
        };
        Some(Self {
            refresh_token,
            access_token: std::str::from_utf8(&token.0).ok()?.to_owned(),
            access_expires_at: *expires_at,
            refresh_expires_at: match bundle.fields.get(REFRESH_EXPIRES_AT_FIELD) {
                None => None,
                Some(SecretValue::Bytes(value)) => {
                    decode_pair_expiry(std::str::from_utf8(&value.0).ok()?)?
                }
                Some(_) => return None,
            },
            generation,
            sign_in_generation: sign_in_generation_of(bundle).unwrap_or(0),
        })
    }
}

/// Read the sign-in generation carried by a stored OAuth bundle. Credentials
/// that have not been persisted may omit this internal metadata.
pub fn sign_in_generation_of(bundle: &SecretBundle) -> Option<u64> {
    let SecretValue::Bytes(value) = bundle.fields.get(SIGN_IN_GENERATION_FIELD)? else {
        return None;
    };
    std::str::from_utf8(&value.0).ok()?.parse().ok()
}

fn encode_pair_expiry(expiry: Option<SystemTime>) -> String {
    match expiry.map(|time| time.duration_since(UNIX_EPOCH)) {
        None => String::new(),
        Some(Ok(duration)) => duration.as_nanos().to_string(),
        Some(Err(error)) => format!("-{}", error.duration().as_nanos()),
    }
}

fn decode_pair_expiry(value: &str) -> Option<Option<SystemTime>> {
    if value.is_empty() {
        return Some(None);
    }
    let nanos = value.parse::<i128>().ok()?;
    let magnitude = nanos.unsigned_abs();
    let duration = Duration::new(
        (magnitude / 1_000_000_000).try_into().ok()?,
        (magnitude % 1_000_000_000) as u32,
    );
    let time = if nanos < 0 {
        UNIX_EPOCH.checked_sub(duration)?
    } else {
        UNIX_EPOCH.checked_add(duration)?
    };
    Some(Some(time))
}

/// The expectation shared by credential-store callers and conditional writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Conflict if ANY pair is stored: a connection that never held or has
    /// lost a generation must not clobber a peer.
    Absent,
    /// Conflict unless the stored generation is exactly this generation.
    Generation(u64),
    /// Never conflict. The interactive sign-in's post-commit write establishes
    /// identity and must win.
    Any,
}

/// Outcome of a conditional pair write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairWrite {
    /// A new record was stored at this generation.
    Written(u64),
    /// Identical tokens and expirations already exist at this generation.
    Unchanged(u64),
    /// The expectation failed; this is the current stored pair, if any.
    Conflict(Option<StoredPair>),
    /// No host is available to persist the record.
    NotPersistable,
}

/// Read only the pair record; legacy token and binding fields are not consulted.
/// No host or no entry yields `Ok(None)`. An undecodable record and store read
/// failures return errors so callers cannot mistake unreadable credentials for
/// an absent pair or grant on an unverified in-memory copy.
pub fn read_pair(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
) -> std::result::Result<Option<StoredPair>, crate::Error> {
    let Some(host_cb) = marshal::host() else {
        return Ok(None);
    };
    match host_cb.secret_get(backend_kind, conn, OAUTH_PAIR_FIELD) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => StoredPair::decode(&bytes.0).map(Some).ok_or_else(|| {
            crate::Error::new(
                ErrorCode::CredentialUnavailable,
                "OAuth pair record is malformed or has an unsupported version",
            )
        }),
        Err(err) => {
            tracing::warn!(plugin, key = %conn.0, error = %err, "OAuth pair read failed");
            Err(err)
        }
    }
}

fn read_deleted_generation(
    backend_kind: &str,
    conn: &ConnectionId,
) -> std::result::Result<u64, crate::Error> {
    let Some(host_cb) = marshal::host() else {
        return Ok(0);
    };
    let Some(bytes) = host_cb.secret_get(backend_kind, conn, OAUTH_PAIR_GENERATION_FIELD)? else {
        return Ok(0);
    };
    decode_deleted_generation(&bytes.0).ok_or_else(|| {
        crate::Error::new(
            ErrorCode::CredentialUnavailable,
            "OAuth pair generation watermark is malformed",
        )
    })
}

fn decode_deleted_generation(bytes: &[u8]) -> Option<u64> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|value| value.parse().ok())
}

/// Compare the stored generation and write one complete record. The offered
/// pair's generations are ignored; the store assigns the successor generation.
/// A conditional rotation preserves the stored sign-in generation. An absent
/// or unconditional write establishes a sign-in at the new generation, even
/// when its tokens and expirations match the existing record.
///
/// The CALLER must hold the host's cross-process refresh lock across this call
/// for compare-and-swap atomicity. This function does not acquire that lock;
/// only the single `secret_put` is atomic on its own.
pub fn write_pair_if_unchanged(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
    pair_without_generation: &StoredPair,
    expected: Expect,
) -> std::result::Result<PairWrite, crate::Error> {
    write_pair(
        plugin,
        backend_kind,
        conn,
        pair_without_generation,
        expected,
        false,
    )
}

/// Establish a sign-in while retaining the supplied generation expectation.
/// An explicit credential replacement or a pending sign-in persistence retry
/// needs a new sign-in generation, but must still refuse a newer peer pair.
/// The caller holds the host refresh lock, as for [`write_pair_if_unchanged`].
pub fn write_sign_in_if_unchanged(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
    pair_without_generation: &StoredPair,
    expected: Expect,
) -> std::result::Result<PairWrite, crate::Error> {
    write_pair(
        plugin,
        backend_kind,
        conn,
        pair_without_generation,
        expected,
        true,
    )
}

fn write_pair(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
    pair_without_generation: &StoredPair,
    expected: Expect,
    start_sign_in: bool,
) -> std::result::Result<PairWrite, crate::Error> {
    let Some(host_cb) = marshal::host() else {
        return Ok(PairWrite::NotPersistable);
    };
    let current = read_pair(plugin, backend_kind, conn)?;
    let conflicts = match expected {
        Expect::Absent => current.is_some(),
        Expect::Generation(generation) => {
            current.as_ref().map(|pair| pair.generation) != Some(generation)
        }
        Expect::Any => false,
    };
    if conflicts {
        return Ok(PairWrite::Conflict(current));
    }
    let mut pair = pair_without_generation.clone();
    if let Some(current) = &current
        && matches!(expected, Expect::Generation(_))
        && !start_sign_in
    {
        pair.generation = current.generation;
        pair.sign_in_generation = current.sign_in_generation;
        if pair == *current {
            return Ok(PairWrite::Unchanged(current.generation));
        }
    }
    pair.generation = current
        .as_ref()
        .map_or(0, |current| current.generation)
        .max(read_deleted_generation(backend_kind, conn)?)
        .checked_add(1)
        .ok_or_else(|| {
            crate::Error::new(
                ErrorCode::CredentialUnavailable,
                "OAuth pair generation exhausted",
            )
        })?;
    pair.sign_in_generation = match expected {
        Expect::Generation(_) if !start_sign_in => {
            current
                .as_ref()
                .expect("a matching generation requires a stored pair")
                .sign_in_generation
        }
        Expect::Absent | Expect::Any | Expect::Generation(_) => pair.generation,
    };
    if let Err(err) = host_cb.secret_put(
        backend_kind,
        conn,
        OAUTH_PAIR_FIELD,
        &SecretBytes(pair.encode()),
    ) {
        tracing::warn!(plugin, key = %conn.0, error = %err, "OAuth pair write failed");
        return Err(err);
    }
    Ok(PairWrite::Written(pair.generation))
}

/// Replace the pair without a generation expectation. The caller holds the
/// refresh lock as required by [`write_pair_if_unchanged`]. Returns `None`
/// when no host is available.
pub fn replace_pair(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
    pair: &StoredPair,
) -> std::result::Result<Option<u64>, crate::Error> {
    match write_pair_if_unchanged(plugin, backend_kind, conn, pair, Expect::Any)? {
        PairWrite::Written(generation) | PairWrite::Unchanged(generation) => Ok(Some(generation)),
        PairWrite::NotPersistable => Ok(None),
        PairWrite::Conflict(_) => unreachable!("Expect::Any cannot conflict"),
    }
}

/// Delete the pair and both legacy fields, tolerating `NotFound` and no host.
/// The pair's generation is saved before removing its credentials. That
/// non-secret watermark survives deletion, preventing generation reuse after a
/// new sign-in. An undecodable pair or watermark exhausts the generation at
/// `u64::MAX`: the secrets can be deleted, but future writes to that key fail
/// closed because its previous generations cannot be proven. If reading or
/// saving the checkpoint fails, the pair is retained; legacy-field cleanup is
/// still attempted. Errors propagate so a caller can latch persist-debt instead
/// of assuming the durable store was cleared. Callers serialize deletion with
/// writers using the refresh lock.
pub fn delete_pair(
    plugin: &str,
    backend_kind: &str,
    conn: &ConnectionId,
) -> std::result::Result<(), crate::Error> {
    let Some(host_cb) = marshal::host() else {
        return Ok(());
    };
    let checkpoint = (|| {
        let Some(bytes) = host_cb.secret_get(backend_kind, conn, OAUTH_PAIR_FIELD)? else {
            return Ok(());
        };
        let generation = StoredPair::decode(&bytes.0).map_or(u64::MAX, |pair| pair.generation);
        let watermark = host_cb
            .secret_get(backend_kind, conn, OAUTH_PAIR_GENERATION_FIELD)?
            .map_or(0, |bytes| {
                decode_deleted_generation(&bytes.0).unwrap_or(u64::MAX)
            });
        let generation = generation.max(watermark);
        host_cb.secret_put(
            backend_kind,
            conn,
            OAUTH_PAIR_GENERATION_FIELD,
            &SecretBytes(generation.to_string().into_bytes()),
        )
    })();
    let can_delete_pair = checkpoint.is_ok();
    let mut first_error = checkpoint.err();
    if let Some(err) = &first_error {
        tracing::warn!(plugin, key = %conn.0, error = %err, "OAuth pair generation checkpoint failed");
    }
    for field in [
        OAUTH_PAIR_FIELD,
        REFRESH_TOKEN_FIELD,
        IDENTITY_BINDING_FIELD,
    ] {
        if field == OAUTH_PAIR_FIELD && !can_delete_pair {
            continue;
        }
        if let Err(err) = host_cb.secret_delete(backend_kind, conn, field)
            && err.code() != ErrorCode::NotFound
        {
            tracing::warn!(plugin, key = %conn.0, field, error = %err, "secret_delete failed");
            first_error.get_or_insert(err);
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Run a store operation under the host's cross-process refresh lock, or inline
/// when no host is registered. Hosts with the bounded callback use the same
/// acquisition bound as `ConnectionSet`; contention returns `Transient` without
/// running the operation.
/// Hosts without it use the serialized legacy callback with no acquisition
/// bound. A zero freshness window always runs the closure after acquisition:
/// the host's `is_stale` returns true for zero. Each acquisition also upserts a
/// host-side `refresh_records` row, the same side effect as the zero-window
/// pattern in `ConnectionSet::obtain_under_lock`; nothing reads that row for
/// store correctness.
///
/// # Lock nesting
///
/// The host uses an exclusive file lock on a freshly opened fd per call.
/// Re-entering that lock for the same key from the same process cannot acquire
/// it until the outer call releases it. The
/// `ConnectionAuthDriver` verbs called by the set — `load_stored_credentials`,
/// `persist_stored_credentials`, `delete_credentials`, and `purge_credentials`
/// — MUST NOT call this helper: the set already holds the host lock. Only the
/// interactive flow thread's persist callback and host-initiated sign-out paths
/// may acquire it here. When a publication lock is needed, acquire it inside
/// the store-lock closure and retain it across the lease check and store
/// operation. Never wait for the store lock while holding publication: set
/// callbacks already hold the store lock when they acquire publication.
pub fn with_store_lock<T>(
    backend_kind: &str,
    stable: &ConnectionId,
    f: impl FnOnce() -> std::result::Result<T, crate::Error>,
) -> std::result::Result<T, crate::Error> {
    let Some(host) = marshal::host() else {
        return f();
    };
    let mut result = None;
    let attempt = host.auth_refresh_lock_try_with_refresh(
        backend_kind,
        stable,
        Duration::ZERO,
        marshal::REFRESH_LOCK_TIMEOUT,
        || {
            result = Some(f());
            Ok(())
        },
    )?;
    if attempt == marshal::RefreshLockAttempt::Contended {
        return Err(crate::Error::new(
            ErrorCode::Transient,
            "OAuth store refresh-lock contention: acquisition timed out; retry the persistence operation",
        ));
    }
    result.unwrap_or_else(|| {
        Err(crate::Error::new(
            ErrorCode::CredentialUnavailable,
            "host skipped the zero-window store lock callback",
        ))
    })
}

/// Replace the pair for a current interactive sign-in, taking the host lock
/// before holding `publication` across the lease check and store round trip. Identity-changing
/// installs must hold the same publication lock. See [`with_store_lock`] for
/// the prohibition on calling this from driver verbs invoked by the set.
pub fn replace_pair_under_lock(
    plugin: &str,
    backend_kind: &str,
    stable: &ConnectionId,
    lease: &IdentityLease,
    publication: &std::sync::Mutex<()>,
    pair: &StoredPair,
) -> std::result::Result<(), crate::Error> {
    {
        // Reject a superseded flow without host access. Release publication
        // before waiting for the store, then recheck after acquiring both.
        let _publishing = publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !lease.is_current() {
            return Err(lease.superseded_error());
        }
    }
    with_store_lock(backend_kind, stable, || {
        let _publishing = publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !lease.is_current() {
            return Err(lease.superseded_error());
        }
        replace_pair(plugin, backend_kind, stable, pair).map(|_| ())
    })
}

/// Delete the pair and legacy fields for a current lease, taking the host lock
/// before holding `publication` across the lease check and store round trip. Identity-changing
/// installs must hold the same publication lock. The nesting restrictions in
/// [`with_store_lock`] apply here too.
pub fn delete_pair_under_lock(
    plugin: &str,
    backend_kind: &str,
    stable: &ConnectionId,
    lease: &IdentityLease,
    publication: &std::sync::Mutex<()>,
) -> std::result::Result<(), crate::Error> {
    {
        let _publishing = publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !lease.is_current() {
            return Err(lease.superseded_error());
        }
    }
    with_store_lock(backend_kind, stable, || {
        let _publishing = publication
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !lease.is_current() {
            return Err(lease.superseded_error());
        }
        delete_pair(plugin, backend_kind, stable)
    })
}

/// Map a discovery URL to a stable `ConnectionId` keyed on its **canonical
/// origin + path** (`scheme://host:port/path`), not the bare host.
///
/// Keying on `host` alone collapses distinct connections that share a hostname
/// but differ in scheme, port, or path — multiple services or tenants on one
/// host — onto a single key, so one connection's `persist_stored_credentials` clobbers
/// another's refresh token and a warm-continue reads a sibling's token against
/// the wrong OIDC session (a cross-connection credential leak). The same key
/// also namespaces the cross-process refresh lock, so unrelated services on one
/// host would otherwise contend on one lease. Canonicalizing on the full origin
/// keeps them distinct.
///
/// `port_or_known_default()` normalizes `https://h` and `https://h:443` to the
/// same key; a trailing slash on the path is trimmed so `…/discovery` and
/// `…/discovery/` agree. Unparseable input falls back to the raw string.
///
/// NOTE: this changes the durable key shape, so refresh tokens persisted by a
/// prior build under the host-only key are not found after upgrade — a one-time
/// interactive re-auth per connection, no token loss. A silent migration is
/// deliberately NOT attempted: reading the legacy host-only entry as a fallback
/// would resurrect exactly the cross-connection wrong-token read this
/// identity-scoped keying closes (two connections sharing a host would both read it).
pub fn conn_id_from_url(discovery_url: &str) -> ConnectionId {
    match url::Url::parse(discovery_url) {
        Ok(u) if u.host_str().is_some() => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or_default();
            let port = u
                .port_or_known_default()
                .map(|p| p.to_string())
                .unwrap_or_default();
            // One trailing slash is cosmetic variance operators type
            // interchangeably; more than one is a genuinely different path, and
            // collapsing them would merge two connections onto one key.
            let path = u.path().strip_suffix('/').unwrap_or(u.path());
            // Include the query so discovery URLs differing only by `?query`
            // (e.g. a tenant selector) don't collapse onto one key. Userinfo and
            // fragment are intentionally dropped (not part of the resource
            // identity); scope by auth identity via `conn_id_from_url_and_client`.
            let query = u.query().map(|q| format!("?{q}")).unwrap_or_default();
            ConnectionId(format!("{scheme}://{host}:{port}{path}{query}"))
        }
        _ => ConnectionId(discovery_url.to_string()),
    }
}

/// [`conn_id_from_url`] additionally scoped by the OIDC client identity.
///
/// Two connections to the SAME discovery URL under different OIDC clients are
/// distinct sessions with distinct refresh-token lineages: keying them only on
/// the URL collides them on one stored secret and one cross-process refresh
/// lease, so one connection's `persist_stored_credentials` destroys the other's token
/// and a warm-continue grants a sibling client's refresh token (cross-client
/// confusion / IdP reuse-detection). Folding the client identity into the stable
/// id keeps them separate (S3 / 3539858355). `client_name` empty leaves the key
/// equal to the bare origin form.
pub fn conn_id_from_url_and_client(discovery_url: &str, client_name: &str) -> ConnectionId {
    conn_id_from_url_and_account(discovery_url, client_name, "")
}

/// [`conn_id_from_url_and_client`] additionally scoped by the connection's
/// durable account discriminator.
///
/// `persistence_id` is immutable operator-chosen text from connection config.
/// It exists because everything else in the key describes the *endpoint*: two
/// same-endpoint SSO connections under one OIDC client, intended for different
/// people, derive one key and would otherwise share one refresh-token lineage.
/// Deriving the discriminator from `display_name` instead is unsound in the
/// other direction — a presentation label is mutable, so renaming a connection
/// would move its credential to a fresh key and orphan the old one. (Plugins
/// keyed on [`conn_id_from_request`] rather than this function do hash
/// `display_name`, and pay exactly that cost.)
///
/// Empty `persistence_id` leaves the key equal to the client-scoped form.
/// `persistence_id` is the only account separator: connections sharing the
/// endpoint, client, and discriminator share an identity by operator decision.
///
/// Every component is escaped, including the endpoint one, so a value
/// containing a separator cannot forge a neighbouring one: `client#a` with no
/// discriminator and `client` with discriminator `a` are distinct keys, and so
/// are a URL ending `…/a@b` and a `…/a` URL with discriminator `b`. The
/// endpoint has to be escaped like the rest because a separator survives URL
/// parsing in the path and query, and passes through verbatim on the
/// unparseable-URL fallback.
///
/// Legacy refresh-token and binding fields are never read as a lineage.
/// Upgrading from those fields requires one interactive sign-in; there is no
/// fallback to an unescaped key or migration of legacy credentials.
pub fn conn_id_from_url_and_account(
    discovery_url: &str,
    client_name: &str,
    persistence_id: &str,
) -> ConnectionId {
    let mut key = escape_component(&conn_id_from_url(discovery_url).0);
    if !client_name.is_empty() {
        key.push('#');
        key.push_str(&escape_component(client_name));
    }
    if !persistence_id.is_empty() {
        key.push('@');
        key.push_str(&escape_component(persistence_id));
    }
    ConnectionId(key)
}

/// Escape the separators the composite key reserves, so component values stay
/// distinguishable from the framing around them.
fn escape_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '@' => out.push_str("%40"),
            _ => out.push(ch),
        }
    }
    out
}

/// Whether `creds` carries the credential the connection's live identity
/// published, and so may still be committed on its behalf.
///
/// An interactive flow's terminal event is checked for
/// supersession before it is QUEUED, but the consumer drains it later, and a
/// newer flow can commit in between; committing then regresses the connection's
/// credentials to a bundle the live cell no longer holds, and the next refresh
/// drives a grant on a token the provider has already consumed. The durable
/// write refuses that bundle, but it cannot undo the in-memory regression —
/// this is the compare that stops it happening.
///
/// `true` when there is nothing to compare: the connection published no
/// credential, or the bundle names no lineage. Neither is evidence of
/// supersession, and refusing on absence would park sign-ins that are fine.
///
/// This declines a WRITE; it never removes anything. A connection whose bundle
/// is refused keeps whatever the winner installed, in memory and in the
/// keyring, so no valid credential can be destroyed by a false negative.
pub fn bundle_carries_published_credential(
    epoch: &dyn IdentityEpoch,
    creds: &SecretBundle,
) -> bool {
    let Some(offered) = refresh_token_of(creds) else {
        return true;
    };
    let mut published = None;
    epoch.with_identity_fence(&mut |view| {
        published = view.published_credential.map(str::to_owned);
        LeaseVerdict::Current
    });
    match published {
        Some(published) => published == fingerprint(&offered),
        None => true,
    }
}

/// Build the SecretBundle shape `update_credentials` expects from a
/// resolved access/refresh/expiry triple.
pub fn oauth_bundle(
    access: &str,
    refresh: Option<&str>,
    expires_at: Option<SystemTime>,
) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "oauth".into(),
        SecretValue::OAuthToken {
            token: SecretBytes(access.as_bytes().to_vec()),
            refresh: refresh.map(|r| SecretBytes(r.as_bytes().to_vec())),
            expires_at,
        },
    );
    bundle
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use crate::{ConfigValue, ConnectionRequest};

    fn stored_pair() -> StoredPair {
        StoredPair {
            refresh_token: "refresh-secret\n:☃".into(),
            access_token: "access-secret\0:雪".into(),
            access_expires_at: Some(UNIX_EPOCH + Duration::new(123, 456)),
            refresh_expires_at: Some(UNIX_EPOCH - Duration::new(789, 123)),
            generation: 42,
            sign_in_generation: 7,
        }
    }

    #[test]
    fn stored_pair_round_trips_tokens_expirations_and_generation() {
        let pair = stored_pair();
        assert_eq!(StoredPair::decode(&pair.encode()), Some(pair.clone()));

        let mut pair = pair;
        pair.access_token.clear();
        pair.access_expires_at = None;
        pair.refresh_expires_at = None;
        pair.generation = u64::MAX;
        assert_eq!(StoredPair::decode(&pair.encode()), Some(pair.clone()));

        pair.access_expires_at = Some(UNIX_EPOCH);
        pair.refresh_expires_at = Some(UNIX_EPOCH);
        pair.generation = 0;
        pair.sign_in_generation = 0;
        assert_eq!(StoredPair::decode(&pair.encode()), Some(pair));
    }

    #[test]
    fn a_v1_pair_uses_its_generation_as_the_sign_in_generation() {
        let pair = stored_pair();
        let encoded = String::from_utf8(pair.encode()).unwrap();
        let v1 = encoded.rsplit_once('\n').unwrap().0.replacen(
            "ovstorage-oauth-pair-v2",
            "ovstorage-oauth-pair-v1",
            1,
        );
        assert_eq!(
            StoredPair::decode(v1.as_bytes()),
            Some(StoredPair {
                sign_in_generation: pair.generation,
                ..pair
            })
        );
    }

    #[test]
    fn stored_pair_rejects_truncation_and_malformed_records() {
        let encoded = stored_pair().encode();
        for length in 0..encoded.len() {
            assert!(StoredPair::decode(&encoded[..length]).is_none());
        }
        assert!(StoredPair::decode(b"undecodable").is_none());
        assert!(StoredPair::decode(&[0xff]).is_none());
        let text = String::from_utf8(encoded).unwrap();
        let future = text.replacen("ovstorage-oauth-pair-v2", "ovstorage-oauth-pair-v3", 1);
        assert!(StoredPair::decode(future.as_bytes()).is_none());
        assert!(StoredPair::decode(format!("{text}\n0:").as_bytes()).is_none());

        // Mutate one field at a time, preserving all other framing.
        for (index, replacement) in [
            (1, "0:".to_string()),       // empty refresh credential
            (1, "1:!".to_string()),      // invalid base64
            (1, "2:/w".to_string()),     // valid base64, invalid UTF-8
            (1, "999:YWJj".to_string()), // incorrect length
            (3, "4:bm9w".to_string()),   // nonnumeric expiration
            (4, "0".to_string()),        // missing length separator
            (5, "0:".to_string()),       // missing generation
            (6, "0:".to_string()),       // missing sign-in generation
            (6, "3:NDM".to_string()),    // sign-in generation exceeds generation
        ] {
            let mut fields: Vec<_> = text.split('\n').map(str::to_owned).collect();
            fields[index] = replacement;
            assert!(StoredPair::decode(fields.join("\n").as_bytes()).is_none());
        }
        for invalid_expiry in [i128::MIN.to_string(), i128::MAX.to_string()] {
            assert!(decode_pair_expiry(&invalid_expiry).is_none());
        }
    }

    #[test]
    fn stored_pair_debug_redacts_both_tokens() {
        let pair = stored_pair();
        let debug = format!("{pair:?}");
        assert!(!debug.contains("refresh-secret"));
        assert!(!debug.contains("access-secret"));
        assert_eq!(debug.matches("<redacted>").count(), 2);
        assert!(debug.contains("generation: 42"));
        assert!(debug.contains(&format!("access_expires_at: {:?}", pair.access_expires_at)));
        assert!(debug.contains(&format!(
            "refresh_expires_at: {:?}",
            pair.refresh_expires_at
        )));
        let conflict = format!("{:?}", PairWrite::Conflict(Some(pair)));
        assert!(!conflict.contains("refresh-secret"));
        assert!(!conflict.contains("access-secret"));
    }

    #[test]
    fn stored_pair_bundle_conversion_preserves_oauth_fields() {
        let pair = stored_pair();
        let bundle = pair.to_bundle();
        assert_eq!(
            sign_in_generation_of(&bundle),
            Some(pair.sign_in_generation)
        );
        assert_eq!(
            bundle.fields.get("oauth"),
            oauth_bundle(
                &pair.access_token,
                Some(&pair.refresh_token),
                pair.access_expires_at,
            )
            .fields
            .get("oauth"),
        );
        let expected = StoredPair {
            generation: 7,
            ..pair
        };
        assert_eq!(StoredPair::from_bundle(&bundle, 7), Some(expected));
        let refresh_only = oauth_bundle("", Some("refresh"), None);
        assert_eq!(
            StoredPair::from_bundle(&refresh_only, 1)
                .unwrap()
                .access_token,
            "",
        );
    }

    #[test]
    fn stored_pair_from_bundle_refuses_malformed_refresh_expiry() {
        for value in [
            SecretValue::Bytes(SecretBytes(b"not-a-timestamp".to_vec())),
            SecretValue::Bytes(SecretBytes(vec![0xff])),
            SecretValue::SystemIdentity,
        ] {
            let mut bundle = stored_pair().to_bundle();
            bundle.fields.insert(REFRESH_EXPIRES_AT_FIELD.into(), value);
            assert!(StoredPair::from_bundle(&bundle, 1).is_none());
        }
    }

    #[test]
    fn stored_pair_from_bundle_refuses_missing_or_empty_refresh() {
        for bundle in [
            SecretBundle::default(),
            oauth_bundle("access", None, None),
            oauth_bundle("access", Some(""), None),
        ] {
            assert!(StoredPair::from_bundle(&bundle, 1).is_none());
        }
    }

    #[test]
    fn pair_operations_without_host_do_not_persist() {
        let conn = ConnectionId("hostless-pair".into());
        let pair = stored_pair();
        assert!(read_pair("test", "test", &conn).unwrap().is_none());
        for expected in [Expect::Absent, Expect::Generation(42), Expect::Any] {
            assert_eq!(
                write_pair_if_unchanged("test", "test", &conn, &pair, expected).unwrap(),
                PairWrite::NotPersistable,
            );
        }
        assert_eq!(replace_pair("test", "test", &conn, &pair).unwrap(), None);
        delete_pair("test", "test", &conn).unwrap();
    }

    // Keep the process-global host registration out of the other unit tests.
    #[test]
    fn store_lock_and_lease_fencing() {
        const CHILD: &str = "OVSTORAGE_STORE_LOCK_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "oauth_secret_store::tests::store_lock_and_lease_fencing",
                    "--exact",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .expect("run isolated store-lock test");
            assert!(status.success(), "store-lock child failed: {status}");
            return;
        }
        store_lock_test::run();
    }

    mod store_lock_test {
        use super::*;
        use crate::ffi;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Host {
            publication: Arc<Mutex<()>>,
            held: Mutex<bool>,
            calls: Mutex<Vec<String>>,
            values: Mutex<HashMap<String, SecretBytes>>,
            skip: Mutex<bool>,
            fail: Mutex<bool>,
        }

        impl Host {
            fn store_call(&self, operation: &str) {
                // These checks cover reads as well as writes: the CAS read must
                // be inside both locks too. Callbacks must not panic across FFI.
                let locked = *self.held.lock().unwrap() && self.publication.try_lock().is_err();
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("{operation}:{locked}"));
            }
        }

        struct Epoch(Arc<Mutex<()>>);

        impl IdentityEpoch for Epoch {
            fn with_identity_fence(
                &self,
                f: &mut dyn FnMut(EpochView<'_>) -> LeaseVerdict,
            ) -> LeaseVerdict {
                assert!(
                    self.0.try_lock().is_err(),
                    "publication precedes lease check"
                );
                f(EpochView {
                    generation: 2,
                    published_credential: None,
                })
            }
        }

        // SAFETY: each callback receives the leaked Host and valid synchronous
        // ABI arguments from marshal::HostCallbacks for this child process.
        unsafe extern "C" fn get(
            state: *mut core::ffi::c_void,
            key: *const ffi::SecretKey,
            out: *mut ffi::Optional<ffi::SecretBytes>,
        ) -> *mut ffi::Error {
            unsafe {
                let host = &*(state as *const Host);
                host.store_call("get");
                let field = marshal::primitive::str_borrow(&(*key).field).unwrap();
                let value = host.values.lock().unwrap().get(field).cloned();
                out.write(value.map_or_else(ffi::Optional::none, |value| {
                    ffi::Optional::some(marshal::descriptor::secret_bytes_to_ffi(value))
                }));
            }
            std::ptr::null_mut()
        }

        unsafe extern "C" fn put(
            state: *mut core::ffi::c_void,
            key: *const ffi::SecretKey,
            value: *const ffi::SecretBytes,
        ) -> *mut ffi::Error {
            unsafe {
                let host = &*(state as *const Host);
                host.store_call("put");
                let field = marshal::primitive::str_borrow(&(*key).field).unwrap();
                host.values.lock().unwrap().insert(
                    field.to_owned(),
                    SecretBytes(
                        std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec(),
                    ),
                );
            }
            std::ptr::null_mut()
        }

        unsafe extern "C" fn delete(
            state: *mut core::ffi::c_void,
            key: *const ffi::SecretKey,
        ) -> *mut ffi::Error {
            unsafe {
                let host = &*(state as *const Host);
                let field = marshal::primitive::str_borrow(&(*key).field).unwrap();
                host.store_call(field);
                host.values.lock().unwrap().remove(field);
            }
            std::ptr::null_mut()
        }

        unsafe extern "C" fn lock(
            state: *mut core::ffi::c_void,
            kind: *const ffi::Str,
            conn: *const ffi::ConnectionId,
            window: u64,
            refresh_state: *mut core::ffi::c_void,
            refresh: ffi::HostRefreshFn,
        ) -> *mut ffi::Error {
            unsafe {
                let host = &*(state as *const Host);
                if host.publication.try_lock().is_err() {
                    return ffi::abi_alloc::abi_box(marshal::error::to_ffi(&crate::Error::new(
                        ErrorCode::Internal,
                        "store lock acquired while publication is held",
                    )));
                }
                host.calls.lock().unwrap().push(format!(
                    "lock:{}:{}:{window}",
                    marshal::primitive::str_borrow(&*kind).unwrap(),
                    marshal::primitive::str_borrow(&(*conn).id).unwrap(),
                ));
                if *host.fail.lock().unwrap() {
                    return ffi::abi_alloc::abi_box(marshal::error::to_ffi(&crate::Error::new(
                        ErrorCode::CredentialUnavailable,
                        "lock failed",
                    )));
                }
                if *host.skip.lock().unwrap() {
                    return std::ptr::null_mut();
                }
                *host.held.lock().unwrap() = true;
                let error = refresh(refresh_state);
                *host.held.lock().unwrap() = false;
                error
            }
        }

        unsafe extern "C" fn log(
            _state: *mut core::ffi::c_void,
            _level: u8,
            _target: *const ffi::Str,
            _message: *const ffi::Str,
        ) {
        }

        pub(super) fn run() {
            let stable = ConnectionId("stable".into());
            assert!(marshal::host().is_none());
            let mut count = 0;
            let value = with_store_lock("kind", &stable, || {
                count += 1;
                Ok(String::from("inline"))
            })
            .unwrap();
            assert_eq!((count, value.as_str()), (1, "inline"));
            let error = with_store_lock::<()>("kind", &stable, || {
                Err(crate::Error::new(
                    ErrorCode::CredentialUnavailable,
                    "inline error",
                ))
            })
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::CredentialUnavailable);

            let host = Box::leak(Box::new(Host::default()));
            let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
                struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
                host_state: std::ptr::from_ref(host) as *mut core::ffi::c_void,
                secret_get: get,
                secret_put: put,
                secret_delete: delete,
                auth_refresh_lock_with_refresh: lock,
                host_kind: ffi::HostKindV1::Library as u32,
                log,
                counter: None,
                metrics: std::ptr::null(),
                tracer: std::ptr::null(),
                auth_refresh_lock_try_with_refresh: None,
                token_rotated: None,
            }));
            // SAFETY: callback table and state live for this child process.
            unsafe { marshal::register_host(callbacks) };
            let value = with_store_lock("kind", &stable, || {
                assert!(*host.held.lock().unwrap());
                count += 1;
                Ok(String::from("hosted"))
            })
            .unwrap();
            assert_eq!((count, value.as_str()), (2, "hosted"));
            assert_eq!(*host.calls.lock().unwrap(), ["lock:kind:stable:0"]);
            let error = with_store_lock::<()>("kind", &stable, || {
                assert!(*host.held.lock().unwrap());
                count += 1;
                Err(crate::Error::new(
                    ErrorCode::AuthCancelled,
                    "operation failed",
                ))
            })
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthCancelled);
            assert_eq!(count, 3);

            for fail in [false, true] {
                *host.skip.lock().unwrap() = !fail;
                *host.fail.lock().unwrap() = fail;
                let error = with_store_lock("kind", &stable, || {
                    count += 1;
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
                assert_eq!(count, 3, "no unlocked fallback");
            }
            *host.skip.lock().unwrap() = false;
            *host.fail.lock().unwrap() = false;
            host.calls.lock().unwrap().clear();

            let epoch: Arc<dyn IdentityEpoch> = Arc::new(Epoch(Arc::clone(&host.publication)));
            let current = IdentityLease::at_generation(&epoch, 2);
            let superseded = IdentityLease::at_generation(&epoch, 1);
            let pair = stored_pair();
            let error = replace_pair_under_lock(
                "test",
                "kind",
                &stable,
                &superseded,
                &host.publication,
                &pair,
            )
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthCancelled);
            let error =
                delete_pair_under_lock("test", "kind", &stable, &superseded, &host.publication)
                    .unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthCancelled);
            assert!(
                host.calls.lock().unwrap().is_empty(),
                "refused before host access"
            );

            replace_pair_under_lock("test", "kind", &stable, &current, &host.publication, &pair)
                .unwrap();
            let stored =
                StoredPair::decode(&host.values.lock().unwrap().get(OAUTH_PAIR_FIELD).unwrap().0)
                    .unwrap();
            assert_eq!(
                stored,
                StoredPair {
                    generation: 1,
                    sign_in_generation: 1,
                    ..pair
                }
            );
            delete_pair_under_lock("test", "kind", &stable, &current, &host.publication).unwrap();
            let values = host.values.lock().unwrap();
            assert!(!values.contains_key(OAUTH_PAIR_FIELD));
            assert_eq!(
                values.get(OAUTH_PAIR_GENERATION_FIELD),
                Some(&SecretBytes(b"1".to_vec()))
            );
            drop(values);
            assert_eq!(
                *host.calls.lock().unwrap(),
                [
                    "lock:kind:stable:0",
                    "get:true",
                    "get:true",
                    "put:true",
                    "lock:kind:stable:0",
                    "get:true",
                    "get:true",
                    "put:true",
                    "oauth_pair:true",
                    "refresh_token:true",
                    "identity_binding:true",
                ]
            );
            assert!(host.publication.try_lock().is_ok());
        }
    }

    fn request(display_name: &str, pairs: &[(&str, ConfigValue)]) -> ConnectionRequest {
        ConnectionRequest {
            backend_kind: "nucleus".into(),
            config: pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), value.clone()))
                .collect::<HashMap<_, _>>(),
            credentials: SecretBundle::default(),
            persist: false,
            display_name: Some(display_name.into()),
        }
    }

    #[test]
    fn conn_id_from_request_is_stable_across_config_order() {
        let a = request(
            "alice",
            &[
                ("server", ConfigValue::String("nucleus.example".into())),
                ("use_lft", ConfigValue::Bool(true)),
            ],
        );
        let b = request(
            "alice",
            &[
                ("use_lft", ConfigValue::Bool(true)),
                ("server", ConfigValue::String("nucleus.example".into())),
            ],
        );
        assert_eq!(conn_id_from_request(&a), conn_id_from_request(&b));
    }

    #[test]
    fn conn_id_from_request_scopes_same_endpoint_by_connection_identity() {
        let alice = request(
            "alice",
            &[("server", ConfigValue::String("nucleus.example".into()))],
        );
        let bob = request(
            "bob",
            &[("server", ConfigValue::String("nucleus.example".into()))],
        );
        assert_ne!(conn_id_from_request(&alice), conn_id_from_request(&bob));
    }

    #[test]
    fn conn_id_from_request_has_unambiguous_field_framing() {
        let embedded = request(
            "alice\nendpoint=S:e",
            &[("server", ConfigValue::String("srv".into()))],
        );
        let split = request(
            "alice",
            &[
                ("endpoint", ConfigValue::String("e".into())),
                ("server", ConfigValue::String("srv".into())),
            ],
        );
        assert_ne!(
            conn_id_from_request(&embedded),
            conn_id_from_request(&split)
        );

        let embedded_value = request("alice", &[("a", ConfigValue::String("x\nb=S:y".into()))]);
        let split_value = request(
            "alice",
            &[
                ("a", ConfigValue::String("x".into())),
                ("b", ConfigValue::String("y".into())),
            ],
        );
        assert_ne!(
            conn_id_from_request(&embedded_value),
            conn_id_from_request(&split_value)
        );
    }

    #[test]
    fn conn_id_from_request_includes_config_but_excludes_credentials_and_persist() {
        let mut base = request(
            "alice",
            &[("server", ConfigValue::String("nucleus.example".into()))],
        );
        let mut rotated = base.clone();
        rotated.persist = true;
        rotated.credentials.fields.insert(
            "api_token".into(),
            SecretValue::Bytes(SecretBytes(b"rotated".to_vec())),
        );
        assert_eq!(conn_id_from_request(&base), conn_id_from_request(&rotated));

        let mut different_value = base.clone();
        different_value
            .config
            .insert("server".into(), ConfigValue::String("other.example".into()));
        assert_ne!(
            conn_id_from_request(&base),
            conn_id_from_request(&different_value)
        );

        base.config
            .insert("mode".into(), ConfigValue::String("1".into()));
        let mut different_type = base.clone();
        different_type
            .config
            .insert("mode".into(), ConfigValue::Int(1));
        assert_ne!(
            conn_id_from_request(&base),
            conn_id_from_request(&different_type)
        );
    }

    #[test]
    fn conn_id_from_url_uses_canonical_origin_and_path() {
        let id = conn_id_from_url("https://storage.example.com/discovery");
        // Fully-qualified: scheme + host + known-default port + path.
        assert_eq!(id.0, "https://storage.example.com:443/discovery");
    }

    #[test]
    fn conn_id_from_url_distinguishes_port_scheme_and_path() {
        // The whole point of the canonical key: distinct connections that share
        // only a hostname must NOT collide on one stored secret.
        let a = conn_id_from_url("https://host.example.com:8443/tenant-a");
        let b = conn_id_from_url("https://host.example.com:9443/tenant-a");
        let c = conn_id_from_url("https://host.example.com:8443/tenant-b");
        let d = conn_id_from_url("http://host.example.com/tenant-a");
        assert_ne!(a.0, b.0, "different ports must not collide");
        assert_ne!(a.0, c.0, "different paths must not collide");
        assert_ne!(a.0, d.0, "different schemes must not collide");
    }

    #[test]
    fn conn_id_from_url_normalizes_default_port_and_trailing_slash() {
        // https default port and a trailing slash normalize away so the same
        // logical endpoint spelled two ways maps to one key.
        assert_eq!(
            conn_id_from_url("https://h.example.com/d").0,
            conn_id_from_url("https://h.example.com:443/d/").0,
        );
    }

    #[test]
    fn conn_id_from_url_distinguishes_query() {
        // Discovery URLs differing only by query (e.g. a tenant selector) must
        // not collapse onto one key.
        assert_ne!(
            conn_id_from_url("https://h.example.com/d?tenant=a").0,
            conn_id_from_url("https://h.example.com/d?tenant=b").0,
        );
    }

    #[test]
    fn conn_id_from_url_and_client_distinguishes_client() {
        // Same discovery URL, different OIDC client → distinct keys: a
        // shared key would let one client's persist clobber the other's token.
        let a = conn_id_from_url_and_client("https://h.example.com/d", "client-a");
        let b = conn_id_from_url_and_client("https://h.example.com/d", "client-b");
        assert_ne!(a.0, b.0, "different clients must not share a stored secret");
        assert!(a.0.starts_with("https://h.example.com:443/d#"));
        // An empty client name leaves the bare origin key unchanged.
        assert_eq!(
            conn_id_from_url_and_client("https://h.example.com/d", "").0,
            conn_id_from_url("https://h.example.com/d").0,
        );
    }

    #[test]
    fn conn_id_from_url_falls_back_to_raw_when_unparseable() {
        let id = conn_id_from_url("not a url");
        assert_eq!(id.0, "not a url");
    }

    #[test]
    fn oauth_bundle_round_trips_optional_fields() {
        let now = SystemTime::now();
        let bundle = oauth_bundle("AT", Some("RT"), Some(now));
        match bundle.fields.get("oauth").unwrap() {
            SecretValue::OAuthToken {
                token,
                refresh,
                expires_at,
            } => {
                assert_eq!(token.0, b"AT");
                assert_eq!(refresh.as_ref().unwrap().0, b"RT");
                assert_eq!(*expires_at, Some(now));
            }
            _ => panic!("expected OAuthToken"),
        }
    }

    #[test]
    fn oauth_bundle_omits_refresh_when_none() {
        let bundle = oauth_bundle("AT", None, None);
        match bundle.fields.get("oauth").unwrap() {
            SecretValue::OAuthToken {
                refresh,
                expires_at,
                ..
            } => {
                assert!(refresh.is_none());
                assert!(expires_at.is_none());
            }
            _ => panic!("expected OAuthToken"),
        }
    }
}
