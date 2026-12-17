// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The credential authority: the one documented read path for the access
//! tokens a stack's connections hold.
//!
//! The process that registers the auth substrate is the stack owner. When it
//! registers the substrate through [`init_auth_substrate_with_authority`], it
//! receives a [`CredentialAuthority`], minted at most once per process and only
//! when no substrate existed yet. Holding it, the owner can read a
//! connection's current access token ([`CredentialAuthority::token_for`]) and
//! watch token changes ([`CredentialAuthority::watch_tokens`]) so it can hand
//! the token to a component that talks to the same realm (a live-edit client,
//! for example) without a second sign-in. The language bindings expose none of
//! this.
//!
//! Token changes reach the host through the plugin ABI's `token_rotated`
//! callback, which every plugin in the process shares; an in-process broadcast channel
//! carries them to the watchers.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use futures::StreamExt;
use ovstorage_plugin::{
    AccessToken, CancellationToken, ConnectionChange, ConnectionId, ConnectionKey, Error,
    ErrorCode, Extensions, Layer, Request, Result, SecretBytes, TokenChange, TokenChangeReason,
    normalize_realm,
};
use tokio::sync::broadcast;

static ISSUED: AtomicBool = AtomicBool::new(false);

/// Every `token_rotated` report from every plugin in the process.
static TOKEN_CHANGES: LazyLock<broadcast::Sender<TokenChange>> =
    LazyLock::new(|| broadcast::channel(1024).0);

/// Fan one plugin report out to the watchers. Never blocks and never calls
/// back into a plugin.
pub(crate) fn publish_token_change(change: TokenChange) {
    let _ = TOKEN_CHANGES.send(change);
}

/// The stack owner's capability to read access tokens. Minted at most once
/// per process by [`init_auth_substrate_with_authority`]; it is neither
/// `Clone` nor constructible elsewhere.
#[derive(Debug)]
pub struct CredentialAuthority {
    _private: (),
}

/// [`crate::init_auth_substrate`] that also mints the process's
/// [`CredentialAuthority`].
///
/// Returns `Ok(Some(authority))` from the first call that creates the
/// substrate. Returns `Ok(None)` — the C API's `AlreadyInitialized` — when a
/// substrate already exists, whether an earlier
/// [`crate::init_auth_substrate`], a binding's default initialization, or an
/// earlier call to this function created it, and when the authority was
/// already minted. The idempotent no-op path never mints one.
///
/// # Errors
///
/// Path-resolution and substrate-registration errors from
/// [`crate::init_auth_substrate`] propagate when this call creates the
/// substrate. Opening it can fail with [`ErrorCode::StateRootUnavailable`] or
/// [`ErrorCode::Transient`], but those failures are deferred until a
/// credentialed stack is built, a later secret write, or refresh-lock
/// acquisition.
pub fn init_auth_substrate_with_authority(
    auth_dir: Option<&Path>,
) -> Result<Option<CredentialAuthority>> {
    if !crate::create_auth_substrate_if_absent(auth_dir)? {
        return Ok(None);
    }
    if ISSUED.swap(true, Ordering::SeqCst) {
        return Ok(None);
    }
    Ok(Some(CredentialAuthority { _private: () }))
}

/// Which connection's token to read or watch. Name a connection with
/// `owning_target` and `connection_id`, or a realm with `realm`; a realm that
/// accompanies a connection must be that connection's realm.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenSelector {
    pub owning_target: Option<String>,
    pub connection_id: Option<ConnectionId>,
    pub realm: Option<String>,
}

/// A connection's current access token, as
/// [`CredentialAuthority::token_for`] returns it. `Debug` redacts the token.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorityAccessToken {
    pub realm: Option<String>,
    pub owning_target: String,
    pub connection_id: ConnectionId,
    pub access_token: SecretBytes,
    pub expires_at: Option<SystemTime>,
    pub generation: u64,
}

impl std::fmt::Debug for AuthorityAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityAccessToken")
            .field("realm", &self.realm)
            .field("owning_target", &self.owning_target)
            .field("connection_id", &self.connection_id)
            .field("access_token", &self.access_token)
            .field("expires_at", &self.expires_at)
            .field("generation", &self.generation)
            .finish()
    }
}

/// One token change, as [`CredentialAuthority::watch_tokens`] delivers it.
/// Carries no token bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenChanged {
    pub realm: Option<String>,
    pub owning_target: String,
    pub connection_id: ConnectionId,
    pub expires_at: Option<SystemTime>,
    pub generation: u64,
    pub reason: TokenChangeReason,
}

/// Stream of [`TokenChanged`] events. An `Err` item with
/// [`ErrorCode::Transient`] reports that the watcher fell behind and missed
/// events; re-read the tokens it cares about with
/// [`CredentialAuthority::token_for`].
pub type TokenChangeStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<TokenChanged>> + Send>>;

fn ambiguous_realm(realm: &str) -> Error {
    Error::new(
        ErrorCode::Conflict,
        format!("AmbiguousRealm: several connections serve realm {realm:?}"),
    )
}

type RealmMap = HashMap<(String, ConnectionId), Option<String>>;

/// The `(target, id) -> realm` view of a layer's connections.
async fn connection_realms(
    layer: &dyn Layer,
    cancel: Option<CancellationToken>,
) -> Result<RealmMap> {
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), cancel)
        .await?;
    let owned = layer.owned_targets();
    let sole = ovstorage_plugin::sole_owning_target(&owned);
    Ok(snapshot
        .connections
        .into_iter()
        .filter_map(|connection| {
            let target = connection.owning_target.clone().or_else(|| sole.clone())?;
            let realm = connection
                .realm
                .as_deref()
                .and_then(|realm| normalize_realm(realm).ok());
            Some(((target, connection.id), realm))
        })
        .collect())
}

impl CredentialAuthority {
    /// The access token the selected connection of `layer` holds.
    ///
    /// By connection, asks the owning layer directly. By realm, picks the one
    /// connection whose realm normalizes to the selector's. Refreshes a token
    /// inside the owning plugin's skew first. Never returns refresh material
    /// and never starts a sign-in.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — the selector names neither a
    ///   complete connection key nor a realm, or the realm is malformed.
    /// - [`ErrorCode::AuthRequired`] — the connection is parked awaiting
    ///   sign-in.
    /// - [`ErrorCode::Unsupported`] — its credential is not an access token.
    /// - [`ErrorCode::NotFound`] — no such connection, or no connection
    ///   serves the realm.
    /// - [`ErrorCode::Conflict`] (`AmbiguousRealm`) — several connections
    ///   serve the realm.
    pub async fn token_for(
        &self,
        layer: &dyn Layer,
        selector: &TokenSelector,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthorityAccessToken> {
        let wanted_realm = selector.realm.as_deref().map(normalize_realm).transpose()?;
        let realms = connection_realms(layer, cancel.clone()).await?;
        let key = match (&selector.owning_target, &selector.connection_id) {
            (Some(target), Some(id)) => ConnectionKey {
                target: target.clone(),
                id: id.clone(),
            },
            (None, None) => {
                let Some(realm) = wanted_realm.as_deref() else {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "a token selector names a connection (owning_target and \
                         connection_id) or a realm",
                    ));
                };
                let mut serving = realms
                    .iter()
                    .filter(|(_, candidate)| candidate.as_deref() == Some(realm));
                let Some(((target, id), _)) = serving.next() else {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        format!("no connection serves realm {realm:?}"),
                    ));
                };
                if serving.next().is_some() {
                    return Err(ambiguous_realm(realm));
                }
                ConnectionKey {
                    target: target.clone(),
                    id: id.clone(),
                }
            }
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "a token selector that names a connection sets both owning_target \
                     and connection_id",
                ));
            }
        };
        let realm = realms
            .get(&(key.target.clone(), key.id.clone()))
            .cloned()
            .flatten();
        if let Some(wanted) = &wanted_realm
            && realm.as_ref() != Some(wanted)
        {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("the selected connection does not serve realm {wanted:?}"),
            ));
        }
        let AccessToken {
            access_token,
            expires_at,
            generation,
        } = layer
            .current_access_token(Request::new(key.clone()), cancel)
            .await?;
        Ok(AuthorityAccessToken {
            realm,
            owning_target: key.target,
            connection_id: key.id,
            access_token,
            expires_at,
            generation,
        })
    }

    /// Watch token changes of `layer`'s connections that match `selector`
    /// (`None`: every connection). Events carry no token bytes.
    ///
    /// Each event carries the realm the owning layer reported with the
    /// change. A connection's realm is fixed for its id (a connection that
    /// signs in to another realm is another connection, with a fresh id), so
    /// a revocation carries the removed connection's realm even when its
    /// successor in another realm is already listed. A report for a connection the
    /// watcher has not seen yet (its `Added` row can trail the report through
    /// the wrappers' update streams) re-lists the layer's connections once
    /// before it is judged foreign.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — the selector's realm is malformed.
    /// - The errors of [`Layer::list_connections`] when the layer cannot
    ///   enumerate its connections.
    pub async fn watch_tokens(
        &self,
        layer: ovstorage_plugin::LayerHandle,
        selector: Option<TokenSelector>,
    ) -> Result<TokenChangeStream> {
        let selector = selector.unwrap_or_default();
        let wanted_realm = selector.realm.as_deref().map(normalize_realm).transpose()?;
        // Subscribe before the snapshot so no report between the two is lost.
        let receiver = TOKEN_CHANGES.subscribe();
        let (snapshot, updates) = layer.list_connections(&Extensions::default(), None).await?;
        let sole = ovstorage_plugin::sole_owning_target(&layer.owned_targets());
        let mut state = WatchState {
            receiver,
            updates,
            members: HashSet::new(),
            sole,
            layer,
            selector,
            wanted_realm,
        };
        for connection in snapshot.connections {
            state.record(connection);
        }
        Ok(Box::pin(futures::stream::unfold(state, next_change)))
    }
}

struct WatchState {
    receiver: broadcast::Receiver<TokenChange>,
    updates: Option<ovstorage_plugin::ConnectionUpdateStream>,
    /// The connection keys of the watched layer. A key stays a member after
    /// its removal, so the revocation that follows is still delivered.
    members: HashSet<(String, ConnectionId)>,
    sole: Option<String>,
    layer: ovstorage_plugin::LayerHandle,
    selector: TokenSelector,
    wanted_realm: Option<String>,
}

impl WatchState {
    fn record(&mut self, connection: ovstorage_plugin::Connection) {
        if let Some(target) = connection
            .owning_target
            .clone()
            .or_else(|| self.sole.clone())
        {
            self.members.insert((target, connection.id));
        }
    }

    /// Whether `key` belongs to the watched layer, re-listing the layer once
    /// when the watcher has not seen it (its `Added` row can trail the report
    /// through the wrappers' update streams).
    async fn is_member(&mut self, key: &(String, ConnectionId)) -> bool {
        if self.members.contains(key) {
            return true;
        }
        if let Ok(listed) = connection_realms(&*self.layer, None).await {
            self.members.extend(listed.into_keys());
        }
        self.members.contains(key)
    }

    fn matches(&self, key: &(String, ConnectionId), realm: &Option<String>) -> bool {
        self.selector
            .owning_target
            .as_ref()
            .is_none_or(|target| *target == key.0)
            && self
                .selector
                .connection_id
                .as_ref()
                .is_none_or(|id| *id == key.1)
            && self
                .wanted_realm
                .as_ref()
                .is_none_or(|wanted| realm.as_ref() == Some(wanted))
    }
}

async fn next_change(mut state: WatchState) -> Option<(Result<TokenChanged>, WatchState)> {
    loop {
        let change = tokio::select! {
            biased;
            update = async {
                match state.updates.as_mut() {
                    Some(updates) => updates.next().await,
                    None => std::future::pending().await,
                }
            } => {
                match update {
                    // Removed rows stay members, so the revocation that
                    // follows a removal is still delivered.
                    Some(Ok(ConnectionChange::Added(connection) | ConnectionChange::Updated(connection))) => {
                        state.record(connection);
                    }
                    Some(_) => {}
                    None => state.updates = None,
                }
                continue;
            }
            change = state.receiver.recv() => change,
        };
        let change = match change {
            Ok(change) => change,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                return Some((
                    Err(Error::new(
                        ErrorCode::Transient,
                        format!("token watcher fell behind and missed {missed} events"),
                    )),
                    state,
                ));
            }
            Err(broadcast::error::RecvError::Closed) => return None,
        };
        let key = (change.key.target.clone(), change.key.id.clone());
        if !state.is_member(&key).await {
            // Not a connection of this layer.
            continue;
        }
        // The report carries the realm of the connection instance it belongs
        // to, so a revocation keeps its incumbent's realm whatever the
        // listing shows by the time it is delivered.
        let realm = change
            .realm
            .as_deref()
            .and_then(|realm| normalize_realm(realm).ok());
        if !state.matches(&key, &realm) {
            continue;
        }
        let event = TokenChanged {
            realm,
            owning_target: key.0,
            connection_id: key.1,
            expires_at: change.expires_at,
            generation: change.generation,
            reason: change.reason,
        };
        return Some((Ok(event), state));
    }
}

/// Decode one `token_rotated` report. Shared by the host callback and tests.
pub(crate) fn token_change_from_parts(
    target: String,
    id: String,
    realm: Option<String>,
    generation: u64,
    expires_at_unix_nanos: u64,
    reason: u32,
) -> TokenChange {
    TokenChange {
        key: ConnectionKey {
            target,
            id: ConnectionId(id),
        },
        realm,
        generation,
        expires_at: (expires_at_unix_nanos != 0).then(|| {
            SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(expires_at_unix_nanos)
        }),
        reason: if reason == ovstorage_plugin::ffi::TokenChangeReasonV1::Rotated as u32 {
            TokenChangeReason::Rotated
        } else {
            TokenChangeReason::Revoked
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use ovstorage_plugin::{
        Capabilities, Connection, ConnectionAuthState, ConnectionSnapshot, ConnectionSource,
        ConnectionUpdateStream, LayerKindDescriptor, LayerType, UserMetadata,
    };

    /// A layer whose listing the test edits, with an update stream it feeds.
    struct ListedLayer {
        rows: Mutex<Vec<Connection>>,
        updates: Mutex<Option<ConnectionUpdateStream>>,
    }

    fn row(target: &str, id: &str, realm: &str) -> Connection {
        Connection {
            id: ConnectionId(id.into()),
            backend_kind: "listed".into(),
            display_name: id.into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: Some(target.into()),
            access_mode: None,
            visible: None,
            realm: Some(realm.into()),
        }
    }

    #[async_trait::async_trait]
    impl Layer for ListedLayer {
        fn name(&self) -> &str {
            "listed"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            LayerKindDescriptor {
                kind: "listed".into(),
                layer_type: LayerType::Backend,
                display_name: "listed".into(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: true,
                auth_capable: false,
                supports_user_metadata: false,
            }
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            Ok((
                ConnectionSnapshot {
                    connections: self.rows.lock().unwrap().clone(),
                    updates: true,
                },
                self.updates.lock().unwrap().take(),
            ))
        }
    }

    fn report(target: &str, id: &str, realm: &str, generation: u64, reason: TokenChangeReason) {
        publish_token_change(TokenChange {
            key: ConnectionKey {
                target: target.into(),
                id: ConnectionId(id.into()),
            },
            realm: Some(realm.into()),
            generation,
            expires_at: None,
            reason,
        });
    }

    async fn next(stream: &mut TokenChangeStream) -> TokenChanged {
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("an event in time")
            .expect("the watch stays open")
            .expect("no lag")
    }

    async fn realm_watch(
        authority: &CredentialAuthority,
        layer: &Arc<ListedLayer>,
        realm: &str,
    ) -> TokenChangeStream {
        authority
            .watch_tokens(
                layer.clone(),
                Some(TokenSelector {
                    realm: Some(realm.into()),
                    ..TokenSelector::default()
                }),
            )
            .await
            .unwrap()
    }

    /// Every event keeps the realm of the connection it belongs to, even when
    /// all of them are queued before the watch is polled: c1 is removed from
    /// the old realm and succeeded by c3 in the new one (a connection's realm
    /// is fixed for its id), with another key's rotation queued first.
    #[tokio::test]
    async fn queued_reports_keep_the_realm_of_their_connection() {
        let target = "watch-queued-realms";
        let old = "nucleus:old.example/";
        let new = "nucleus:new.example/";
        let other = "nucleus:other.example/";
        let (updates_tx, updates_rx) = futures::channel::mpsc::unbounded();
        let layer = Arc::new(ListedLayer {
            rows: Mutex::new(vec![row(target, "c1", old), row(target, "c2", other)]),
            updates: Mutex::new(Some(Box::pin(updates_rx))),
        });
        let authority = CredentialAuthority { _private: () };
        let mut all = authority.watch_tokens(layer.clone(), None).await.unwrap();
        let mut by_old = realm_watch(&authority, &layer, old).await;
        let mut by_new = realm_watch(&authority, &layer, new).await;

        // Everything happens before any watch is polled.
        report(target, "c2", other, 1, TokenChangeReason::Rotated);
        *layer.rows.lock().unwrap() = vec![row(target, "c2", other)];
        updates_tx
            .unbounded_send(Ok(ConnectionChange::Removed {
                id: ConnectionId("c1".into()),
            }))
            .unwrap();
        report(target, "c1", old, 2, TokenChangeReason::Revoked);
        let successor = row(target, "c3", new);
        layer.rows.lock().unwrap().push(successor.clone());
        updates_tx
            .unbounded_send(Ok(ConnectionChange::Added(successor)))
            .unwrap();
        report(target, "c3", new, 1, TokenChangeReason::Rotated);

        let events = [
            next(&mut all).await,
            next(&mut all).await,
            next(&mut all).await,
        ];
        let seen: Vec<_> = events
            .iter()
            .map(|e| (e.connection_id.0.as_str(), e.generation, e.realm.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                ("c2", 1, Some(other)),
                ("c1", 2, Some(old)),
                ("c3", 1, Some(new))
            ]
        );
        let revoked = next(&mut by_old).await;
        assert_eq!(
            (revoked.generation, revoked.reason),
            (2, TokenChangeReason::Revoked)
        );
        let rotated = next(&mut by_new).await;
        assert_eq!(
            (rotated.generation, rotated.reason),
            (1, TokenChangeReason::Rotated)
        );
        // Neither realm watch receives the other connection's event.
        for watch in [&mut by_old, &mut by_new] {
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), watch.next())
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn unknown_reasons_decode_as_revoked() {
        let change = token_change_from_parts("t".into(), "c".into(), None, 3, 0, 7);
        assert_eq!(change.reason, TokenChangeReason::Revoked);
        assert_eq!(change.expires_at, None);
        let change = token_change_from_parts("t".into(), "c".into(), None, 1, 1_000_000_000, 0);
        assert_eq!(change.reason, TokenChangeReason::Rotated);
        assert_eq!(
            change.expires_at,
            Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
        );
    }
}
