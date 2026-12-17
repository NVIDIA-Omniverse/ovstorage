// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The `signed_in_fallback = ["omniverse"]` grant supplies a hidden, marked
//! `omniverse:///` root for addresses that miss every configured connection.
//! It grants read-only access and refuses mutations and directory watches.
//!
//! On first touch, the layer's mint registers one hidden connection for the
//! server in its own [`ConnectionSet`]. The bounded [`FallbackCache`] shares
//! that session across callers. The host drives sign-in through
//! `authenticate_connection`, just as it does for a configured connection.
//! The stored credential uses the same stable ID as an identical
//! `server = <host>` connection, so a previously signed-in server can resume
//! without a prompt. LRU eviction unregisters the connection and preserves
//! that credential. A refused, failed or cancelled sign-in backs off reads for
//! one minute, during which they fail with `CredentialUnavailable`.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ovstorage_plugin::connection::ConnectionSet;
use ovstorage_plugin::fallback::{
    signed_in_fallback_mutation_refused, signed_in_scheme_fallback_root,
};
use ovstorage_plugin::fallback_cache::{FallbackCache, FallbackMint};
use ovstorage_plugin::instance_metadata::refuse_instance_metadata;
use ovstorage_plugin::{
    BackendId, CancellationToken, ConfigValue, ConnectionAuthState, ConnectionId,
    ConnectionRequest, Error, ErrorCode, LayerConfig, Result, RootInfo, SecretBundle, Url, address,
    bail_if_cancelled,
};
use parking_lot::Mutex;

use crate::backend::spi::native_capabilities;
use crate::config::{NucleusConfig, SignedInFallbackPolicy};
use crate::driver::NucleusDriver;
use crate::layer::NucleusInstance;

pub(crate) const SCHEME: &str = crate::address::NUCLEUS_SCHEME;
const SIGN_IN_BACKOFF: Duration = Duration::from_secs(60);
const REFUSAL_CACHE_BOUND: usize = 4_096;

pub(crate) struct NucleusFallback {
    root: RootInfo,
    cache: FallbackCache<String, NucleusInstance>,
    refused: Arc<Mutex<HashMap<String, Instant>>>,
    removing: Mutex<HashMap<String, usize>>,
    servers: Arc<Mutex<HashMap<ConnectionId, String>>>,
    connection_set: Arc<ConnectionSet<NucleusDriver>>,
}

pub(crate) struct PendingRemoval {
    fallback: Arc<NucleusFallback>,
    server: String,
}

impl PendingRemoval {
    /// Retire registrations from an already admitted mint before the credential
    /// purge checks for live siblings. The reservation prevents another mint.
    pub(crate) async fn drain_mint(self) -> Self {
        let fallback = &self.fallback;
        fallback.cache.wait_for_mint(&self.server).await;
        {
            let mut servers = fallback.servers.lock();
            fallback.cache.evict(&self.server);
            servers.retain(|id, server| {
                if server != &self.server {
                    return true;
                }
                // A concurrent LRU eviction may already have unregistered this ID.
                let _ = fallback.connection_set.unregister_connection_now(id);
                false
            });
        }
        self
    }
}

impl Drop for PendingRemoval {
    fn drop(&mut self) {
        let mut removing = self.fallback.removing.lock();
        let count = removing.get_mut(&self.server).expect("reserved removal");
        *count -= 1;
        if *count == 0 {
            removing.remove(&self.server);
        }
    }
}

impl NucleusFallback {
    pub(crate) fn new(
        policy: SignedInFallbackPolicy,
        layer_kind: &str,
        icon: Option<Vec<u8>>,
        connection_set: Arc<ConnectionSet<NucleusDriver>>,
    ) -> Result<Self> {
        let root = signed_in_scheme_fallback_root(SCHEME, layer_kind, native_capabilities(), icon)?;
        let servers = Arc::new(Mutex::new(HashMap::new()));
        let evicted_servers = Arc::clone(&servers);
        let refused = Arc::new(Mutex::new(HashMap::new()));
        let evicted_refusals = Arc::clone(&refused);
        let set = Arc::clone(&connection_set);
        let cache = FallbackCache::new(policy.max_sessions, policy.mints_per_minute)
            .with_budget_message("signed-in fallback mint budget exhausted")
            .with_evict_hook(move |server: String, victim: Arc<NucleusInstance>| {
                let id = &victim.connection_id;
                tracing::info!(target: "ovstorage.fallback", %server, connection_id = %id.0,
                    "evicting Nucleus fallback connection");
                let mut servers = evicted_servers.lock();
                let mut refused = evicted_refusals.lock();
                match set.unregister_connection_with_auth_state(id) {
                    Ok((_, Some(start))) => record_refusal(&mut refused, &server, start),
                    Ok((
                        ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous,
                        _,
                    )) => {
                        refused.remove(&server);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::info!(target: "ovstorage.fallback", connection_id = %id.0, %error,
                            "could not unregister evicted Nucleus connection");
                    }
                }
                servers.remove(id);
            });
        Ok(Self {
            root,
            cache,
            refused,
            removing: Mutex::new(HashMap::new()),
            servers,
            connection_set,
        })
    }

    pub(crate) fn root(&self) -> &RootInfo {
        &self.root
    }

    fn validate_authority(url: &Url) -> Result<()> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "a signed-in Nucleus fallback address cannot contain userinfo",
            ));
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "an omniverse:// address names no server",
            ));
        }
        Ok(())
    }

    pub(crate) fn server_of(url: &Url) -> Result<String> {
        Self::validate_authority(url)?;
        crate::address::server_from_authority(url)
    }

    pub(crate) fn node_root(url: &Url) -> Result<Url> {
        let server = Self::server_of(url)?;
        address::parse(&format!("{SCHEME}://{server}/"))
    }

    pub(crate) fn refuse_mutation(&self, url: &Url) -> Error {
        match Self::node_root(url) {
            Ok(root) => signed_in_fallback_mutation_refused(SCHEME, &root),
            Err(error) => error,
        }
    }

    pub(crate) fn backend_id(server: &str, counter: u64) -> BackendId {
        BackendId(format!("nucleus-fallback:{server}:{counter}"))
    }

    pub(crate) fn connection_request(server: &str) -> ConnectionRequest {
        ConnectionRequest {
            backend_kind: crate::address::NUCLEUS_KIND.into(),
            config: LayerConfig::from([("server".into(), ConfigValue::String(server.to_owned()))]),
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        }
    }

    pub(crate) async fn instance_for<F, Fut>(
        &self,
        url: &Url,
        cancel: Option<CancellationToken>,
        mint: F,
    ) -> Result<Arc<NucleusInstance>>
    where
        F: FnOnce(String, FallbackMint) -> Fut,
        Fut: Future<Output = Result<NucleusInstance>>,
    {
        bail_if_cancelled(&cancel)?;
        Self::validate_authority(url)?;
        let server = crate::address::parse_nucleus_address(url)?.server;
        let instance = self.cache.get(&server);
        self.check_refusal(&server, instance.as_deref())?;
        self.check_pending_removal(&server)?;
        if let Some(instance) = instance {
            return Ok(instance);
        }
        let node_root = address::parse(&format!("{SCHEME}://{server}/"))?;
        refuse_instance_metadata(&node_root)?;
        // The WebSocket discovery URL normalizes additional IP spellings.
        let discovery = address::parse(&nucleus_discovery::discovery_url(&server))?;
        refuse_instance_metadata(&discovery)?;
        self.cache
            .get_or_mint_with_claim_if(
                server.clone(),
                cancel.as_ref(),
                |key| {
                    self.check_pending_removal(key)?;
                    self.check_refusal(key, None)
                },
                |claim| async move {
                    let instance = mint(server.clone(), claim).await?;
                    if let Err(error) = self.check_pending_removal(&server) {
                        self.connection_set
                            .unregister_connection_now(&instance.connection_id)?;
                        return Err(error);
                    }
                    // Index inside the claim: once the cache publishes the instance,
                    // another mint may immediately evict it and forget its ID.
                    self.servers
                        .lock()
                        .insert(instance.connection_id.clone(), server);
                    Ok(instance)
                },
            )
            .await
    }

    fn reserve_removal(self: &Arc<Self>, server: String) -> PendingRemoval {
        *self.removing.lock().entry(server.clone()).or_default() += 1;
        PendingRemoval {
            fallback: Arc::clone(self),
            server,
        }
    }

    /// Reserve the server until explicit removal finishes its credential cleanup.
    pub(crate) fn begin_removal(
        self: &Arc<Self>,
        id: &ConnectionId,
        configured: Option<&NucleusConfig>,
    ) -> Result<Option<PendingRemoval>> {
        if let Some(config) = configured {
            return Ok(Some(self.reserve_removal(config.server.clone())));
        }
        let Some(server) = self.server_for(id) else {
            return Ok(None);
        };
        let removal = self.reserve_removal(server);
        // An LRU victim can still be registered while its hook runs. Its
        // successor may already hold a mint claim under the same stable ID.
        if self.evict_connection(id).is_none() {
            return Err(Error::new(
                ErrorCode::NotFound,
                "the Nucleus fallback connection has been retired",
            ));
        }
        Ok(Some(removal))
    }

    pub(crate) fn removal_pending(&self, server: &str) -> bool {
        self.removing.lock().contains_key(server)
    }

    pub(crate) fn check_pending_removal(&self, server: &str) -> Result<()> {
        if self.removal_pending(server) {
            return Err(Error::new(
                ErrorCode::Transient,
                format!("connection removal for {SCHEME}://{server}/ is pending"),
            )
            .with_next_action("retry after the connection removal finishes"));
        }
        Ok(())
    }

    pub(crate) fn finish_sign_in(&self, id: &ConnectionId, succeeded: bool) {
        // Serialize the backoff update with retirement of this ID. LRU eviction
        // removes the cached session first, and explicit removal unregisters it first.
        let servers = self.servers.lock();
        if let Some(server) = servers.get(id)
            && self
                .cache
                .get(server)
                .is_some_and(|session| &session.connection_id == id)
            && let Some((state, failed_at)) =
                self.connection_set.auth_state_with_interactive_failure(id)
        {
            // Iterators can deliver terminal events out of commit order. Under
            // the servers lock, only the currently committed outcome may update backoff.
            let authenticated = matches!(
                state,
                ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
            );
            if succeeded != authenticated {
                return;
            }
            if succeeded {
                self.clear_refusal(server);
            } else {
                record_refusal(
                    &mut self.refused.lock(),
                    server,
                    failed_at.unwrap_or_else(Instant::now),
                );
            }
        }
    }

    fn clear_refusal(&self, server: &str) {
        self.refused.lock().remove(server);
    }

    fn check_refusal(&self, server: &str, instance: Option<&NucleusInstance>) -> Result<()> {
        let now = tokio::time::Instant::now().into_std();
        match self.refusal_remaining(server, instance, now) {
            Some(remaining) => Err(recent_sign_in_refusal(server, remaining)),
            None => Ok(()),
        }
    }

    fn refusal_remaining(
        &self,
        server: &str,
        instance: Option<&NucleusInstance>,
        now: Instant,
    ) -> Option<Duration> {
        let mut refused = self.refused.lock();
        let state = instance.and_then(|instance| {
            self.connection_set
                .auth_state_with_interactive_failure(&instance.connection_id)
        });
        // A live failure takes effect in the same commit as its Updated event.
        // The per-server record retains the deadline across session retirement.
        let start = match state {
            Some((
                ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous,
                _,
            )) => {
                refused.remove(server);
                return None;
            }
            Some((_, Some(start))) => start,
            _ => *refused.get(server)?,
        };
        let elapsed = now.saturating_duration_since(start);
        if elapsed < SIGN_IN_BACKOFF {
            Some(SIGN_IN_BACKOFF - elapsed)
        } else {
            refused.remove(server);
            None
        }
    }

    pub(crate) fn server_for(&self, id: &ConnectionId) -> Option<String> {
        self.servers.lock().get(id).cloned()
    }

    pub(crate) fn cached_instance(&self, id: &ConnectionId) -> Option<Arc<NucleusInstance>> {
        self.cache
            .get(&self.server_for(id)?)
            .filter(|instance| &instance.connection_id == id)
    }

    pub(crate) fn ensure_resident(&self, id: &ConnectionId) -> Result<()> {
        if self.cached_instance(id).is_some() {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::Transient,
            "the signed-in Nucleus fallback session was retired during the operation",
        )
        .with_next_action("retry the operation to resolve the current connection"))
    }

    /// Explicit eviction transfers unregistration to the caller.
    pub(crate) fn evict_server(&self, server: &str) -> Option<Arc<NucleusInstance>> {
        let mut servers = self.servers.lock();
        let instance = self.cache.evict(&server.to_owned())?;
        servers.remove(&instance.connection_id);
        Some(instance)
    }

    pub(crate) fn evict_connection(&self, id: &ConnectionId) -> Option<Arc<NucleusInstance>> {
        let mut servers = self.servers.lock();
        let server = servers.get(id)?;
        // An LRU victim's hook may still be waiting to retire this ID
        // after the cache has admitted a new session for the same server.
        if &self.cache.get(server)?.connection_id != id {
            return None;
        }
        let instance = self.cache.evict(server)?;
        servers.remove(id);
        Some(instance)
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.len()
    }

    #[cfg(test)]
    pub(crate) fn cache_is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn full_expired_refusal_history(&self) -> (String, impl FnOnce() + '_) {
        let expired = tokio::time::Instant::now().into_std() - SIGN_IN_BACKOFF;
        let history: HashMap<_, _> = (0..REFUSAL_CACHE_BOUND)
            .map(|index| (format!("full-refusal-{index}.invalid"), expired))
            .collect();
        // Refresh the first entry in hash order so arbitrary eviction always loses it.
        let server = history.keys().next().unwrap().clone();
        (server, move || *self.refused.lock() = history)
    }
}

fn record_refusal(refused: &mut HashMap<String, Instant>, server: &str, start: Instant) {
    if tokio::time::Instant::now()
        .into_std()
        .saturating_duration_since(start)
        >= SIGN_IN_BACKOFF
    {
        refused.remove(server);
        return;
    }
    if refused.len() >= REFUSAL_CACHE_BOUND
        && !refused.contains_key(server)
        && let Some(victim) = refused
            .iter()
            .min_by_key(|(_, start)| **start)
            .map(|(server, _)| server.clone())
    {
        refused.remove(&victim);
    }
    refused.insert(server.to_owned(), start);
}

/// The error a read receives during the sign-in backoff.
///
/// The server has no signed-in session and the plugin obtains no credential
/// for it until the backoff ends, so the read fails with
/// `CredentialUnavailable` without contacting the server. That is an
/// authentication answer and never an outage: a byte cache placed directly
/// over this layer passes it through instead of serving cached content to a
/// connection that is not signed in, and a retry layer does not repeat the
/// read. A metadata cache between the two can answer the byte cache's stat
/// from a row it kept while the connection was signed in, and the byte cache
/// then serves the body it holds. The code is not `AuthRequired` or
/// `AuthExpired`, which hosts answer by starting a sign-in, the step the
/// backoff withholds. It has no canonical `ErrorContext`, so the error names
/// no connection to sign in to. It is raised before the session's credential
/// recovery runs, whose default classifier answers `CredentialUnavailable`
/// with a token refresh. The connection's `last_attempt` keeps the error of
/// the refused, failed or cancelled attempt itself.
fn recent_sign_in_refusal(server: &str, remaining: Duration) -> Error {
    let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
    let root = format!("{SCHEME}://{server}/");
    Error::new(ErrorCode::CredentialUnavailable, format!(
        "the sign-in for {root} was refused or failed recently; reads are not retried for another {seconds} s"
    )).with_next_action(format!(
        "retry after ~{seconds} s, sign in to the fallback connection explicitly, or add a connection for {root}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::fallback::{SCHEME_FALLBACK_METADATA_KEY, read_only_capabilities};
    use ovstorage_plugin::{AddressVisibility, RangeReadStrategy};

    fn fallback(policy: SignedInFallbackPolicy) -> NucleusFallback {
        NucleusFallback::new(
            policy,
            "nucleus",
            None,
            Arc::new(ConnectionSet::with_defaults()),
        )
        .unwrap()
    }

    #[test]
    fn the_scheme_root_is_hidden_signed_in_and_read_only() {
        let fallback = fallback(Default::default());
        let root = fallback.root();
        assert_eq!(root.root.as_str(), "omniverse:///");
        assert_eq!(root.visibility, AddressVisibility::Hidden);
        assert!(!root.visible);
        assert!(root.connection_id.is_none());
        assert_eq!(
            root.user_metadata[SCHEME_FALLBACK_METADATA_KEY],
            "signed-in"
        );
        assert_eq!(
            root.capabilities,
            read_only_capabilities(native_capabilities())
        );
        assert_eq!(root.range_read_strategy, RangeReadStrategy::Unsupported);
    }

    #[test]
    fn backend_ids_distinguish_successive_sessions_for_one_server() {
        assert_eq!(
            NucleusFallback::backend_id("node.invalid", 7).0,
            "nucleus-fallback:node.invalid:7"
        );
        assert_ne!(
            NucleusFallback::backend_id("node.invalid", 7),
            NucleusFallback::backend_id("node.invalid", 8)
        );
    }

    #[test]
    fn a_hostless_address_names_no_server() {
        for spelling in ["omniverse:///", "omniverse:///x", "omniverse://"] {
            let error = NucleusFallback::server_of(&address::parse(spelling).unwrap()).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(error.message(), "an omniverse:// address names no server");
        }
    }

    #[test]
    fn the_mutation_refusal_names_the_server_root_not_the_path() {
        let fallback = fallback(Default::default());
        let error = fallback.refuse_mutation(
            &address::parse("omniverse://NODE.invalid:3030/private/asset").unwrap(),
        );
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert_eq!(
            error.next_action(),
            Some("add a connection for omniverse://node.invalid:3030/ to modify it")
        );
        assert!(fallback.cache_is_empty());
    }

    #[test]
    fn a_refusal_is_remembered_for_the_backoff_and_then_forgotten() {
        let fallback = fallback(Default::default());
        let server = "refused.invalid";
        let start = Instant::now();
        record_refusal(&mut fallback.refused.lock(), server, start);
        assert_eq!(
            fallback.refusal_remaining(server, None, start),
            Some(SIGN_IN_BACKOFF)
        );
        let end = start + SIGN_IN_BACKOFF;
        let tick = Duration::from_nanos(1);
        assert_eq!(
            fallback.refusal_remaining(server, None, end - tick),
            Some(tick)
        );
        assert_eq!(fallback.refusal_remaining(server, None, end), None);
        assert!(!fallback.refused.lock().contains_key(server));
    }

    #[test]
    fn a_full_refusal_map_evicts_only_for_a_new_server() {
        let fallback = fallback(Default::default());
        for index in 0..REFUSAL_CACHE_BOUND {
            record_refusal(
                &mut fallback.refused.lock(),
                &index.to_string(),
                Instant::now(),
            );
        }
        record_refusal(&mut fallback.refused.lock(), "0", Instant::now());
        assert_eq!(fallback.refused.lock().len(), REFUSAL_CACHE_BOUND);
        record_refusal(&mut fallback.refused.lock(), "new.invalid", Instant::now());
        let refused = fallback.refused.lock();
        assert_eq!(refused.len(), REFUSAL_CACHE_BOUND);
        assert!(refused.contains_key("new.invalid"));
    }

    #[test]
    fn the_refusal_hint_rounds_the_wait_up() {
        for (millis, seconds) in [(1, 1), (1000, 1), (1001, 2)] {
            let error = recent_sign_in_refusal("node.invalid", Duration::from_millis(millis));
            assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
            assert!(!error.code().retryable());
            assert_eq!(error.context(), None, "the backoff names no connection");
            assert_eq!(
                error.message(),
                format!(
                    "the sign-in for omniverse://node.invalid/ was refused or failed recently; reads are not retried for another {seconds} s"
                )
            );
            assert_eq!(
                error.next_action().unwrap(),
                format!(
                    "retry after ~{seconds} s, sign in to the fallback connection explicitly, or add a connection for omniverse://node.invalid/"
                )
            );
        }
    }

    #[tokio::test]
    async fn a_cold_refusal_preserves_the_mint_budget() {
        let fallback = fallback(SignedInFallbackPolicy {
            max_sessions: 1,
            mints_per_minute: 1,
        });
        let url = address::parse("omniverse://refused.invalid/file").unwrap();
        record_refusal(
            &mut fallback.refused.lock(),
            "refused.invalid",
            Instant::now(),
        );
        let error = fallback
            .instance_for(&url, None, |_, _| async {
                panic!("refused host reached mint")
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
        fallback.clear_refusal("refused.invalid");
        let error = fallback
            .instance_for(&url, None, |_, _| async {
                Err(Error::new(ErrorCode::Cancelled, "mint was reached"))
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.code(), ErrorCode::Cancelled);
    }
}
