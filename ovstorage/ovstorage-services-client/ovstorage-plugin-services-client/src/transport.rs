// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! tonic Channel + per-service stub builders for the Omniverse Storage Service plugin.
//!
//! A deployment's services discovery publishes the gRPC services it serves by
//! fully-qualified name (FileObject, FileFolder, Capabilities, Metadata and
//! Versioning for storage; EventConsumer for the event-stream watch). Each
//! service may live on its own gRPC endpoint, so the transport resolves every
//! stub's service by name and caches one Channel per endpoint URL, built
//! lazily on first use: services published at one URL share a channel. The
//! auth interceptor is wrapped at stub-construction time so every RPC carries
//! the current bearer.
//!
//! A connection is located one of two ways, told apart by the scheme of its
//! configured URL (see [`crate::config::ServiceLocation`]):
//!
//! - **Discovery.** Services discovery (`/api/v2/services`, falling back to
//!   `/api/v1/services`) is itself auth-gated
//!   on Omniverse Storage Service deployments, so it cannot run while the
//!   connection scaffold is built — that step is deliberately network-free. The
//!   transport defers the fetch to the first `channel_for_service` call, by which
//!   point the bearer has been installed by the connection's auth bring-up.
//! - **Direct gRPC endpoint.** The configured address serves the storage
//!   services, and optional `notification_address` names the EventConsumer
//!   endpoint. No discovery fetch happens, and other services are refused. Such a deployment publishes no auth-config, so no grant
//!   of any kind runs here — the only bearer such a connection can hold is one
//!   the host supplies and replaces directly.
//!
//! A stack-wide product identity, when the host declared one, rides on every
//! request the transport makes: the sanitized `name/version` token is the
//! `User-Agent` of the shared HTTP client (services discovery, auth-config,
//! and every OIDC grant the driver runs through that client) and leads the
//! `user-agent` of every gRPC channel, ahead of tonic's own identification.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ovstorage_services_protos::nvidia::omniverse::notifications::consumer::v1beta::event_consumer_service_client::EventConsumerServiceClient;
use ovstorage_services_protos::nvidia::omniverse::storage::{
    capabilities::v1alpha::capabilities_service_client::CapabilitiesServiceClient,
    filefolder::v1alpha::file_folder_service_client::FileFolderServiceClient,
    fileobject::v1alpha::file_object_service_client::FileObjectServiceClient,
    metadata::v1alpha::metadata_service_client::MetadataServiceClient,
    versioning::v1alpha::versioning_service_client::VersioningServiceClient,
};
use futures::future::{BoxFuture, FutureExt, Shared};
use ovstorage_plugin::{AddressVisibility, Error, ErrorCode, Result, Url};
use tokio::sync::{Mutex, OnceCell};
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};

use crate::auth::{AuthorizationInterceptor, DiscoveryState};
use crate::config::ServiceLocation;
use crate::discovery::{
    ServiceEndpoint, fetch_services_document, find_grpc_endpoint_for_service, service_names,
};
use crate::root_services::RootServices;

#[derive(Clone)]
pub struct OmniverseStorageTransport {
    inner: Arc<TransportInner>,
}

struct TransportInner {
    location: ServiceLocation,
    auth_state: DiscoveryState,
    /// The sanitized stack product token, or `None` when the host declared no
    /// product name. Led into every gRPC channel's `user-agent` and into every
    /// redirect the backend hands the host to follow.
    product_token: Option<String>,
    /// The one HTTP client this connection makes its own requests with:
    /// services discovery here, auth-config and OIDC grants in the driver.
    /// Built once with the product token as its `User-Agent`, so no request
    /// path can construct a client that forgets it.
    http: reqwest::Client,
    /// Discovered services, fetched on the first `channel_for_service` call
    /// and reused for every subsequent lookup, with the services the
    /// connection's roots carry derived from the same document. `Arc`-shared
    /// so a [`OmniverseStorageTransport::probe_with_state`] sibling reuses the
    /// same discovered endpoints (and, in tests, the injected channel below)
    /// while reading its bearer from a different `auth_state`.
    discovered: Arc<OnceCell<Discovered>>,
    /// Channels by service and by endpoint URL. `tokio::sync::Mutex` rather
    /// than `OnceCell<HashMap>` so a slow `endpoint.connect()` for one
    /// endpoint doesn't serialise unrelated ones. `Arc`-shared with
    /// `probe_with_state` siblings (see `discovered`).
    channels: Arc<Mutex<ChannelCache>>,
    /// The connection's capability-probe slots. `Arc`-shared with
    /// `probe_with_state` siblings, so every discovery on the connection
    /// draws from the same limit.
    probe_slots: Arc<ProbeSlots>,
    /// The address space the connection add's credential validation listed,
    /// held for the add's own root discovery (see [`DiscoverySeed`]).
    /// Deliberately NOT shared with `probe_with_state` siblings: validation
    /// records it on the connection's own transport, and only that
    /// transport's bring-up can claim it.
    seeded_discovery: SeedSlot,
}

/// One limit per capability probe on a connection:
/// [`crate::setup::ROOT_PROBE_CONCURRENCY`] calls in flight at once, however
/// many discoveries run.
pub(crate) struct ProbeSlots {
    pub(crate) folder_mode: tokio::sync::Semaphore,
    pub(crate) optimistic_locking: tokio::sync::Semaphore,
}

impl Default for ProbeSlots {
    fn default() -> Self {
        Self {
            folder_mode: tokio::sync::Semaphore::new(crate::setup::ROOT_PROBE_CONCURRENCY),
            optimistic_locking: tokio::sync::Semaphore::new(crate::setup::ROOT_PROBE_CONCURRENCY),
        }
    }
}

/// One services document: the endpoints this connection dials and the
/// services its roots carry.
struct Discovered {
    endpoints: Vec<ServiceEndpoint>,
    root_services: RootServices,
}

/// A channel connect whose outcome every caller awaiting it receives.
type SharedConnect = Shared<BoxFuture<'static, Result<Channel>>>;

/// One Channel per endpoint URL, indexed by every service resolved to it.
#[derive(Default)]
struct ChannelCache {
    by_service: HashMap<&'static str, Channel>,
    by_uri: HashMap<String, Channel>,
    /// The connect in flight to each endpoint URL, which every caller racing
    /// to first use that URL awaits.
    connecting: HashMap<String, SharedConnect>,
}

/// Strip userinfo, query and fragment from a locator for a diagnostic.
///
/// Free function rather than a method because the transport's constructor logs
/// before `self` exists. [`OmniverseStorageTransport::redacted_locator`] is the
/// same rule for callers that have one.
pub(crate) fn redacted(raw: &str) -> String {
    match ovstorage_plugin::Url::parse(raw) {
        Ok(url) => ovstorage_plugin::RedactedUrl(&url).to_string(),
        Err(_) => "<unparseable>".to_string(),
    }
}

/// A root snapshot belongs to one identity. A direct endpoint also needs the
/// bearer generation: its host-supplied tokens carry no readable principal,
/// so a replacement cannot be assumed to be a same-identity refresh.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddressSpaceGeneration {
    pub identity: u64,
    bearer: Option<u64>,
}

/// The longest a validation's listing is reused for after it was recorded.
///
/// The window between validation and the add's root discovery covers the
/// credential commit, the keyring write and the authenticated hook, and a
/// keychain prompt can stretch it. The bearer match already rules out a
/// listing made for another credential; this bounds how stale an address
/// space the add can install, so an add that sat behind a prompt lists afresh.
pub(crate) const SEEDED_DISCOVERY_MAX_AGE: Duration = Duration::from_secs(30);

/// A connection add lists the address space once: its credential validation
/// lists it to prove the bearer, and the add's root discovery reuses that
/// answer. See [`OmniverseStorageTransport::seed_discovery`] and
/// [`OmniverseStorageTransport::take_seeded_discovery`].
#[derive(Default)]
enum DiscoverySeed {
    /// The add's root discovery has not run yet, and no validation has
    /// recorded a listing.
    #[default]
    Awaiting,
    /// A validation's listing, waiting for the add's root discovery.
    Seeded {
        /// The keyed digest ([`SeedSlot::key`]) of the bearer the listing
        /// presented, so the record holds no copy of the token itself;
        /// `None` for a listing sent without one.
        bearer: Option<[u8; 32]>,
        /// When the listing was recorded ([`SEEDED_DISCOVERY_MAX_AGE`]).
        recorded: Instant,
        roots: Vec<(Url, AddressVisibility)>,
    },
    /// The add's root discovery has run. Nothing is recorded again.
    Claimed,
}

/// A transport's [`DiscoverySeed`] and the key its bearer digests are made
/// under.
///
/// The digest is an HMAC-SHA256 under a random key drawn when the transport
/// is built, not a plain hash: a host may supply a weak static bearer, and an
/// unkeyed digest of it would be a fingerprint anyone holding it could test
/// guesses against offline. The key never leaves this struct and is never
/// logged (`ring`'s `Debug` prints only the algorithm). Validation's digest and
/// the bring-up claim's are both made under the key of the connection's own
/// transport, so they agree; every other transport, `probe_with_state`
/// siblings included, draws its own.
struct SeedSlot {
    /// `None` only when the system RNG failed; the transport then records
    /// nothing, and every add lists the address space itself.
    key: Option<ring::hmac::Key>,
    seed: std::sync::Mutex<DiscoverySeed>,
}

impl Default for SeedSlot {
    fn default() -> Self {
        Self {
            key: ring::hmac::Key::generate(
                ring::hmac::HMAC_SHA256,
                &ring::rand::SystemRandom::new(),
            )
            .ok(),
            seed: std::sync::Mutex::default(),
        }
    }
}

impl SeedSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, DiscoverySeed> {
        self.seed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub type Stub<T> = T;

pub type FileObject =
    FileObjectServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;
pub type FileFolder =
    FileFolderServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;
pub type Capabilities =
    CapabilitiesServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;
pub type Metadata = MetadataServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;
pub type Versioning =
    VersioningServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;
pub type EventConsumer =
    EventConsumerServiceClient<InterceptedService<Channel, AuthorizationInterceptor>>;

impl OmniverseStorageTransport {
    /// `product_token` is the sanitized stack product token, when the host
    /// declared one. It is the shared HTTP client's `User-Agent`, leads the
    /// `user-agent` of every gRPC channel ahead of tonic's own identification,
    /// and leads the `User-Agent` of every redirect the backend hands the host
    /// to follow. An empty token counts as none.
    pub fn new(
        location: ServiceLocation,
        auth_state: DiscoveryState,
        product_token: Option<String>,
    ) -> Result<Self> {
        let product_token = product_token.filter(|token| !token.is_empty());
        tracing::info!(
            target: "ovstorage.omniverse_storage_service.transport",
            plugin = "omniverse-storage-service",
            // Redacted: a discovery URL may carry userinfo, and this line is
            // emitted for every connection at INFO.
            service_url = %redacted(location.locator()),
            direct_endpoint = location.discovery_url().is_none(),
            direct_watch = location.notification_dial_uri().is_some(),
            "omniverse-storage-service: transport initialized (channel deferred until first RPC)",
        );
        Ok(Self {
            inner: Arc::new(TransportInner {
                location,
                auth_state,
                http: build_http_client(product_token.as_deref())?,
                product_token,
                discovered: Arc::new(OnceCell::new()),
                channels: Arc::new(Mutex::new(ChannelCache::default())),
                probe_slots: Arc::default(),
                seeded_discovery: Default::default(),
            }),
        })
    }

    /// The sanitized stack product token, when the host declared one.
    pub fn product_token(&self) -> Option<&str> {
        self.inner.product_token.as_deref()
    }

    /// The HTTP client every request this connection makes itself goes
    /// through. Cheap to clone (`reqwest::Client` is internally shared).
    pub fn http_client(&self) -> &reqwest::Client {
        &self.inner.http
    }

    /// Whether a caller may BLOCK waiting for a bearer to appear.
    ///
    /// True only for a discovery connection, where a grant or an interactive
    /// sign-in will eventually install one. A direct endpoint may hold a bearer
    /// — the host can supply one — but nothing here will ever produce one on its
    /// own, and such a connection is equally allowed to hold none, so a wait
    /// there is unbounded rather than slow. It also does not need one: bring-up
    /// installs a supplied bearer before any root discovery runs, and a bearer
    /// arriving later re-lists roots through `update_connection_credentials`.
    pub fn requires_bearer(&self) -> bool {
        self.inner.location.discovery_url().is_some()
    }

    pub(crate) fn address_space_generation(&self) -> AddressSpaceGeneration {
        AddressSpaceGeneration {
            identity: self.inner.auth_state.identity_generation(),
            bearer: (!self.requires_bearer()).then(|| self.inner.auth_state.generation()),
        }
    }

    /// This connection's durable locator, for a diagnostic — userinfo, query
    /// and fragment removed.
    ///
    /// **Never log the raw locator.** A DIRECT endpoint's address is safe by
    /// construction, because config validation refuses userinfo, a path, a
    /// query and a fragment on that arm. A DISCOVERY URL is not:
    /// `https://user:pw@host` is deliberately still accepted there, so that
    /// value can carry a password. Rather than make every call site establish
    /// which arm it is looking at — a rule the next caller has to remember —
    /// this is the only way to get the locator OUT OF A TRANSPORT, and it is
    /// redacted for both arms.
    ///
    /// It is not the only route to the string itself: `ServiceLocation::locator`
    /// is public, and the layer builds a connection's display name and
    /// `BackendId` from it, so a discovery URL's userinfo still reaches those.
    /// That is pre-existing and outside this seam; what is closed here is the
    /// logging one.
    ///
    /// A locator that does not parse as a URL is reported as a fixed
    /// placeholder rather than passed through: an unparseable value is exactly
    /// the one whose shape nothing has established.
    pub fn redacted_locator(&self) -> String {
        redacted(self.inner.location.locator())
    }

    /// Whether this connection's channel is cleartext AND leaves this machine.
    ///
    /// The condition a bearer token needs
    /// [`crate::config::ALLOW_PLAINTEXT_CREDENTIALS_KEY`] for.
    ///
    /// The only cleartext question a TRANSPORT answers. "Is the channel
    /// cleartext" has no caller that wants it on its own: every use is really
    /// asking whether a credential is being disclosed, and a loopback endpoint
    /// is cleartext while disclosing nothing.
    ///
    /// There is a second cleartext predicate in the crate and the two are not
    /// duplicates: `config::plaintext_is_safe` decides whether cleartext may be
    /// spoken to an ADDRESS at all, and answers yes across private and
    /// in-cluster space — which is exactly where an eavesdropper who is not this
    /// machine lives, and so exactly where a CREDENTIAL still needs the
    /// operator's opt-in. Two questions, deliberately answered differently; the
    /// hazard to watch is anyone "unifying" them.
    ///
    /// A discovery connection answers `false` — its channel scheme is not known
    /// until its endpoints are fetched, which is after the credential decision.
    /// That is a stated gap, recorded in the shipped documentation.
    pub fn is_plaintext_beyond_loopback(&self) -> bool {
        self.inner.location.is_plaintext_beyond_loopback()
    }

    /// Construct a transport from an already-connected `Channel` — used by
    /// tests that wire up an in-memory tonic server over a duplex stream.
    /// The channel serves every service; callers that need separate storage
    /// and notification endpoints can use [`Self::with_channels`].
    pub fn with_channel(channel: Channel, auth_state: DiscoveryState) -> Self {
        Self::with_channels(channel.clone(), channel, auth_state)
    }

    /// Construct a test transport with separately injected storage and
    /// notification channels. Production transports resolve those services
    /// through discovery; keeping the seam here lets watch tests drive
    /// the reconnect bridge without a live service deployment.
    pub fn with_channels(
        storage_channel: Channel,
        notification_channel: Channel,
        auth_state: DiscoveryState,
    ) -> Self {
        let mut cache = ChannelCache::default();
        for service in service_names::STORAGE {
            cache.by_service.insert(service, storage_channel.clone());
        }
        cache
            .by_service
            .insert(service_names::EVENT_CONSUMER, notification_channel);
        Self {
            inner: Arc::new(TransportInner {
                location: ServiceLocation::Discovery("duplex://test".into()),
                auth_state,
                product_token: None,
                http: build_http_client(None).expect("HTTP client builds without a product token"),
                discovered: Arc::new(OnceCell::new()),
                channels: Arc::new(Mutex::new(cache)),
                probe_slots: Arc::default(),
                seeded_discovery: Default::default(),
            }),
        }
    }

    /// Build an ephemeral sibling transport that SHARES this transport's channel
    /// cache and discovered service endpoints, but reads its bearer from
    /// `auth_state` instead of the live token cell. The driver's `verify` uses
    /// this to run one read-only probe RPC with a CANDIDATE bearer — reusing the
    /// live gRPC channel (and, in tests, a `with_channel`-injected in-memory
    /// channel) without installing the candidate on the live cell or perturbing a
    /// concurrent live RPC. Any auth-gated services-discovery it triggers runs
    /// with `auth_state`'s bearer, so a probe never needs a token on the live
    /// cell to establish its channel.
    pub fn probe_with_state(&self, auth_state: DiscoveryState) -> Self {
        Self {
            inner: Arc::new(TransportInner {
                location: self.inner.location.clone(),
                auth_state,
                product_token: self.inner.product_token.clone(),
                http: self.inner.http.clone(),
                discovered: self.inner.discovered.clone(),
                channels: self.inner.channels.clone(),
                probe_slots: self.inner.probe_slots.clone(),
                seeded_discovery: Default::default(),
            }),
        }
    }

    /// Record `roots`, the address space a credential validation just listed
    /// while presenting the bearer `presented` holds, for the connection add's
    /// root discovery to use instead of listing it again.
    ///
    /// Only the add's validation is recorded: once the add's discovery has
    /// claimed the slot ([`Self::take_seeded_discovery`]), this does nothing,
    /// so a later sign-in, rotation or refresh leaves nothing behind. Before
    /// that, a newer validation replaces an older record.
    pub(crate) fn seed_discovery(
        &self,
        presented: &DiscoveryState,
        roots: Vec<(Url, AddressVisibility)>,
    ) {
        let slot = &self.inner.seeded_discovery;
        let Some(key) = &slot.key else {
            return;
        };
        let bearer = presented.bearer_digest(key);
        let mut seed = slot.lock();
        if !matches!(*seed, DiscoverySeed::Claimed) {
            *seed = DiscoverySeed::Seeded {
                bearer,
                recorded: Instant::now(),
                roots,
            };
        }
    }

    /// Claim the address space the connection add's validation recorded.
    /// Returns it when it was listed with the bearer this transport now
    /// presents no more than [`SEEDED_DISCOVERY_MAX_AGE`] ago, and `None`
    /// otherwise, when the caller lists it itself.
    ///
    /// The add's root discovery calls this once, whether or not validation
    /// recorded anything, and the slot is closed for good: a transport serves
    /// at most one recorded listing, to exactly the add that validated it.
    ///
    /// The bearer, not an address-space generation, is what is compared.
    /// Validation lists over an ephemeral `probe_with_state` sibling whose
    /// private auth state shares no generation with this transport's. Reuse
    /// is sound because the service answers a listing according to the bearer
    /// it receives: the sibling sends it on this transport's own channels, to
    /// the same location with the same headers, so the same bearer sent from
    /// here gets the same answer. That holds whatever happened to the
    /// generations in between. A credential change that installs a different
    /// bearer (a sign-in as another account, a refresh minting a new token, a
    /// replaced direct bearer) is not served the earlier listing. One that
    /// leaves the same bearer in place (a refresh returning the same access
    /// token, a re-activation re-supplying it) is, and that is the listing the
    /// service would give it. A listing sent with no bearer matches only a
    /// transport that presents none.
    ///
    /// Bring-up reads `roots_identity_gen` before it claims, so an identity
    /// change that lands after the claim still reads as newer than the roots
    /// installed, and its rediscovery lists from the service.
    pub(crate) fn take_seeded_discovery(&self) -> Option<Vec<(Url, AddressVisibility)>> {
        self.take_seeded_discovery_at(Instant::now())
    }

    fn take_seeded_discovery_at(&self, now: Instant) -> Option<Vec<(Url, AddressVisibility)>> {
        let slot = &self.inner.seeded_discovery;
        let seeded = std::mem::replace(&mut *slot.lock(), DiscoverySeed::Claimed);
        let DiscoverySeed::Seeded {
            bearer,
            recorded,
            roots,
        } = seeded
        else {
            return None;
        };
        if now.saturating_duration_since(recorded) > SEEDED_DISCOVERY_MAX_AGE {
            return None;
        }
        let key = slot.key.as_ref()?;
        (bearer == self.inner.auth_state.bearer_digest(key)).then_some(roots)
    }

    /// The connection's capability-probe slots.
    pub(crate) fn probe_slots(&self) -> &ProbeSlots {
        &self.inner.probe_slots
    }

    pub fn auth_state(&self) -> &DiscoveryState {
        &self.inner.auth_state
    }

    /// Run services discovery once and cache the result. Subsequent callers
    /// (one per service) reuse the same vector.
    async fn endpoints(&self) -> Result<&Vec<ServiceEndpoint>> {
        self.discovered()
            .await
            .map(|discovered| &discovered.endpoints)
    }

    async fn discovered(&self) -> Result<&Discovered> {
        let discovery_url = self.inner.location.discovery_url().ok_or_else(|| {
            Error::new(
                ErrorCode::NotConfigured,
                "omniverse-storage-service: this connection is configured with a direct gRPC \
                 endpoint, so there is no discovery service to resolve endpoints from",
            )
        })?;
        self.inner
            .discovered
            .get_or_try_init(|| async {
                let document = fetch_services_document(
                    &self.inner.http,
                    discovery_url,
                    &self.inner.auth_state,
                )
                .await?;
                Ok::<_, Error>(Discovered {
                    root_services: RootServices::from_document(&document),
                    endpoints: document.endpoints,
                })
            })
            .await
    }

    /// Record `document` as this transport's services discovery, as a fetch
    /// would. Test-only: lets unit tests publish roots of a connection whose
    /// discovery ran without a deployment.
    #[cfg(test)]
    pub(crate) fn install_discovered(&self, document: crate::discovery::ServicesDocument) {
        let discovered = Discovered {
            root_services: RootServices::from_document(&document),
            endpoints: document.endpoints,
        };
        assert!(
            self.inner.discovered.set(discovered).is_ok(),
            "discovery already ran on this transport"
        );
    }

    /// The services every root of this connection carries. Empty, and never
    /// refreshed, until services discovery has run, and always for a direct
    /// gRPC endpoint, which has no discovery.
    pub fn root_services(&self) -> RootServices {
        self.inner
            .discovered
            .get()
            .map(|discovered| discovered.root_services.clone())
            .unwrap_or_default()
    }

    /// Resolve `service` (a fully-qualified name from [`service_names`]) to a
    /// `(uri, plaintext)` pair.
    ///
    /// A direct connection serves the storage services and optionally the
    /// EventConsumer through `notification_address`. Other services are
    /// refused by name; discovery supplies endpoints for every service.
    async fn resolve_service(&self, service: &str) -> Result<(String, bool)> {
        if let ServiceLocation::DirectGrpc {
            dial_uri,
            notification_dial_uri,
            ..
        } = &self.inner.location
        {
            if service_names::STORAGE.contains(&service) {
                return Ok((dial_uri.clone(), dial_uri.starts_with("http://")));
            }
            if service == service_names::EVENT_CONSUMER
                && let Some(uri) = notification_dial_uri
            {
                return Ok((uri.clone(), uri.starts_with("http://")));
            }
            return Err(Error::new(
                ErrorCode::NotConfigured,
                format!(
                    "omniverse-storage-service: a direct gRPC endpoint serves only the storage \
                     services unless '{}' names the {} endpoint; {service} cannot be resolved. \
                     A discovery URL supplies every service",
                    crate::config::NOTIFICATION_ADDRESS_KEY,
                    service_names::EVENT_CONSUMER,
                ),
            ));
        }
        let endpoints = self.endpoints().await?;
        find_grpc_endpoint_for_service(endpoints, service)
    }

    /// Lazy gRPC channel for `service`. Services resolved to one endpoint URL
    /// share its channel; services on different URLs never share TCP/HTTP-2.
    async fn channel_for_service(&self, service: &'static str) -> Result<Channel> {
        // Fast path: already established.
        {
            let cache = self.inner.channels.lock().await;
            if let Some(existing) = cache.by_service.get(service) {
                return Ok(existing.clone());
            }
        }
        let (grpc_uri, plaintext) = self.resolve_service(service).await?;
        // One connect per endpoint URL at a time: callers that race to first
        // use an endpoint (the concurrent root probes, parallel first reads)
        // await the connect in flight and share its outcome, a failure as much
        // as a channel, rather than each opening a TCP and TLS connection.
        let connect = {
            let mut cache = self.inner.channels.lock().await;
            if let Some(existing) = cache.by_uri.get(&grpc_uri).cloned() {
                cache.by_service.insert(service, existing.clone());
                return Ok(existing);
            }
            match cache.connecting.get(&grpc_uri) {
                Some(connect) => connect.clone(),
                None => {
                    let connect = self.spawn_connect(service, &grpc_uri, plaintext);
                    cache.connecting.insert(grpc_uri.clone(), connect.clone());
                    connect
                }
            }
        };
        let channel = connect.await?;
        let mut cache = self.inner.channels.lock().await;
        let installed = cache.by_uri.entry(grpc_uri).or_insert(channel).clone();
        cache.by_service.insert(service, installed.clone());
        Ok(installed)
    }

    /// Start connecting a channel to `grpc_uri` for `service`'s first use. The
    /// connect runs as its own task, so it finishes, and its outcome is
    /// recorded, even when every caller awaiting it has gone: its channel
    /// joins the cache, and its entry in `connecting` is cleared, so a caller
    /// that arrives after a failure starts a connect of its own. The task also
    /// builds the endpoint, TLS configuration included, so the caller, which
    /// holds the channel cache's lock, only registers it.
    fn spawn_connect(
        &self,
        service: &'static str,
        grpc_uri: &str,
        plaintext: bool,
    ) -> SharedConnect {
        let channels = Arc::clone(&self.inner.channels);
        let product_token = self.inner.product_token.clone();
        let uri = grpc_uri.to_string();
        let task = tokio::spawn(async move {
            let connected =
                match Self::connect_channel(service, &uri, plaintext, product_token.as_deref()) {
                    Ok(connect) => connect.await,
                    Err(err) => Err(err),
                };
            let mut cache = channels.lock().await;
            // Only this connect's own entry can be present: a caller adds one
            // only when there is none.
            cache.connecting.remove(&uri);
            if let Ok(channel) = &connected {
                cache.by_uri.entry(uri).or_insert_with(|| channel.clone());
            }
            connected
        });
        async move {
            task.await.unwrap_or_else(|err| {
                Err(Error::new(
                    ErrorCode::Internal,
                    format!(
                        "omniverse-storage-service: the gRPC channel connect task failed: {err}"
                    ),
                ))
            })
        }
        .boxed()
        .shared()
    }

    /// The connect of a channel to `grpc_uri`, for `service`'s first use.
    fn connect_channel(
        service: &'static str,
        grpc_uri: &str,
        plaintext: bool,
        product_token: Option<&str>,
    ) -> Result<impl Future<Output = Result<Channel>> + Send + 'static> {
        tracing::debug!(
            target: "ovstorage.omniverse_storage_service.transport",
            plugin = "omniverse-storage-service",
            service,
            grpc_uri = %grpc_uri,
            "omniverse-storage-service: establishing gRPC channel",
        );
        let mut endpoint = Endpoint::from_shared(grpc_uri.to_string()).map_err(|err| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("omniverse-storage-service: invalid gRPC endpoint '{grpc_uri}': {err}"),
            )
        })?;
        // Keepalive matches the C++ provider_omnistorage settings at
        // StorageProvider.cpp:1089-1091. Without these, idle proxies
        // (NLB / cloud LBs / corp middleboxes) silently drop the
        // bidi `watch_directory` stream — gRPC is layered on HTTP/2
        // PING frames that L4 LBs can't see, and the consumer-side
        // RPC docs explicitly call this out.
        endpoint = endpoint
            .connect_timeout(CONNECT_TIMEOUT)
            .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true);
        // The stack product token leads the channel's `user-agent`; tonic
        // appends its own identification after it.
        if let Some(token) = product_token {
            endpoint = endpoint.user_agent(token).map_err(|err| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "omniverse-storage-service: product token '{token}' is not a valid \
                         user-agent value: {err}"
                    ),
                )
            })?;
        }
        if !plaintext {
            endpoint = endpoint
                .tls_config(crate::tls::combined_tls_config())
                .map_err(|err| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "omniverse-storage-service: TLS config for '{grpc_uri}' failed: {err}"
                        ),
                    )
                })?;
        }
        let grpc_uri = grpc_uri.to_string();
        Ok(async move {
            // `connect_timeout` bounds only the TCP connect; the TLS and HTTP/2
            // handshakes that follow have no bound of their own, so the whole
            // connect runs under the same limit.
            let connected = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect())
                .await
                .map_err(|_| {
                    format!(
                        "the connect did not finish within {} s",
                        CONNECT_TIMEOUT.as_secs_f32()
                    )
                })
                .and_then(|connected| connected.map_err(|err| err.to_string()));
            let channel = connected.map_err(|err| {
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.transport",
                    plugin = "omniverse-storage-service",
                    service,
                    grpc_uri = %grpc_uri,
                    "omniverse-storage-service: gRPC channel connect failed",
                );
                Error::new(
                    ErrorCode::Transient,
                    format!("omniverse-storage-service: failed to connect to gRPC endpoint '{grpc_uri}': {err}"),
                )
            })?;
            tracing::debug!(
                target: "ovstorage.omniverse_storage_service.transport",
                plugin = "omniverse-storage-service",
                service,
                grpc_uri = %grpc_uri,
                "omniverse-storage-service: gRPC channel established",
            );
            Ok(channel)
        })
    }

    fn interceptor(&self) -> AuthorizationInterceptor {
        AuthorizationInterceptor::new(self.inner.auth_state.clone())
    }

    pub async fn capabilities_client(&self) -> Result<Capabilities> {
        let channel = self
            .channel_for_service(service_names::CAPABILITIES)
            .await?;
        Ok(
            CapabilitiesServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub async fn fileobject_client(&self) -> Result<FileObject> {
        let channel = self.channel_for_service(service_names::FILE_OBJECT).await?;
        Ok(
            FileObjectServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub async fn filefolder_client(&self) -> Result<FileFolder> {
        let channel = self.channel_for_service(service_names::FILE_FOLDER).await?;
        Ok(
            FileFolderServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub async fn metadata_client(&self) -> Result<Metadata> {
        let channel = self.channel_for_service(service_names::METADATA).await?;
        Ok(
            MetadataServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub async fn versioning_client(&self) -> Result<Versioning> {
        let channel = self.channel_for_service(service_names::VERSIONING).await?;
        Ok(
            VersioningServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub async fn event_consumer_client(&self) -> Result<EventConsumer> {
        let channel = self
            .channel_for_service(service_names::EVENT_CONSUMER)
            .await?;
        Ok(
            EventConsumerServiceClient::with_interceptor(channel, self.interceptor())
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }
}

/// The HTTP client a connection makes its own requests with. A declared
/// product token is its `User-Agent`; without one reqwest's default applies.
fn build_http_client(product_token: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = ovstorage_http::client_builder().http1_only();
    if let Some(token) = product_token {
        builder = builder.user_agent(token);
    }
    // Propagate a builder failure the way every sibling plugin does, rather
    // than falling back to a client that silently drops the product token: the
    // module guarantee is that the token rides on every request this transport
    // makes.
    builder
        .build()
        .map_err(|err| Error::new(ErrorCode::Internal, format!("HTTP client init: {err}")))
}

/// Per-message gRPC size cap. tonic's default is 4 MiB which is exactly
/// what the Omniverse Storage Service's recommended chunk size is, so the proto envelope
/// overhead (~10 bytes per Chunk message) tips a 4 MiB body chunk over
/// the limit. Bumping to 16 MiB gives comfortable headroom for chunks
/// at the documented 4 MiB target without unbounded growth.
pub const MAX_GRPC_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// HTTP/2 PING interval. Matches `provider_omnistorage` at
/// `StorageProvider.cpp:1089-1091`.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time to wait for a PING ack before declaring the connection dead.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed to connect a channel: the TCP connect, and on first use the
/// TLS and HTTP/2 handshakes too. Without it a connect to an unreachable
/// endpoint waits for the operating system's own timeout, which can be
/// minutes, and a peer that accepts TCP but never answers the TLS handshake
/// holds it forever. Matches the per-call setup deadline.
const CONNECT_TIMEOUT: Duration = crate::setup::SETUP_CALL_DEADLINE;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{ServiceEndpoint, ServicesDocument};

    /// Callers racing to first use an endpoint whose connect fails all receive
    /// that one failure, rather than each starting its own connect in turn.
    #[tokio::test]
    async fn callers_awaiting_a_failed_connect_share_its_failure() {
        // The endpoint accepts TCP and never answers the TLS handshake. It
        // reports the peer of each connection it holds, in the order it
        // accepts them.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let grpc = format!("grpcs://{address}");
        let (holds, mut held_peers) = tokio::sync::mpsc::unbounded_channel();
        let accepted = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                held.push(stream);
                holds.send(peer).unwrap();
            }
        });
        let transport = OmniverseStorageTransport::new(
            ServiceLocation::Discovery("https://services.example".into()),
            DiscoveryState::new("default"),
            None,
        )
        .unwrap();
        transport.install_discovered(ServicesDocument {
            schema_version: 2,
            endpoints: vec![ServiceEndpoint {
                name: "storage".into(),
                grpc,
                grpc_services: vec![service_names::CAPABILITIES.into()],
                ..ServiceEndpoint::default()
            }],
            fetched_at_unix_nanos: 0,
        });

        let started = tokio::time::Instant::now();
        let callers = 3;
        let mut outcomes = std::pin::pin!(futures::future::join_all(
            (0..callers).map(|_| transport.capabilities_client())
        ));
        // The clock runs until the endpoint holds the connection. A paused
        // clock moves to the next timer whenever the runtime is idle, without
        // waiting for a socket to become ready, so the connect can run out of
        // time before the endpoint has accepted it.
        let first = tokio::select! {
            peer = held_peers.recv() => peer.expect("the endpoint accepts while the test runs"),
            outcomes = &mut outcomes => panic!(
                "the connect ended before the endpoint accepted it: {:?}",
                outcomes.iter().map(|outcome| outcome.as_ref().err()).collect::<Vec<_>>()
            ),
        };
        // The handshake never finishes, so the paused clock moves to the
        // connect's limit at once.
        tokio::time::pause();
        let outcomes = outcomes.await;
        let elapsed = started.elapsed();
        for outcome in &outcomes {
            let error = outcome.as_ref().expect_err("the connect never finishes");
            assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
        }
        assert!(
            elapsed < 2 * CONNECT_TIMEOUT,
            "{callers} callers took {elapsed:?}"
        );
        // One connection served every caller. The endpoint accepts
        // connections in the order they were established, so once it holds
        // one made after the callers are done, it has reported every
        // connection of theirs that was established.
        let last = tokio::net::TcpStream::connect(address).await.unwrap();
        let last_peer = last.local_addr().unwrap();
        let mut theirs = vec![first];
        loop {
            let peer = held_peers
                .recv()
                .await
                .expect("the endpoint accepts while the test runs");
            if peer == last_peer {
                break;
            }
            theirs.push(peer);
        }
        assert_eq!(
            theirs.len(),
            1,
            "{callers} callers opened their own connections: {theirs:?}"
        );
        // The connect is over: no caller is left waiting on it, so the next
        // first use starts a connect of its own.
        assert!(transport.inner.channels.lock().await.connecting.is_empty());
        accepted.abort();
    }

    fn seeded_roots(name: &str) -> Vec<(Url, AddressVisibility)> {
        vec![(
            Url::parse(&format!("omniverse://host/{name}/")).unwrap(),
            AddressVisibility::Visible,
        )]
    }

    async fn transport_holding(
        location: ServiceLocation,
        bearer: &str,
    ) -> OmniverseStorageTransport {
        let state = DiscoveryState::new("default");
        state.install_tokens(bearer.into(), None, None).await;
        OmniverseStorageTransport::new(location, state, None).unwrap()
    }

    fn discovery_location() -> ServiceLocation {
        ServiceLocation::Discovery("https://services.example".into())
    }

    fn direct_location() -> ServiceLocation {
        let config = HashMap::from([(
            "address".to_string(),
            ovstorage_plugin::ConfigValue::String("grpc://127.0.0.1:1".into()),
        )]);
        crate::config::service_location(&config).unwrap()
    }

    /// The auth state a validation's listing presented: `bearer`, or none.
    async fn presenting(bearer: Option<&str>) -> DiscoveryState {
        let state = DiscoveryState::new("default");
        if let Some(bearer) = bearer {
            state.install_tokens(bearer.into(), None, None).await;
        }
        state
    }

    /// The add's discovery claims the listing its validation made with the
    /// bearer the connection now presents, and the slot then closes: a later
    /// validation (a sign-in or a rotation) records nothing.
    #[tokio::test]
    async fn the_add_claims_its_validation_listing_once() {
        let transport = transport_holding(discovery_location(), "alice").await;
        let alice = presenting(Some("alice")).await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        assert_eq!(
            transport.take_seeded_discovery(),
            Some(seeded_roots("alice"))
        );
        assert_eq!(transport.take_seeded_discovery(), None, "claimed once");
        transport.seed_discovery(&alice, seeded_roots("later"));
        assert_eq!(
            transport.take_seeded_discovery(),
            None,
            "nothing recorded after the claim"
        );
    }

    /// An add whose validation recorded nothing still closes the slot when
    /// its discovery runs.
    #[tokio::test]
    async fn a_claim_with_nothing_recorded_closes_the_slot() {
        let transport = transport_holding(discovery_location(), "alice").await;
        assert_eq!(transport.take_seeded_discovery(), None);
        transport.seed_discovery(&presenting(Some("alice")).await, seeded_roots("later"));
        assert_eq!(transport.take_seeded_discovery(), None);
    }

    /// A listing made with a bearer the connection does not present is never
    /// served: a validation whose activation lost to another sign-in cannot
    /// hand its account's roots to the winner. A listing sent with no bearer
    /// is not served to a connection that presents one, nor the reverse.
    #[tokio::test]
    async fn a_listing_made_with_another_bearer_is_not_reused() {
        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&presenting(Some("bob")).await, seeded_roots("bob"));
        assert_eq!(transport.take_seeded_discovery(), None);

        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&presenting(None).await, seeded_roots("anonymous"));
        assert_eq!(transport.take_seeded_discovery(), None, "no bearer");

        let anonymous =
            OmniverseStorageTransport::new(discovery_location(), presenting(None).await, None)
                .unwrap();
        anonymous.seed_discovery(&presenting(Some("alice")).await, seeded_roots("alice"));
        assert_eq!(anonymous.take_seeded_discovery(), None, "bearer vs none");
    }

    /// A credential change that installs a different bearer between
    /// validation and the claim is never served the listing made before it:
    /// a sign-in as another account, a same-identity refresh minting a new
    /// token, and an opaque direct-endpoint bearer replacement.
    #[tokio::test]
    async fn a_listing_is_not_reused_across_a_credential_change() {
        let alice = presenting(Some("alice")).await;
        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let state = transport.auth_state();
        let identity = state.identity_generation();
        state.replace_tokens("mallory".into(), None, None).await;
        assert_ne!(state.identity_generation(), identity);
        assert_eq!(transport.take_seeded_discovery(), None, "identity change");

        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let state = transport.auth_state();
        let identity = state.identity_generation();
        assert!(
            state
                .install_tokens_if_identity_unchanged(
                    "alice-refreshed".into(),
                    None,
                    None,
                    identity
                )
                .await
        );
        assert_eq!(transport.take_seeded_discovery(), None, "refresh");

        let direct = transport_holding(direct_location(), "host-bearer").await;
        direct.seed_discovery(
            &presenting(Some("host-bearer")).await,
            seeded_roots("first"),
        );
        let generation = direct.address_space_generation();
        direct
            .auth_state()
            .install_tokens("replacement-bearer".into(), None, None)
            .await;
        assert!(direct.address_space_generation() != generation);
        assert_eq!(
            direct.take_seeded_discovery(),
            None,
            "direct bearer replacement"
        );
    }

    /// A credential change that leaves the SAME bearer in place is served the
    /// listing, even though the identity and address-space generations moved:
    /// the service answers by the bearer it receives, so the listing is the
    /// one it would give. This pins the documented invariant (bearer, not
    /// generation): an identity-changing re-install of the same token, and a
    /// refresh that returns the same access token.
    #[tokio::test]
    async fn the_same_bearer_reinstalled_after_a_generation_move_is_reused() {
        let alice = presenting(Some("alice")).await;
        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let state = transport.auth_state();
        let identity = state.identity_generation();
        let generation = transport.address_space_generation();
        state.replace_tokens("alice".into(), None, None).await;
        assert_ne!(state.identity_generation(), identity);
        assert!(transport.address_space_generation() != generation);
        assert_eq!(
            transport.take_seeded_discovery(),
            Some(seeded_roots("alice")),
            "identity-changing re-install of the same token"
        );

        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let state = transport.auth_state();
        let identity = state.identity_generation();
        assert!(
            state
                .install_tokens_if_identity_unchanged("alice".into(), None, None, identity)
                .await
        );
        assert_eq!(
            transport.take_seeded_discovery(),
            Some(seeded_roots("alice")),
            "refresh returning the same token"
        );
    }

    /// A listing older than [`SEEDED_DISCOVERY_MAX_AGE`] is not reused, even
    /// for the very bearer it was made with; one just inside the limit is.
    #[tokio::test]
    async fn an_expired_seeded_listing_is_not_reused() {
        let alice = presenting(Some("alice")).await;
        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let expired = Instant::now() + SEEDED_DISCOVERY_MAX_AGE + Duration::from_secs(1);
        assert_eq!(transport.take_seeded_discovery_at(expired), None);
        assert_eq!(
            transport.take_seeded_discovery(),
            None,
            "an expired claim still closes the slot"
        );

        let transport = transport_holding(discovery_location(), "alice").await;
        transport.seed_discovery(&alice, seeded_roots("alice"));
        let fresh = Instant::now() + SEEDED_DISCOVERY_MAX_AGE - Duration::from_secs(1);
        assert_eq!(
            transport.take_seeded_discovery_at(fresh),
            Some(seeded_roots("alice"))
        );
    }

    /// Digests are keyed per transport: the same bearer digests differently
    /// under two transports' keys, so a digest is no portable fingerprint of
    /// the token.
    #[tokio::test]
    async fn bearer_digests_are_keyed_per_transport() {
        let alice = presenting(Some("alice")).await;
        let one = transport_holding(discovery_location(), "alice").await;
        let two = transport_holding(discovery_location(), "alice").await;
        let digest = |transport: &OmniverseStorageTransport| {
            alice.bearer_digest(transport.inner.seeded_discovery.key.as_ref().unwrap())
        };
        assert!(digest(&one).is_some());
        assert_eq!(digest(&one), digest(&one));
        assert_ne!(digest(&one), digest(&two));
    }

    /// The record lives on the transport it was seeded on. A `probe_with_state`
    /// sibling, which shares the connection's channels, neither sees nor
    /// supplies it.
    #[tokio::test]
    async fn probe_transports_do_not_share_the_seeded_listing() {
        let alice = presenting(Some("alice")).await;
        let transport = transport_holding(discovery_location(), "alice").await;
        let probe = transport.probe_with_state(presenting(Some("alice")).await);
        probe.seed_discovery(&alice, seeded_roots("probe"));
        assert_eq!(transport.take_seeded_discovery(), None);

        let transport = transport_holding(discovery_location(), "alice").await;
        let probe = transport.probe_with_state(presenting(Some("alice")).await);
        transport.seed_discovery(&alice, seeded_roots("live"));
        assert_eq!(probe.take_seeded_discovery(), None);
        assert_eq!(
            transport.take_seeded_discovery(),
            Some(seeded_roots("live"))
        );
    }
}
