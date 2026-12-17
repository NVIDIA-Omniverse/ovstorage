// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
//! # Credential lock order
//!
//! Every lock a credential operation may hold, in the order they must be
//! acquired. A path may take a suffix or a prefix of this order, never a
//! permutation.
//!
//! 1. **Cross-process auth-refresh lock** (host
//!    `auth_refresh_lock_try_with_refresh` / `AuthRefreshLock`; an OS advisory
//!    file lock under the host state root keyed on `(backend_kind, stable id)`).
//!    `ConnectionSet` holds it around the whole reload -> grant -> persist
//!    transaction, so it is acquired BEFORE the publication lock, which the
//!    persist inside that transaction takes. Nothing running under the
//!    in-process tiers may call into it. Acquisition through the try slot is
//!    time-bounded. On contention, refresh can retain its existing local
//!    credential only while it remains valid, without reloading the stored
//!    head, granting, or persisting. Expired access uses at most two bounded
//!    acquisition attempts, including freshness skips and their zero-window
//!    re-entry; exhausting this budget returns
//!    a retriable refresh-lock contention error. Initial validation parks for
//!    retry; explicit credential updates return a retriable error.
//!    Hosts without the try slot use the serialized legacy
//!    `auth_refresh_lock_with_refresh` callback, whose wait may be unbounded.
//!    The in-tree C host provides the bounded slot. Connections without a
//!    stable id keep their in-process fallback. On current-thread runtimes,
//!    a separate worker holds the host lock while the async credential
//!    transaction runs on the caller runtime. The lock's position in this
//!    order is fixed across runtime flavors and callback versions.
//! 2. **Publication lock.** Held across a durable write and across an
//!    identity-changing install, so a keyring write and an install cannot
//!    interleave. It exists as a lock of its own — rather than reusing the
//!    identity fence — because an OS secret-store round trip (DBus, Keychain, the
//!    Windows credential manager) can take seconds, and the identity fence is
//!    on the read path. It is acquired FIRST among the in-process tiers for the
//!    same reason: a lock taken ahead of it is held for that entire round trip,
//!    and the credential cells are read by the transport interceptor on every RPC.
//! 3. **Credential state locks** (access token → refresh token → expiry →
//!    cached client credentials). Held by an install so the bundle it writes is
//!    never observed half-applied. They are synchronous locks, not async ones,
//!    precisely so an install can hold the publication lock — a
//!    `std::sync::MutexGuard` — while acquiring them.
//! 4. **Identity fence.** Held across the identity generation bump and the
//!    published-credential update, so lease checks see one coherent snapshot.
//!    Work under it must be bounded: no I/O or credential state locks.
//!
//! **Every** install site takes the publication lock before any credential
//! guard — the `client_credentials` update included, not just the token
//! installs. These locks are synchronous and non-reentrant, so a single site
//! that took a credential guard first would close the graph into a cycle and
//! permanently deadlock the connection's credential path (and, with it, durable
//! persistence, which takes the publication lock on every write). The compiler
//! does not catch this: holding a `parking_lot` guard across a
//! `std::sync::Mutex::lock()` is legal Rust. Enumerate the sites by reading.
//!
//! The in-process tiers are never held across an `.await`. The durable writes
//! they guard are synchronous host callbacks, which is what makes that possible.
//! The cross-process lock is held across the async grant on a `block_in_place`
//! thread or a separate worker for a current-thread runtime; no in-process tier
//! is held across that grant.

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use ovstorage_broker_protocol::{
    self as protocol, BROKER_SERVICE_NAME, BrokerClientTransport, BrokerClientWatchDirectoryStream,
    pb,
};
use ovstorage_plugin::service_discovery::{
    DiscoveryFailure, ServiceEndpoint, ServicesResponse, V1ServiceNames, discover_services,
    find_service,
};
use ovstorage_plugin::*;
use ovstorage_plugin::{
    BackendChangeEvent, BackendChangeStream, BackendItemInfo, ReadResult, WriteStep,
};
use serde::Deserialize;

/// HTTP/2 PING interval on the broker TCP channel. 10 s matches
/// the server-side policy in `ovstorage-broker::grpc` and the
/// `provider_omnistorage` reference at
/// `client-library/source/library/provider_omnistorage/StorageProvider.cpp:1089-1091`.
const BROKER_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time to wait for a PING ack before declaring the broker connection dead.
const BROKER_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

mod auth;
mod bring_up;
mod driver;
mod layer;
mod plaintext;
mod services;
mod tls;

/// Test-only re-export of the TLS trust-root configuration for the outbound
/// TLS integration test under `tests/`.
#[cfg(feature = "_test_support")]
#[doc(hidden)]
pub mod tls_test {
    pub use crate::tls::combined_tls_config;
}
pub use auth::{
    AuthClientConfig, AuthConfig, AuthorizationInterceptor, DiscoveryState, OidcConfig,
    REFRESH_SKEW, capability_from_metadata, drive_client_credentials_grant,
    drive_interactive_login, drive_refresh_token_grant, drive_upstream_auth, fetch_auth_config,
    fetch_oidc_config,
};
pub use ovstorage_broker_protocol::X_OV_IAUTH;
pub use plaintext::{ALLOW_PLAINTEXT_CREDENTIALS_KEY, PlaintextPolicy};

/// Backend-kind string this plugin advertises (also the secret store backend kind).
const KIND: &str = "broker";
const KEYRING_BACKEND_KIND: &str = "broker";
const PLUGIN_NAME: &str = "broker";

pub struct BrokerClientBackend {
    discovery_url: String,
    /// Per-backend transport cache: TLS handshake / socket connect /
    /// discovery RTT happens once per instance, every SPI call reuses.
    transport: tokio::sync::OnceCell<Arc<dyn BrokerClientTransport>>,
    /// Per-connection OIDC discovery state: auth-config, IDP discovery,
    /// current tokens, generation counter. The interceptor reads it per
    /// RPC; refreshes write back.
    auth_state: DiscoveryState,
    /// The services the broker's discovery document lists, published on
    /// every root of this connection. Replaced each time the document is
    /// fetched; empty for a direct endpoint, which has no document.
    services: parking_lot::RwLock<services::BrokerServices>,
}

impl BrokerClientBackend {
    /// Build a per-connection backend sharing `auth_state` with its
    /// `BrokerDriver`: the transport interceptor and the
    /// driver's grants read/write the same [`DiscoveryState`] token cell. The
    /// transport is established lazily on the first SPI call.
    pub fn new(discovery_url: String, auth_state: DiscoveryState) -> Self {
        Self {
            discovery_url,
            transport: tokio::sync::OnceCell::new(),
            auth_state,
            services: parking_lot::RwLock::default(),
        }
    }

    pub fn discovery_url(&self) -> &str {
        &self.discovery_url
    }

    pub fn auth_state(&self) -> &DiscoveryState {
        &self.auth_state
    }

    /// The services this connection publishes on each of its roots, from the
    /// most recently fetched discovery document.
    pub(crate) fn services(&self) -> services::BrokerServices {
        self.services.read().clone()
    }

    /// Record the services of a freshly fetched discovery document.
    pub(crate) fn set_services(&self, services: services::BrokerServices) {
        *self.services.write() = services;
    }

    /// Discover the broker's published address roots (the cheap read-only RPC
    /// the layer uses for routing bring-up and the driver's `verify`).
    pub async fn list_address_roots(&self) -> Result<Vec<AddressRoot>> {
        self.transport().await?.list_address_roots().await
    }

    /// Test-only constructor that injects a pre-built transport. Used
    /// by `tests/precondition.rs` to drive the SPI surface against a
    /// recording transport without standing up a gRPC fake-server.
    /// Not part of the public API; `#[doc(hidden)]` keeps it out of
    /// rustdoc and the `_test_support` feature gate keeps it out of
    /// release builds entirely. The crate self-references with this
    /// feature enabled in `[dev-dependencies]`, so integration tests
    /// pick it up automatically.
    #[doc(hidden)]
    #[cfg(feature = "_test_support")]
    pub fn new_for_tests(
        discovery_url: impl Into<String>,
        transport: Arc<dyn BrokerClientTransport>,
    ) -> Self {
        Self::new_for_tests_with_auth_state(discovery_url, transport, DiscoveryState::new("test"))
    }

    #[doc(hidden)]
    #[cfg(feature = "_test_support")]
    pub fn new_for_tests_with_auth_state(
        discovery_url: impl Into<String>,
        transport: Arc<dyn BrokerClientTransport>,
        auth_state: DiscoveryState,
    ) -> Self {
        let cell = tokio::sync::OnceCell::new();
        // OnceCell::set returns Err only if the cell is already full;
        // we just created it, so this is infallible.
        let _ = cell.set(transport);
        Self {
            discovery_url: discovery_url.into(),
            transport: cell,
            auth_state,
            services: parking_lot::RwLock::default(),
        }
    }
}

/// Build the real broker-client Layer around an injected transport and its
/// published roots. Integration tests use this to exercise per-connection
/// routing and watch coalescing without opening a daemon socket.
#[doc(hidden)]
#[cfg(feature = "_test_support")]
pub async fn new_layer_for_tests(transport: Arc<dyn BrokerClientTransport>) -> Result<LayerHandle> {
    layer::BrokerClientLayer::new_for_tests(transport, DiscoveryState::new("test"), None).await
}

/// Test-only variant that exposes the same identity state to a controlled
/// transport so credential-rotation authorization boundaries are falsifiable.
#[doc(hidden)]
#[cfg(feature = "_test_support")]
pub async fn new_layer_for_tests_with_auth_state(
    transport: Arc<dyn BrokerClientTransport>,
    auth_state: DiscoveryState,
) -> Result<LayerHandle> {
    layer::BrokerClientLayer::new_for_tests(transport, auth_state, None).await
}

/// Test-only variant whose synthetic connection reads a real direct-endpoint
/// token file while verifying acceptance through the injected transport.
#[doc(hidden)]
#[cfg(feature = "_test_support")]
pub async fn new_layer_for_tests_with_token_file(
    transport: Arc<dyn BrokerClientTransport>,
    auth_state: DiscoveryState,
    token_file: String,
) -> Result<LayerHandle> {
    layer::BrokerClientLayer::new_for_tests(transport, auth_state, Some(token_file)).await
}

/// Per-connection object operations used by `BrokerClientLayer`, with
/// `ConnectionSet`-driven recovery for replayable calls.
impl BrokerClientBackend {
    pub async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "broker.stat",
            op = "stat",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .stat(target.resolved_address, opts)
                .await
        })
        .await
    }

    pub async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        // Boundary sanity: reject inverted byte ranges before any wire
        // call. The broker daemon would reject this too (the
        // gateway-side range follower can't satisfy `end < start`), but
        // catching at the plugin boundary saves a round-trip and gives
        // a precise `InvalidArgument` rather than a downstream
        // `Internal` from whichever upstream backend the broker
        // dispatches to.
        if let Some(range) = opts.range.as_ref()
            && let Some(end) = range.end_inclusive
            && end < range.start
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "broker read: inverted byte range: start={} end_inclusive={end}",
                    range.start,
                ),
            ));
        }
        let span = tracing::debug_span!(
            "broker.read",
            op = "read",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .read(target.resolved_address, opts)
                .await
        })
        .await
    }

    pub async fn write(
        &self,
        target: ResolvedTarget,
        bytes: Vec<u8>,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::debug_span!(
            "broker.write",
            op = "write",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
        match self
            .transport()
            .await?
            .write(target.resolved_address, Body::Bytes(bytes), opts)
            .await?
        {
            WriteStep::Done(result) => Ok(result),
            WriteStep::Redirects(_) => Err(Error::new(
                ErrorCode::Unsupported,
                "broker write: upstream emitted redirects; \
                 the broker-bypass redirect-forwarding path lives in write_redirect (not yet wired)",
            )),
        }
            })
        .await
    }

    pub async fn write_stream(
        &self,
        target: ResolvedTarget,
        stream: ovstorage_plugin::BodyStream,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::debug_span!(
            "broker.write",
            op = "write",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            match self
                .transport()
                .await?
                .write(target.resolved_address, Body::Stream(stream), opts)
                .await?
            {
                WriteStep::Done(result) => Ok(result),
                WriteStep::Redirects(_) => Err(Error::new(
                    ErrorCode::Unsupported,
                    "broker write_stream: upstream emitted redirects",
                )),
            }
        })
        .await
    }

    pub async fn write_redirect(
        &self,
        target: ResolvedTarget,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        // `size_hint = None` is forwarded faithfully (no boundary
        // refusal): the broker daemon's `Broker::write_redirect`
        // delegates to the backend-emitted write-redirect protocol
        // (`stack.write_redirect`), which accepts unknown size and lets
        // the backend presign the redirect targets. Refusing here would
        // deny a path the wire fully supports. This contrasts with the
        // nucleus plugin's `spi.rs::write_redirect` (LFT multipart needs
        // total length to compute part offsets) — the broker wire is not
        // multipart.
        let span = tracing::debug_span!(
            "broker.write",
            op = "write",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            // Body-less unary RPC; UNIMPLEMENTED upstream surfaces as
            // `Unsupported` so the gateway falls back to write / write_stream.
            self.transport()
                .await?
                .write_redirect(target.resolved_address, opts)
                .await
        })
        .await
    }

    pub async fn delete(
        &self,
        target: ResolvedTarget,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "broker.delete",
            op = "delete",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .delete(target.resolved_address, opts)
                .await
        })
        .await
    }

    /// Open the daemon's streamed listing. The daemon follows any upstream
    /// continuation on its own stack; the transport yields entries frame by
    /// frame and the open-time token ends the stream between entries.
    pub async fn list_stream(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let span = tracing::debug_span!(
            "broker.list",
            op = "list",
            object.address = %RedactedUrl(&prefix.resolved_address),
        );
        let _guard = span.enter();
        let stream_cancel = cancel.clone();
        race_cancel(cancel.as_ref(), async move {
            let stream = self
                .transport()
                .await?
                .list(prefix.resolved_address, opts)
                .await?;
            Ok(cancel_list_stream(stream, stream_cancel))
        })
        .await
    }

    pub async fn list_versions(
        &self,
        target: ResolvedTarget,
        opts: ListVersionsOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let span = tracing::debug_span!(
            "broker.list_versions",
            op = "list_versions",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        let stream_cancel = cancel.clone();
        race_cancel(cancel.as_ref(), async move {
            let stream = self
                .transport()
                .await?
                .list_versions(target.resolved_address, opts)
                .await?;
            Ok(cancel_list_stream(stream, stream_cancel))
        })
        .await
    }

    pub async fn get_latest_version(
        &self,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "broker.get_latest_version",
            op = "get_latest_version",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .get_latest_version(target.resolved_address)
                .await
        })
        .await
    }

    pub async fn watch_directory(
        &self,
        prefix: ResolvedTarget,
        opts: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendChangeStream> {
        let span = tracing::debug_span!(
            "broker.watch_directory",
            op = "watch_directory",
            object.address = %RedactedUrl(&prefix.resolved_address),
        );
        let _guard = span.enter();
        let transport_cancel = cancel.clone();
        race_cancel(cancel.as_ref(), async move {
            let stream = self
                .transport()
                .await?
                .watch_directory_with_cancel(prefix.resolved_address, opts, transport_cancel)
                .await?;
            let translated: BackendChangeStream = Box::new(stream.filter_map(|event| {
                event.map_or_else(
                    |error| Some(Err(error)),
                    |event| broker_watch_directory_event_to_backend(event).map(Ok),
                )
            }));
            Ok(translated)
        })
        .await
    }

    pub async fn create_directory(
        &self,
        target: ResolvedTarget,
        opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let span = tracing::debug_span!(
            "broker.create_directory",
            op = "create_directory",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            let info = self
                .transport()
                .await?
                .create_directory(target.resolved_address, opts)
                .await?;
            Ok(backend_item_info(info))
        })
        .await
    }

    pub async fn delete_directory(
        &self,
        target: ResolvedTarget,
        opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "broker.delete_directory",
            op = "delete_directory",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .delete_directory(target.resolved_address, opts)
                .await
        })
        .await
    }

    pub async fn copy(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let span = tracing::debug_span!(
            "broker.copy",
            op = "copy",
            object.address = %RedactedUrl(&src.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            let result = self
                .transport()
                .await?
                .copy(src.resolved_address, dest.resolved_address, opts)
                .await?;
            Ok(WriteStep::Done(result))
        })
        .await
    }

    pub async fn rename(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "broker.rename",
            op = "rename",
            object.address = %RedactedUrl(&src.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .rename(src.resolved_address, dest.resolved_address, opts)
                .await
        })
        .await
    }

    pub async fn update_metadata(
        &self,
        target: ResolvedTarget,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let span = tracing::debug_span!(
            "broker.update_metadata",
            op = "update_metadata",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            let info = self
                .transport()
                .await?
                .update_metadata(target.resolved_address, opts)
                .await?;
            Ok(backend_item_info(info))
        })
        .await
    }

    pub async fn check_access(
        &self,
        target: ResolvedTarget,
        ops: AccessOps,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        let span = tracing::debug_span!(
            "broker.check_access",
            op = "check_access",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            self.transport()
                .await?
                .check_access(target.resolved_address, ops)
                .await
        })
        .await
    }

    pub async fn continue_write(
        &self,
        target: ResolvedTarget,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let span = tracing::debug_span!(
            "broker.write",
            op = "write",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let _guard = span.enter();
        race_cancel(cancel.as_ref(), async move {
            ovstorage_plugin::validate_redirect_results(&redirects, &results)?;
            self.transport()
                .await?
                .continue_write(target.resolved_address, redirects, results)
                .await
        })
        .await
    }

    pub async fn watch_address_roots(
        &self,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendAddressRootsStream> {
        race_cancel(cancel.as_ref(), async move {
            // Translate protocol `AddressRootsChange` -> SPI variant per frame.
            // The two enums match by shape; the SPI must not depend on the
            // broker protocol crate.
            use futures::StreamExt;
            let transport_stream = self.transport().await?.watch_address_roots().await?;
            let translated = transport_stream.map(|item| {
                item.map(|change| match change {
                    protocol::AddressRootsChange::Snapshot(roots) => {
                        AddressRootsChange::Snapshot(roots)
                    }
                    protocol::AddressRootsChange::Added(roots) => AddressRootsChange::Added(roots),
                    protocol::AddressRootsChange::Removed(roots) => {
                        AddressRootsChange::Removed(roots)
                    }
                })
            });
            let boxed: BackendAddressRootsStream = Box::pin(translated);
            Ok(boxed)
        })
        .await
    }
}

impl BrokerClientBackend {
    /// Resolve the broker transport, populating the per-backend cache on
    /// first call. The interceptor shares `auth_state`, so token rotation
    /// reaches the live channel without rebuild. Transient failures leave
    /// the cell empty (matches `OnceCell::get_or_try_init`).
    async fn transport(&self) -> Result<Arc<dyn BrokerClientTransport>> {
        self.transport
            .get_or_try_init(|| async {
                let (transport, services) =
                    open_transport(&self.discovery_url, Some(self.auth_state.clone())).await?;
                if let Some(services) = services {
                    self.set_services(services);
                }
                Ok(transport)
            })
            .await
            .cloned()
    }
}

fn discovery_url(config: &std::collections::HashMap<String, ConfigValue>) -> Result<String> {
    let value = match config.get("address") {
        Some(ConfigValue::String(value)) => value,
        Some(_) => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker address must be a string",
            ));
        }
        None => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "missing broker address",
            ));
        }
    };
    normalize_discovery_url(value)
}

/// Decoded `[connection.auth]` block. Mode/auth coherence is enforced
/// at parse time: `token_file` is direct-mode only, `client_secret_file`
/// is discovery-mode only.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
struct ConnectionAuthBlock {
    /// Bearer token sourced from a file (k8s SA token, vault-injected secret).
    /// Direct gRPC mode only.
    #[serde(default)]
    token_file: Option<String>,
    /// OAuth2 `client_credentials` grant secret. Discovery mode only.
    #[serde(default)]
    client_secret_file: Option<String>,
}

impl ConnectionAuthBlock {
    fn parse(config: &std::collections::HashMap<String, ConfigValue>) -> Result<Option<Self>> {
        let toml = match config.get("auth") {
            Some(ConfigValue::Toml(s)) => s,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "broker [connection.auth] must be a table",
                ));
            }
            None => return Ok(None),
        };
        // The host wraps the table under its key when reserializing nested
        // config; unwrap before parsing.
        let outer: toml::Value = toml.parse().map_err(|err| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("broker [connection.auth] is not valid TOML: {err}"),
            )
        })?;
        let inner: toml::Value = outer
            .as_table()
            .and_then(|t: &toml::value::Table| t.get("auth"))
            .cloned()
            .unwrap_or(outer);
        let block: ConnectionAuthBlock = inner.try_into().map_err(|err: toml::de::Error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("broker [connection.auth] shape: {err}"),
            )
        })?;
        if block.token_file.is_some() && block.client_secret_file.is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker [connection.auth]: set token_file OR client_secret_file, not both",
            ));
        }
        Ok(Some(block))
    }

    fn validate_against_address(&self, address: &str) -> Result<()> {
        let is_direct = address.starts_with("grpc")
            || address.starts_with("unix:")
            || address.starts_with("npipe:");
        let is_discovery = address.starts_with("http://") || address.starts_with("https://");
        if self.token_file.is_some() && !is_direct {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker [connection.auth] token_file requires a direct address \
                 (grpc[+tls/+tcp]://, unix:, npipe:); discovery mode (http(s)://) does \
                 not need it because the broker advertises auth-config",
            ));
        }
        if self.client_secret_file.is_some() && !is_discovery {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker [connection.auth] client_secret_file requires a discovery \
                 address (http(s)://); direct mode has no token endpoint to drive a \
                 client_credentials grant against",
            ));
        }
        Ok(())
    }
}

fn read_token_file(path: &std::path::Path) -> Result<String> {
    let contents = std::fs::read_to_string(path).map_err(|err| {
        Error::new(
            ErrorCode::CredentialUnavailable,
            format!("broker token_file '{}' read failed: {err}", path.display()),
        )
    })?;
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorCode::CredentialUnavailable,
            format!("broker token_file '{}' is empty", path.display()),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_discovery_url(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "broker address must not be empty",
        ));
    }
    // Absolute path → unix socket.
    if trimmed.starts_with('/') {
        return Ok(format!("unix:{trimmed}"));
    }
    // pipe:NAME shorthand → npipe URL.
    if let Some(name) = trimmed.strip_prefix("pipe:") {
        let name = name.trim_start_matches('/').trim_matches('/');
        if name.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker address 'pipe:' must include a pipe name",
            ));
        }
        return Ok(format!("npipe:/{name}"));
    }
    // Windows native form `\\.\pipe\NAME`.
    if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with(r"\\?\pipe\") {
        let name = trimmed.rsplit('\\').next().unwrap_or("");
        if name.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "broker address must include a pipe name",
            ));
        }
        return Ok(format!("npipe:/{name}"));
    }
    let trimmed = trimmed.trim_end_matches('/');
    if has_local_direct_endpoint_scheme(trimmed) {
        url::Url::parse(trimmed).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("broker address must be a URL: {error}"),
            )
        })?;
        return Ok(trimmed.to_string());
    }
    if trimmed.contains("://") && url::Url::parse(trimmed).is_ok() {
        return Ok(trimmed.to_string());
    }
    let scheme = if should_infer_http(trimmed) {
        "http"
    } else {
        "https"
    };
    Ok(format!("{scheme}://{trimmed}")
        .trim_end_matches('/')
        .to_string())
}

async fn transport_for_with_auth(
    discovery_url: &str,
    auth_state: Option<DiscoveryState>,
) -> Result<Arc<dyn BrokerClientTransport>> {
    open_transport(discovery_url, auth_state)
        .await
        .map(|(transport, _)| transport)
}

/// Open a transport to the broker at `discovery_url`, with the services its
/// discovery document lists; `None` for a direct endpoint, which has no
/// document.
async fn open_transport(
    discovery_url: &str,
    auth_state: Option<DiscoveryState>,
) -> Result<(
    Arc<dyn BrokerClientTransport>,
    Option<services::BrokerServices>,
)> {
    let (client, services) = open_client(discovery_url, auth_state).await?;
    Ok((Arc::new(client), services))
}

/// The broker client behind [`open_transport`], unconnected.
async fn open_client(
    discovery_url: &str,
    auth_state: Option<DiscoveryState>,
) -> Result<(TonicBrokerClient, Option<services::BrokerServices>)> {
    let discovery_url = normalize_discovery_url(discovery_url)?;
    let policy = auth_state
        .as_ref()
        .map(DiscoveryState::plaintext_policy)
        .unwrap_or_default();
    let (endpoint, services, named_by) =
        if let Some(endpoint) = parse_direct_endpoint(&discovery_url, policy)? {
            (endpoint, None, None)
        } else {
            let (endpoint, services) = fetch_discovery(&discovery_url, policy).await?;
            let origin = url::Url::parse(&discovery_url).map_err(|error| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!("broker address must be a URL: {error}"),
                )
            })?;
            (
                parse_broker_endpoint(&endpoint, policy)?,
                Some(services),
                Some(origin),
            )
        };
    let mut client = TonicBrokerClient::new(endpoint);
    if let Some(origin) = named_by {
        client = client.named_by(origin);
    }
    if let Some(state) = auth_state {
        client = client.with_auth_state(state);
    }
    Ok((client, services))
}

/// gRPC client type cached inside `TonicBrokerClient`; wraps the tonic
/// `Channel` with `AuthorizationInterceptor`.
type CachedClient = pb::broker_service_client::BrokerServiceClient<
    tonic::service::interceptor::InterceptedService<
        tonic::transport::Channel,
        AuthorizationInterceptor,
    >,
>;

#[derive(Clone)]
struct TonicBrokerClient {
    endpoint: BrokerEndpoint,
    /// Lazy-init cache of the connected gRPC client. `Channel::clone` is
    /// cheap (the connector is shared via `Arc`); the outer `Arc<OnceCell>`
    /// keeps `TonicBrokerClient: Clone` while ensuring all clones share
    /// one channel.
    client: Arc<tokio::sync::OnceCell<CachedClient>>,
    /// Always set (empty `DiscoveryState` for no-auth deployments) so the
    /// interceptor can read the current access token on every RPC.
    auth_state: DiscoveryState,
    /// The discovery origin whose document named this endpoint; `None` for a
    /// configured (direct) endpoint. A bearer goes only to an endpoint named
    /// by a document the credential rule trusts.
    named_by: Option<url::Url>,
}

struct BrokerWatchDirectoryStream {
    receiver: mpsc::IntoIter<Result<ChangeEvent>>,
    cancel: CancellationToken,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Iterator for BrokerWatchDirectoryStream {
    type Item = Result<ChangeEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        self.receiver.next()
    }
}

impl Drop for BrokerWatchDirectoryStream {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl TonicBrokerClient {
    fn new(endpoint: BrokerEndpoint) -> Self {
        Self {
            endpoint,
            client: Arc::new(tokio::sync::OnceCell::new()),
            auth_state: DiscoveryState::new("default"),
            named_by: None,
        }
    }

    fn named_by(mut self, origin: url::Url) -> Self {
        self.named_by = Some(origin);
        self
    }

    /// A client for the same broker with its own, not-yet-opened channel: the
    /// same endpoint, auth state and naming origin, so the channel it opens is
    /// gated exactly like this one's. Every second channel to the broker (a
    /// watch bridge on its own runtime, for one) is built here, never from
    /// [`Self::new`], which knows none of the connection's trust.
    fn fresh_channel(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            client: Arc::new(tokio::sync::OnceCell::new()),
            auth_state: self.auth_state.clone(),
            named_by: self.named_by.clone(),
        }
    }

    /// The interceptor for this client's TCP channel to `uri`: it attaches the
    /// bearer only where the credential rule trusts both the channel and the
    /// document that named it.
    fn tcp_interceptor(&self, uri: &str) -> Result<AuthorizationInterceptor> {
        let channel_url = url::Url::parse(uri).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid broker gRPC endpoint '{uri}': {error}"),
            )
        })?;
        Ok(AuthorizationInterceptor::for_channel(
            self.auth_state.clone(),
            &channel_url,
            self.named_by.as_ref(),
        ))
    }

    fn with_auth_state(mut self, state: DiscoveryState) -> Self {
        self.auth_state = state;
        self
    }

    /// Return the cached `BrokerServiceClient`, populating on first call.
    async fn connect(&self) -> Result<CachedClient> {
        self.client
            .get_or_try_init(|| self.establish())
            .await
            .cloned()
    }

    /// One-shot channel establishment.
    async fn establish(&self) -> Result<CachedClient> {
        let (uri, plaintext) = match &self.endpoint {
            BrokerEndpoint::Tcp {
                channel_uri,
                plaintext,
            } => (channel_uri.clone(), *plaintext),
            BrokerEndpoint::UnixSocket(path) => {
                tracing::debug!(
                    target: "ovstorage.broker.transport",
                    path = %path,
                    "broker: connecting via Unix socket"
                );
                let result = connect_unix_socket(path, self.auth_state.clone()).await;
                if result.is_ok() {
                    tracing::info!(
                        target: "ovstorage.broker.transport",
                        path = %path,
                        "broker: Unix socket transport established"
                    );
                }
                return result;
            }
            BrokerEndpoint::NamedPipe(name) => {
                tracing::debug!(
                    target: "ovstorage.broker.transport",
                    pipe = %name,
                    "broker: connecting via named pipe"
                );
                let result = connect_named_pipe(name, self.auth_state.clone()).await;
                if result.is_ok() {
                    tracing::info!(
                        target: "ovstorage.broker.transport",
                        pipe = %name,
                        "broker: named pipe transport established"
                    );
                }
                return result;
            }
        };
        tracing::debug!(
            target: "ovstorage.broker.transport",
            uri = %uri,
            plaintext,
            "broker: establishing gRPC TCP connection"
        );
        let mut endpoint =
            tonic::transport::Endpoint::from_shared(uri.clone()).map_err(|error| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid broker gRPC endpoint '{uri}': {error}"),
                )
            })?;
        // HTTP/2 keepalive on the TCP path. Without it, idle proxies
        // (NLB / cloud LBs / corp middleboxes) silently drop bidi auth and
        // server-streaming `watch_*` RPCs because L4 LBs can't see the
        // gRPC PING frames as activity. Symmetric with the server-side
        // policy in `ovstorage-broker/src/grpc.rs` and the omnistorage
        // plugin's transport. Unix-socket and named-pipe paths skip this
        // since they don't traverse a network.
        endpoint = endpoint
            .tcp_nodelay(true)
            .http2_keep_alive_interval(BROKER_KEEPALIVE_INTERVAL)
            .keep_alive_timeout(BROKER_KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true);
        if !plaintext {
            endpoint = endpoint
                .tls_config(tls::combined_tls_config())
                .map_err(|error| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid broker TLS endpoint '{uri}': {error}"),
                    )
                })?;
        }
        let interceptor = self.tcp_interceptor(&uri)?;
        let channel = endpoint.connect().await.map_err(|error| {
            bring_up::mark_certificate(
                Error::new(
                    ErrorCode::BrokerUnavailable,
                    format!("failed to connect to broker gRPC endpoint '{uri}': {error}"),
                ),
                &error,
            )
        })?;
        tracing::info!(
            target: "ovstorage.broker.transport",
            uri = %uri,
            "broker: gRPC TCP transport established"
        );
        Ok(
            pb::broker_service_client::BrokerServiceClient::with_interceptor(channel, interceptor)
                .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
        )
    }
}

#[cfg(unix)]
async fn connect_unix_socket(path: &str, auth_state: DiscoveryState) -> Result<CachedClient> {
    let path = path.to_string();
    let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
        .map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid local Unix broker endpoint template: {error}"),
            )
        })?
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move {
                tokio::net::UnixStream::connect(path)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::BrokerUnavailable,
                format!("failed to connect to broker Unix socket: {error}"),
            )
        })?;
    Ok(
        pb::broker_service_client::BrokerServiceClient::with_interceptor(
            channel,
            AuthorizationInterceptor::new(auth_state),
        )
        .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
    )
}

#[cfg(not(unix))]
async fn connect_unix_socket(path: &str, _auth_state: DiscoveryState) -> Result<CachedClient> {
    Err(Error::new(
        ErrorCode::Unsupported,
        format!("unix socket broker endpoint '{path}' is not available on this platform"),
    ))
}

#[cfg(windows)]
async fn connect_named_pipe(name: &str, auth_state: DiscoveryState) -> Result<CachedClient> {
    let pipe_path = named_pipe_path(name);
    let endpoint = tonic::transport::Endpoint::try_from("http://[::]:50051").map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("invalid local named-pipe broker endpoint template: {error}"),
        )
    })?;
    let mut last_error = None;
    for _ in 0..20 {
        let pipe_path = pipe_path.clone();
        match endpoint
            .connect_with_connector(tower::service_fn(move |_| {
                let pipe_path = pipe_path.clone();
                async move {
                    tokio::net::windows::named_pipe::ClientOptions::new()
                        .open(pipe_path)
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
        {
            Ok(channel) => {
                return Ok(
                    pb::broker_service_client::BrokerServiceClient::with_interceptor(
                        channel,
                        AuthorizationInterceptor::new(auth_state),
                    )
                    .max_decoding_message_size(protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE),
                );
            }
            Err(error) => {
                last_error = Some(error);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }
    Err(Error::new(
        ErrorCode::BrokerUnavailable,
        format!(
            "failed to connect to broker named pipe: {}",
            last_error
                .map(|error| format!("{error:?}"))
                .unwrap_or_else(|| "transport error".into())
        ),
    ))
}

#[cfg(not(windows))]
async fn connect_named_pipe(name: &str, _auth_state: DiscoveryState) -> Result<CachedClient> {
    Err(Error::new(
        ErrorCode::Unsupported,
        format!("named pipe broker endpoint '{name}' is not available on this platform"),
    ))
}

#[cfg(windows)]
fn named_pipe_path(name: &str) -> String {
    let trimmed = name.trim().trim_matches(['/', '\\']);
    if trimmed.starts_with("\\\\.\\pipe\\") {
        trimmed.to_string()
    } else {
        format!("\\\\.\\pipe\\{trimmed}")
    }
}

fn upstream_auth_request(
    address: &Url,
    capability: InteractiveAuthCapability,
) -> tonic::Request<pb::AuthRequest> {
    let mut request = tonic::Request::new(pb::AuthRequest {
        address: protocol::object_address_to_proto(address),
    });
    request.metadata_mut().insert(
        protocol::X_OV_IAUTH,
        protocol::capability_metadata_value(capability),
    );
    request
}

#[async_trait::async_trait]
impl BrokerClientTransport for TonicBrokerClient {
    async fn list_address_roots(&self) -> Result<Vec<AddressRoot>> {
        let mut client = self.connect().await?;
        let response = client
            .list_address_roots(pb::ListAddressRootsRequest {})
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        response
            .roots
            .into_iter()
            .map(protocol::address_root_from_proto)
            .collect()
    }

    async fn watch_address_roots(
        &self,
    ) -> Result<ovstorage_broker_protocol::AddressRootsChangeStream> {
        use futures::StreamExt;
        let mut client = self.connect().await?;
        let response = client
            .watch_address_roots(pb::WatchAddressRootsRequest {})
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        // tonic `Status` -> stream item `Err`; proto decode failures
        // (missing oneof variant) become `Unsupported`.
        let stream = response.map(|frame| match frame {
            Ok(change) => protocol::address_roots_change_from_proto(change),
            Err(status) => Err(protocol::status_to_error(status)),
        });
        Ok(Box::pin(stream))
    }

    async fn stat(&self, address: Url, options: StatOptions) -> Result<ObjectInfo> {
        let mut client = self.connect().await?;
        let response = client
            .stat(pb::StatRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::stat_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        protocol::object_info_from_proto(response.info)
    }

    async fn read(&self, address: Url, options: ReadOptions) -> Result<ReadResult> {
        let mut client = self.connect().await?;
        let mut stream = client
            .read(pb::ReadRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::read_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        let Some(response) = stream.message().await.map_err(protocol::status_to_error)? else {
            return Err(Error::new(
                ErrorCode::BrokerUnavailable,
                "broker read stream ended before returning a result",
            ));
        };
        // First frame must be `info` (alone, then body..., or then redirect)
        // or a standalone `redirect`. Anything else is a protocol violation.
        match response.result.ok_or_else(|| {
            Error::new(
                ErrorCode::BrokerUnavailable,
                "broker read response is empty",
            )
        })? {
            pb::read_response::Result::Info(info) => {
                // `info, redirect` is an allowed sequence: peek the second
                // frame; on `Redirect` (no body), surface `ReadResult::Redirect`
                // so the host follows the pre-signed origin URL. Otherwise
                // build the body stream prepending the first chunk pulled.
                let info = protocol::object_info_from_proto(Some(info))?;
                let second = stream.message().await.map_err(protocol::status_to_error)?;
                match second.and_then(|m| m.result) {
                    Some(pb::read_response::Result::Redirect(redirect)) => {
                        protocol::read_redirect_from_proto(redirect).map(ReadResult::Redirect)
                    }
                    Some(pb::read_response::Result::Body(chunk)) => {
                        let read_stream = grpc_read_stream_with_initial_body(stream, chunk);
                        Ok(ReadResult::Stream {
                            stream: read_stream,
                            info,
                        })
                    }
                    Some(pb::read_response::Result::Info(_)) => Err(Error::new(
                        ErrorCode::Internal,
                        "protocol violation: broker emitted info after info",
                    )),
                    None => Ok(ReadResult::Stream {
                        stream: empty_read_stream(),
                        info,
                    }),
                }
            }
            pb::read_response::Result::Redirect(redirect) => {
                protocol::read_redirect_from_proto(redirect).map(ReadResult::Redirect)
            }
            pb::read_response::Result::Body(_) => Err(Error::new(
                ErrorCode::Internal,
                "protocol violation: broker emitted body before info",
            )),
        }
    }

    async fn write(&self, address: Url, body: Body, options: WriteOptions) -> Result<WriteStep> {
        let chunk_iter = protocol::body_to_chunk_iter(body)?;
        let open_request = pb::WriteRequest {
            step: Some(pb::write_request::Step::Open(pb::WriteOpen {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::write_options_to_proto(&options)),
            })),
        };
        // A chunk-pull error must propagate as gRPC RST_STREAM(CANCEL),
        // not graceful EOF on the request half — a graceful EOF would
        // tell the broker to commit whatever bytes it has buffered.
        // The pump task holds the channel sender alive after capturing
        // an error (`pending()`), keeping the request half open until
        // the coordinator drops the response handle (triggering
        // RST_STREAM) so the server sees `Err(Cancelled)` instead of
        // `Ok(None)`.
        let captured_error: Arc<Mutex<Option<Error>>> = Arc::new(Mutex::new(None));
        let captured_for_pump = captured_error.clone();
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let cancel_signal = Arc::new(Mutex::new(Some(cancel_tx)));
        let cancel_for_pump = cancel_signal.clone();
        let (request_tx, request_rx) = tokio::sync::mpsc::channel::<pb::WriteRequest>(4);
        request_tx
            .send(open_request)
            .await
            .map_err(|_| Error::new(ErrorCode::Internal, "broker write request channel closed"))?;
        tokio::spawn(async move {
            let mut chunks = chunk_iter;
            loop {
                let item = chunks.next();
                match item {
                    Some(Ok(bytes)) => {
                        if request_tx
                            .send(pb::WriteRequest {
                                step: Some(pb::write_request::Step::Chunk(bytes)),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Some(Err(err)) => {
                        if let Ok(mut slot) = captured_for_pump.lock() {
                            *slot = Some(err);
                        }
                        if let Ok(mut slot) = cancel_for_pump.lock()
                            && let Some(tx) = slot.take()
                        {
                            let _ = tx.send(());
                        }
                        // Hold the sender so tonic does not see a graceful
                        // half-close before the coordinator can RST_STREAM.
                        std::future::pending::<()>().await;
                        drop(request_tx);
                        return;
                    }
                    None => return,
                }
            }
        });
        let request_stream = tokio_stream::wrappers::ReceiverStream::new(request_rx);
        let mut client = self.connect().await?;
        // Race the RPC future against cancel_rx: a bidirectional streaming
        // RPC's response future does not resolve until the server's handler
        // returns, so if the pump captures a chunk error mid-stream the
        // server is blocked waiting for the next chunk and the future hangs.
        // Dropping the future on cancel propagates RST_STREAM(CANCEL) via
        // tonic's underlying HTTP/2 stream, which the server sees as
        // `Err(status.code() == Cancelled)`.
        let mut cancel_rx = cancel_rx;
        let mut response_result = std::pin::pin!(client.write(request_stream));
        let response_result = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                if let Some(err) = captured_error.lock().ok().and_then(|mut g| g.take()) {
                    return Err(err);
                }
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "broker write cancelled by chunk-pull error",
                ));
            }
            res = &mut response_result => res,
        };
        if let Some(err) = captured_error.lock().ok().and_then(|mut g| g.take()) {
            return Err(err);
        }
        let mut responses = response_result
            .map_err(protocol::status_to_error)?
            .into_inner();
        let response = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                drop(responses);
                if let Some(err) = captured_error.lock().ok().and_then(|mut g| g.take()) {
                    return Err(err);
                }
                return Err(Error::new(
                    ErrorCode::Cancelled,
                    "broker write cancelled by chunk-pull error",
                ));
            }
            msg = responses.message() => msg.map_err(protocol::status_to_error)?,
        };
        let Some(response) = response else {
            if let Some(err) = captured_error.lock().ok().and_then(|mut g| g.take()) {
                return Err(err);
            }
            return Err(Error::new(
                ErrorCode::BrokerUnavailable,
                "broker write stream ended before returning a result",
            ));
        };
        match response.step.ok_or_else(|| {
            Error::new(
                ErrorCode::BrokerUnavailable,
                "broker write response is empty",
            )
        })? {
            pb::write_response::Step::Done(result) => {
                protocol::write_result_from_proto(Some(result)).map(WriteStep::Done)
            }
            pb::write_response::Step::Redirects(batch) => {
                protocol::write_redirect_batch_from_proto(Some(batch)).map(WriteStep::Redirects)
            }
            pb::write_response::Step::AcceptUpload(_) => Err(Error::new(
                ErrorCode::Unsupported,
                "broker requested client streaming upload without a final write result",
            )),
        }
    }

    async fn write_redirect(
        &self,
        address: Url,
        options: WriteOptions,
    ) -> Result<WriteRedirectBatch> {
        let mut client = self.connect().await?;
        let response = client
            .write_redirect(pb::WriteRedirectRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::write_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        protocol::write_redirect_batch_from_proto(response.redirects)
    }

    async fn continue_write(
        &self,
        address: Url,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
    ) -> Result<WriteStep> {
        validate_redirect_results(&redirects, &results)?;
        let mut client = self.connect().await?;
        let response = client
            .continue_write(pb::ContinueWriteRequest {
                address: protocol::object_address_to_proto(&address),
                redirects: Some(protocol::write_redirect_batch_to_proto(&redirects)),
                results: Some(protocol::redirect_result_batch_to_proto(&results)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        match response.step.ok_or_else(|| {
            Error::new(
                ErrorCode::BrokerUnavailable,
                "broker continue_write response is empty",
            )
        })? {
            pb::continue_write_response::Step::Redirects(batch) => {
                protocol::write_redirect_batch_from_proto(Some(batch)).map(WriteStep::Redirects)
            }
            pb::continue_write_response::Step::Done(result) => {
                protocol::write_result_from_proto(Some(result)).map(WriteStep::Done)
            }
        }
    }

    async fn delete(&self, address: Url, options: DeleteOptions) -> Result<()> {
        let mut client = self.connect().await?;
        client
            .delete(pb::DeleteRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::delete_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?;
        Ok(())
    }

    async fn list(&self, prefix: Url, options: ListOptions) -> Result<ListStream> {
        let mut client = self.connect().await?;
        let frames = client
            .list(pb::ListRequest {
                prefix: protocol::object_address_to_proto(&prefix),
                options: Some(protocol::list_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        Ok(flatten_grpc_list_frames(frames, |frame| frame.items))
    }

    async fn list_versions(
        &self,
        address: Url,
        options: ListVersionsOptions,
    ) -> Result<ListStream> {
        let mut client = self.connect().await?;
        let frames = client
            .list_versions(pb::ListVersionsRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::list_versions_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        Ok(flatten_grpc_list_frames(frames, |frame| frame.items))
    }

    async fn get_latest_version(&self, address: Url) -> Result<ObjectInfo> {
        let mut client = self.connect().await?;
        let response = client
            .get_latest_version(pb::GetLatestVersionRequest {
                address: protocol::object_address_to_proto(&address),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        let version = response.version.ok_or_else(|| {
            ovstorage_plugin::Error::new(
                ovstorage_plugin::ErrorCode::Internal,
                "broker GetLatestVersion response missing version field",
            )
        })?;
        protocol::object_info_from_proto(Some(version))
    }

    async fn watch_directory(
        &self,
        prefix: Url,
        opts: WatchDirectoryOptions,
    ) -> Result<BrokerClientWatchDirectoryStream> {
        self.watch_directory_with_cancel(prefix, opts, None).await
    }

    async fn watch_directory_with_cancel(
        &self,
        prefix: Url,
        opts: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BrokerClientWatchDirectoryStream> {
        // The bridge opens its own channel on its own runtime; it is built
        // from this client so it carries the same bearer gate.
        let client = self.fresh_channel();
        let (sender, receiver) = mpsc::channel();
        // The coalescer supplies its upstream token here. For a direct,
        // resumable watch there is no coalescer, so the stream owns a fresh
        // token as before. In both cases the returned iterator's Drop guard
        // cancels the same token and joins the bridge before plugin unload.
        let cancel = cancel
            .map(|parent| parent.child_token())
            .unwrap_or_default();
        let bridge_cancel = cancel.clone();
        // Watch is a sync-Iterator FFI surface; the host drains via
        // blocking `recv`. `tokio::spawn` onto the plugin's runtime would
        // deadlock a single-thread test runtime whose only worker is the
        // thread now blocked on `recv`. Use a dedicated `std::thread` +
        // per-bridge `Runtime` until the watch surface itself goes async.
        let join = std::thread::Builder::new()
            .name("ovs-bc-watch".into())
            .spawn(move || {
                ovstorage_plugin::runtime_thread::mark_runtime_thread();
                let Ok(runtime) = ovstorage_plugin::runtime_thread::marked_multi_thread_runtime() else {
                    let _ = sender.send(Err(Error::new(
                        ErrorCode::BrokerUnavailable,
                        "failed to create broker watch_directory runtime",
                    )));
                    return;
                };
                runtime.block_on(async move {
                    let event_sender = sender.clone();
                    let cancel_before_open = bridge_cancel.clone();
                    let result = tokio::select! {
                        biased;
                        _ = cancel_before_open.cancelled() => Ok(()),
                        result = async move {
                            let mut grpc = client.connect().await?;
                            let mut stream = grpc
                                .watch_directory(protocol::watch_directory_request_to_proto(
                                    &prefix, &opts,
                                ))
                                .await
                                .map_err(protocol::status_to_error)?
                                .into_inner();
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = bridge_cancel.cancelled() => break,
                                    msg = stream.message() => {
                                        match msg.map_err(protocol::status_to_error)? {
                                            Some(response) => {
                                                let event = protocol::change_event_from_proto(response.event)?;
                                                if event_sender.send(Ok(event)).is_err() {
                                                    break;
                                                }
                                            }
                                            None => break,
                                        }
                                    }
                                }
                            }
                            Ok::<(), Error>(())
                        } => result,
                    };
                    if let Err(error) = result {
                        let _ = sender.send(Err(error));
                    }
                });
            })
            .expect("failed to spawn thread");
        Ok(Box::new(BrokerWatchDirectoryStream {
            receiver: receiver.into_iter(),
            cancel,
            join: Some(join),
        }))
    }

    async fn create_directory(
        &self,
        address: Url,
        options: CreateDirectoryOptions,
    ) -> Result<ObjectInfo> {
        let mut client = self.connect().await?;
        let response = client
            .create_directory(pb::CreateDirectoryRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::create_directory_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        protocol::object_info_from_proto(response.info)
    }

    async fn delete_directory(&self, address: Url, options: DeleteDirectoryOptions) -> Result<()> {
        let mut client = self.connect().await?;
        client
            .delete_directory(pb::DeleteDirectoryRequest {
                address: protocol::object_address_to_proto(&address),
                options: Some(protocol::delete_directory_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?;
        Ok(())
    }

    async fn copy(
        &self,
        source: Url,
        destination: Url,
        options: CopyOptions,
    ) -> Result<WriteResult> {
        let mut client = self.connect().await?;
        let response = client
            .copy(pb::CopyRequest {
                source: protocol::object_address_to_proto(&source),
                destination: protocol::object_address_to_proto(&destination),
                options: Some(protocol::copy_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        protocol::write_result_from_proto(response.result)
    }

    async fn rename(&self, source: Url, destination: Url, options: RenameOptions) -> Result<()> {
        let mut client = self.connect().await?;
        client
            .rename(pb::RenameRequest {
                source: protocol::object_address_to_proto(&source),
                destination: protocol::object_address_to_proto(&destination),
                options: Some(protocol::rename_options_to_proto(&options)),
            })
            .await
            .map_err(protocol::status_to_error)?;
        Ok(())
    }

    async fn update_metadata(
        &self,
        address: Url,
        options: UpdateMetadataOptions,
    ) -> Result<ObjectInfo> {
        let mut client = self.connect().await?;
        let response = client
            .update_metadata(pb::UpdateMetadataRequest {
                address: protocol::object_address_to_proto(&address),
                user_metadata_set: options.user_metadata_set,
                user_metadata_remove: options.user_metadata_remove,
                if_match: options.if_match.clone(),
                allow_rewrite_emulation: options.allow_rewrite_emulation,
                message: options.message,
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        protocol::object_info_from_proto(response.info)
    }

    async fn check_access(&self, address: Url, operations: AccessOps) -> Result<AccessDecision> {
        let mut client = self.connect().await?;
        let response = client
            .check_access(pb::CheckAccessRequest {
                address: protocol::object_address_to_proto(&address),
                operations: Some(protocol::access_ops_to_proto(&operations)),
            })
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        Ok(protocol::access_decision_from_proto(response.decision))
    }

    async fn auth_stream(
        &self,
        address: Url,
        capability: InteractiveAuthCapability,
    ) -> Result<ovstorage_broker_protocol::UpstreamAuthStream> {
        use futures::StreamExt;
        let mut client = self.connect().await?;
        let request = upstream_auth_request(&address, capability);
        let response = client
            .auth(request)
            .await
            .map_err(protocol::status_to_error)?
            .into_inner();
        let stream = response.map(|frame| match frame {
            Ok(envelope) => protocol::auth_event_from_proto_partial(envelope),
            Err(status) => Err(protocol::status_to_error(status)),
        });
        Ok(Box::pin(stream))
    }

    async fn register_credential(
        &self,
        address: Url,
        payload: ovstorage_broker_protocol::RegisterCredentialPayload,
    ) -> Result<()> {
        let mut client = self.connect().await?;
        let expires_at_unix_millis = payload
            .expires_at
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        client
            .register_credential(pb::RegisterCredentialRequest {
                address: protocol::object_address_to_proto(&address),
                access_token: payload.access_token,
                refresh_token: payload.refresh_token.unwrap_or_default(),
                expires_at_unix_millis,
            })
            .await
            .map_err(protocol::status_to_error)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BrokerEndpoint {
    Tcp {
        channel_uri: String,
        plaintext: bool,
    },
    UnixSocket(String),
    NamedPipe(String),
}

/// The broker client's schema-version 1 token table. It is empty: no
/// schema-version 1 document advertises the broker service, which is published
/// only in schema-version 2 by its fully-qualified name.
struct BrokerV1ServiceNames;

impl V1ServiceNames for BrokerV1ServiceNames {
    fn for_api_name(&self, _token: &str) -> Option<String> {
        None
    }
}

/// Map a non-2xx HTTP response from the services path discovery settled on
/// (`/api/v1/services`, after the v2 probe fell back) to a typed `Error`.
///
/// | Status class             | Codes          | `ErrorCode`         |
/// |--------------------------|----------------|---------------------|
/// | Auth required            | 401            | `AuthRequired`      |
/// | Permission denied        | 403            | `PermissionDenied`  |
/// | Permanent schema/deploy  | 404, 410       | `NotConfigured`     |
/// | Transient transport      | 408, 429, 5xx  | `BrokerUnavailable` |
///
/// 401 vs 403 split is deliberate: 401 lets the host invalidate creds and
/// retry; 403 is final (the authenticated principal lacks permission).
fn classify_discovery_status(
    status: reqwest::StatusCode,
    services_url: &str,
    discovery_url: &str,
) -> Error {
    use reqwest::StatusCode;
    match status {
        StatusCode::UNAUTHORIZED => Error::new(
            ErrorCode::AuthRequired,
            format!(
                "broker discovery requires authentication; \
                 auth-config at {discovery_url}/api/v1/auth-config"
            ),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("discovery_unauthorized".into()),
            expired_at: None,
        }),
        StatusCode::FORBIDDEN => Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "broker discovery at '{services_url}' returned 403 Forbidden: \
                 the authenticated principal is not permitted to enumerate \
                 broker services"
            ),
        ),
        StatusCode::NOT_FOUND | StatusCode::GONE => Error::new(
            ErrorCode::NotConfigured,
            format!(
                "broker discovery URL '{services_url}' returned {status}: \
                 endpoint is not a conformant broker"
            ),
        ),
        _ => Error::new(
            ErrorCode::BrokerUnavailable,
            format!("broker discovery request to '{services_url}' failed with status {status}"),
        ),
    }
}

/// The gRPC URL of the first discovered service advertising the broker
/// service. Schema-class failures all surface as `NotConfigured`.
fn broker_endpoint_from_services(
    services: &[ServiceEndpoint],
    services_url: &str,
) -> Result<String> {
    tracing::trace!(
        target: "ovstorage.broker.discovery",
        url = %services_url,
        services = ?services,
        "broker: discovered services",
    );
    find_service(services, BROKER_SERVICE_NAME)
        .map(|service| service.grpc.clone())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotConfigured,
                format!(
                    "broker services document from '{services_url}' does not advertise \
                     {BROKER_SERVICE_NAME}"
                ),
            )
        })
}

/// The broker's gRPC URL from its discovery document.
#[cfg(test)]
async fn fetch_discovered_broker_endpoint(discovery_url: &str) -> Result<String> {
    fetch_discovery(discovery_url, PlaintextPolicy::default())
        .await
        .map(|(endpoint, _)| endpoint)
}

/// Discover the broker's gRPC URL and the services it publishes:
/// `/api/v2/services` first, falling back to `/api/v1/services` exactly as
/// Client Library 2 does (see [`ovstorage_plugin::service_discovery`]). The
/// document is fetched without a credential, so the services it lists are
/// bound to the broker's realm only through the configured broker origin.
/// That origin and every redirect hop must pass `policy`.
async fn fetch_discovery(
    discovery_url: &str,
    policy: PlaintextPolicy,
) -> Result<(String, services::BrokerServices)> {
    let client = plaintext::http_client(policy)?;
    fetch_discovery_with(&client, discovery_url, policy).await
}

/// [`fetch_discovery`] over `client`, whose redirect policy is the caller's.
async fn fetch_discovery_with(
    client: &reqwest::Client,
    discovery_url: &str,
    policy: PlaintextPolicy,
) -> Result<(String, services::BrokerServices)> {
    policy.check_str(
        discovery_url,
        plaintext::Carries::Discovery,
        "broker discovery address",
    )?;
    // The discovery helper carries a transport failure as text, so a
    // certificate rejection is noted here while the error is still typed.
    let untrusted_certificate = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let outcome = discover_services(&BrokerV1ServiceNames, |path| {
        let client = client.clone();
        let services_url = format!("{discovery_url}{path}");
        let untrusted_certificate = untrusted_certificate.clone();
        async move {
            let response = client.get(&services_url).send().await.map_err(|error| {
                if bring_up::is_untrusted_certificate(&error) {
                    untrusted_certificate.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                format!(
                    "failed to fetch broker services: {}",
                    crate::plaintext::error_chain(&error)
                )
            })?;
            let status = response.status().as_u16();
            let body = async move {
                response
                    .bytes()
                    .await
                    .map(|body| body.to_vec())
                    .map_err(|error| format!("failed to read broker services body: {error}"))
            };
            Ok::<_, String>(ServicesResponse { status, body })
        }
    })
    .await;
    match outcome {
        Ok(found) => {
            let fetched_at = std::time::SystemTime::now();
            let endpoint = broker_endpoint_from_services(
                &found.services,
                &format!("{discovery_url}{}", found.path),
            )?;
            Ok((
                endpoint,
                services::BrokerServices::from_discovery(&found.services, fetched_at),
            ))
        }
        Err(DiscoveryFailure::Transport { path, error }) => {
            let error = Error::new(
                ErrorCode::BrokerUnavailable,
                format!("{error} (from '{discovery_url}{path}')"),
            );
            Err(
                if untrusted_certificate.load(std::sync::atomic::Ordering::Relaxed) {
                    error.with_next_action(bring_up::NEXT_ACTION_TRUST_CERTIFICATE)
                } else {
                    error
                },
            )
        }
        Err(
            DiscoveryFailure::TokenRejected { path, status }
            | DiscoveryFailure::Status { path, status },
        ) => Err(classify_discovery_status(
            reqwest::StatusCode::from_u16(status).unwrap_or(reqwest::StatusCode::BAD_GATEWAY),
            &format!("{discovery_url}{path}"),
            discovery_url,
        )),
        Err(DiscoveryFailure::Unusable { path, status, .. }) => Err(Error::new(
            ErrorCode::NotConfigured,
            format!(
                "broker services document from '{discovery_url}{path}' is unusable: {}",
                status.describe()
            ),
        )),
    }
}

fn parse_direct_endpoint(value: &str, policy: PlaintextPolicy) -> Result<Option<BrokerEndpoint>> {
    let parsed = url::Url::parse(value).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("broker address must be a URL: {error}"),
        )
    })?;
    match parsed.scheme() {
        "grpc" | "grpc+tcp" | "grpc+tls" | "unix" | "npipe" => {
            parse_broker_endpoint(value, policy).map(Some)
        }
        _ => Ok(None),
    }
}

fn parse_broker_endpoint(value: &str, policy: PlaintextPolicy) -> Result<BrokerEndpoint> {
    let parsed = url::Url::parse(value).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("broker endpoint must be a URL: {error}"),
        )
    })?;
    match parsed.scheme() {
        "grpc+tcp" | "http" => tcp_endpoint(&parsed, false, policy),
        "grpc+tls" | "https" => tcp_endpoint(&parsed, true, policy),
        "grpc" => {
            let host = parsed.host_str().unwrap_or("");
            let tls = !ovstorage::is_local_cleartext_host(host);
            tcp_endpoint(&parsed, tls, policy)
        }
        "unix" => {
            let path = parsed.path();
            if path.is_empty() || !path.starts_with('/') {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "unix broker endpoint must include an absolute socket path; use unix:/path or unix:///path",
                ));
            }
            Ok(BrokerEndpoint::UnixSocket(path.to_string()))
        }
        "npipe" => {
            let name = parsed.host_str().unwrap_or(parsed.path()).trim_matches('/');
            if name.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "npipe broker endpoint must include a pipe name",
                ));
            }
            Ok(BrokerEndpoint::NamedPipe(name.to_string()))
        }
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("unsupported broker endpoint scheme '{other}'"),
        )),
    }
}

fn has_local_direct_endpoint_scheme(value: &str) -> bool {
    value
        .split_once(':')
        .map(|(scheme, rest)| {
            rest.starts_with('/')
                && (scheme.eq_ignore_ascii_case("unix") || scheme.eq_ignore_ascii_case("npipe"))
        })
        .unwrap_or(false)
}

fn tcp_endpoint(parsed: &url::Url, tls: bool, policy: PlaintextPolicy) -> Result<BrokerEndpoint> {
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::new(ErrorCode::InvalidArgument, "broker endpoint has no host"))?;
    if !tls {
        policy.check(parsed, plaintext::Carries::Discovery, "broker endpoint")?;
    }
    let port = parsed.port_or_known_default().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "broker endpoint must include a port",
        )
    })?;
    let scheme = if tls { "https" } else { "http" };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(BrokerEndpoint::Tcp {
        channel_uri: format!("{scheme}://{host}:{port}"),
        plaintext: !tls,
    })
}

fn should_infer_http(value: &str) -> bool {
    let host = value
        .split_once('/')
        .map(|(host, _)| host)
        .unwrap_or(value)
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(value)
        .split_once(':')
        .map(|(host, _)| host)
        .unwrap_or(value)
        .trim_matches(['[', ']']);
    ovstorage::is_local_cleartext_host(host)
}

/// Bridge the post-`info` body cursor into [`ovstorage::ReadStream`],
/// optionally prepending an `initial` chunk pulled while peeking for an
/// `info, redirect` sequence. Only `body(_)` frames are valid past this
/// point; stray `info`/`redirect`/`None` is a protocol violation.
fn grpc_read_stream_with_initial_body(
    grpc_stream: tonic::Streaming<pb::ReadResponse>,
    initial: Vec<u8>,
) -> ovstorage::ReadStream {
    let stream = async_stream::stream! {
        if !initial.is_empty() {
            yield Ok(bytes::Bytes::from(initial));
        }
        let mut grpc_stream = grpc_stream;
        loop {
            match grpc_stream.message().await {
                Ok(Some(message)) => match message.result {
                    Some(pb::read_response::Result::Body(chunk)) => {
                        yield Ok(bytes::Bytes::from(chunk));
                    }
                    Some(pb::read_response::Result::Info(_)) => {
                        yield Err(Error::new(
                            ErrorCode::Internal,
                            "protocol violation: broker emitted info after info",
                        ));
                        return;
                    }
                    Some(pb::read_response::Result::Redirect(_)) => {
                        yield Err(Error::new(
                            ErrorCode::Internal,
                            "protocol violation: broker emitted redirect after body",
                        ));
                        return;
                    }
                    None => return,
                },
                Ok(None) => return,
                Err(status) => {
                    yield Err(protocol::status_to_error(status));
                    return;
                }
            }
        }
    };
    Box::pin(stream)
}

/// Empty `ReadStream` for zero-byte `info`-only responses.
fn empty_read_stream() -> ovstorage::ReadStream {
    Box::pin(async_stream::stream! {
        if false {
            yield Ok(bytes::Bytes::new());
        }
    })
}

fn backend_item_info(info: ObjectInfo) -> BackendItemInfo {
    BackendItemInfo {
        etag_strength: info.etag_strength,
        kind: info.kind,
        etag: info.etag,
        version: info.version,
        size: info.size,
        mtime: info.mtime,
        checksums: info.checksums,
        effective_permissions: info.effective_permissions,
        system_metadata: info.system_metadata,
        user_metadata: info.user_metadata,
        modified_by: info.modified_by,
        versioned_address: info.versioned_address,
    }
}

/// Flatten a server-streamed `List` / `ListVersions` RPC into entries.
///
/// One frame is decoded at a time; the next frame is requested only when the
/// consumer has pulled every entry of the current one, so the client holds at
/// most one frame of entries.
fn flatten_grpc_list_frames<F, R>(frames: tonic::Streaming<R>, items_of: F) -> ListStream
where
    R: Send + 'static,
    F: Fn(R) -> Vec<pb::ObjectInfo> + Send + 'static,
{
    Box::pin(async_stream::stream! {
        let mut frames = frames;
        loop {
            match frames.message().await {
                Ok(Some(frame)) => {
                    let decoded = match protocol::list_frame_items_from_proto(items_of(frame)) {
                        Ok(items) => items,
                        Err(error) => {
                            yield Err(error);
                            break;
                        }
                    };
                    for item in decoded {
                        yield Ok(item);
                    }
                }
                Ok(None) => break,
                Err(status) => {
                    yield Err(protocol::status_to_error(status));
                    break;
                }
            }
        }
    })
}

fn broker_watch_directory_event_to_backend(event: ChangeEvent) -> Option<BackendChangeEvent> {
    match event {
        ChangeEvent::Opened => None,
        ChangeEvent::Object {
            address,
            kind,
            etag,
            // The broker wire carries version/size/mtime alongside the
            // etag (see `ObjectChange` in broker.proto); pass them
            // through verbatim. The upstream plugin's notification
            // surface decides which of these are populated.
            version,
            size,
            mtime,
            at,
        } => Some(BackendChangeEvent::Object {
            address,
            kind,
            etag,
            version,
            size,
            mtime,
            at,
        }),
        ChangeEvent::Lapsed { since } => Some(BackendChangeEvent::Lapsed { since }),
    }
}

ovstorage_plugin::ovstorage_layer_plugin!(backend, layer::BrokerClientLayerFactory::default);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_item_info_preserves_etag_strength() {
        let info = ObjectInfo {
            address: ovstorage::address::parse("test://broker/object").unwrap(),
            kind: ObjectKind::File,
            etag: Some("validator".into()),
            etag_strength: ovstorage::EtagStrength::Weak,
            version: None,
            size: Some(1),
            mtime: None,
            checksums: Default::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        };

        let item = backend_item_info(info);
        assert_eq!(item.etag_strength, ovstorage::EtagStrength::Weak);
    }

    #[test]
    fn backend_item_info_preserves_versioned_address() {
        let pin = ovstorage::address::parse("test://broker/object?versionId=v1").unwrap();
        let info = ObjectInfo {
            address: ovstorage::address::parse("test://broker/object").unwrap(),
            kind: ObjectKind::File,
            etag: None,
            etag_strength: Default::default(),
            version: None,
            size: Some(1),
            mtime: None,
            checksums: Default::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: Some(pin.clone()),
        };

        let item = backend_item_info(info);
        assert_eq!(item.versioned_address, Some(pin));
    }

    #[allow(unused_imports)]
    #[test]
    fn broker_watch_directory_stream_drop_cancels_and_joins_bridge_thread() {
        let (sender, receiver) = mpsc::channel::<Result<ChangeEvent>>();
        drop(sender);
        let cancel = CancellationToken::new();
        let cancel_for_thread = cancel.clone();
        let joined = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let joined_for_thread = joined.clone();
        let join = std::thread::Builder::new()
            .name("ovs-bc-watch".into())
            .spawn(move || {
                while !cancel_for_thread.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                joined_for_thread.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .expect("failed to spawn thread");

        {
            let _stream = BrokerWatchDirectoryStream {
                receiver: receiver.into_iter(),
                cancel,
                join: Some(join),
            };
        }

        assert!(joined.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn descriptor_exposes_broker_kind() {
        let descriptor = crate::layer::broker_descriptor();
        assert_eq!(descriptor.kind, "broker");
        assert!(descriptor.supports_runtime_add);
        assert!(
            descriptor
                .config_schema
                .iter()
                .any(|field| field.key == "address")
        );
        assert!(
            !descriptor
                .config_schema
                .iter()
                .any(|field| field.key == "prefix")
        );
    }

    #[test]
    fn upstream_auth_request_stamps_the_selected_capability() {
        let address = Url::parse("gs://bucket/private/object.usd").unwrap();
        for capability in [
            InteractiveAuthCapability::None,
            InteractiveAuthCapability::Headless,
        ] {
            let request = upstream_auth_request(&address, capability);
            assert_eq!(
                protocol::capability_from_metadata(request.metadata()),
                capability,
            );
            assert_eq!(request.get_ref().address, address.as_str());
        }
    }

    #[test]
    fn discovery_url_normalization_infers_local_http_and_remote_https() {
        assert_eq!(
            normalize_discovery_url("localhost:8787/").unwrap(),
            "http://localhost:8787"
        );
        assert_eq!(
            normalize_discovery_url("127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            normalize_discovery_url("broker.local:8787/").unwrap(),
            "http://broker.local:8787"
        );
        assert_eq!(
            normalize_discovery_url("broker.example.com/").unwrap(),
            "https://broker.example.com"
        );
    }

    #[test]
    fn address_normalization_accepts_bare_paths_and_pipe_shorthand() {
        assert_eq!(
            normalize_discovery_url("/tmp/ovstorage.sock").unwrap(),
            "unix:/tmp/ovstorage.sock"
        );
        assert_eq!(
            normalize_discovery_url("pipe:ovstorage-test").unwrap(),
            "npipe:/ovstorage-test"
        );
    }

    #[test]
    fn address_normalization_rejects_empty_and_pipe_without_name() {
        assert!(normalize_discovery_url("").is_err());
        assert!(normalize_discovery_url("   ").is_err());
        assert!(normalize_discovery_url("pipe:").is_err());
    }

    #[test]
    fn connection_auth_block_rejects_both_fields() {
        let mut config = std::collections::HashMap::new();
        config.insert(
            "auth".into(),
            ConfigValue::Toml(
                "[auth]\ntoken_file = \"/tmp/t\"\nclient_secret_file = \"/tmp/s\"\n".into(),
            ),
        );
        let err = ConnectionAuthBlock::parse(&config).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn connection_auth_block_validates_against_address_scheme() {
        let token_only = ConnectionAuthBlock {
            token_file: Some("/tmp/t".into()),
            client_secret_file: None,
        };
        // token_file must be direct mode.
        assert!(
            token_only
                .validate_against_address("https://broker.example.com")
                .is_err()
        );
        assert!(
            token_only
                .validate_against_address("grpc+tls://broker:443")
                .is_ok()
        );
        assert!(
            token_only
                .validate_against_address("unix:/tmp/sock")
                .is_ok()
        );

        let secret_only = ConnectionAuthBlock {
            token_file: None,
            client_secret_file: Some("/tmp/s".into()),
        };
        // client_secret_file must be discovery mode.
        assert!(
            secret_only
                .validate_against_address("grpc+tls://broker:443")
                .is_err()
        );
        assert!(
            secret_only
                .validate_against_address("https://broker.example.com")
                .is_ok()
        );
    }

    #[test]
    fn connection_auth_block_parses_nested_or_flat_toml() {
        let mut config = std::collections::HashMap::new();
        config.insert(
            "auth".into(),
            ConfigValue::Toml("[auth]\ntoken_file = \"/var/run/secrets/sa-token\"\n".into()),
        );
        let block = ConnectionAuthBlock::parse(&config).unwrap().unwrap();
        assert_eq!(
            block.token_file.as_deref(),
            Some("/var/run/secrets/sa-token")
        );
        assert!(block.client_secret_file.is_none());
    }

    #[test]
    fn grpc_scheme_auto_selects_tls_by_host() {
        // grpc:// resolves to plaintext for local hosts, TLS for remote.
        let local =
            parse_broker_endpoint("grpc://127.0.0.1:8787", PlaintextPolicy::default()).unwrap();
        assert!(matches!(
            local,
            BrokerEndpoint::Tcp {
                plaintext: true,
                ..
            }
        ));
        let remote =
            parse_broker_endpoint("grpc://broker.example.com:8443", PlaintextPolicy::default())
                .unwrap();
        assert!(matches!(
            remote,
            BrokerEndpoint::Tcp {
                plaintext: false,
                ..
            }
        ));
    }

    #[test]
    fn discovery_url_normalization_preserves_local_direct_endpoint_schemes() {
        assert_eq!(
            normalize_discovery_url("unix:/tmp/ovstorage.sock").unwrap(),
            "unix:/tmp/ovstorage.sock"
        );
        assert_eq!(
            normalize_discovery_url("unix:///tmp/ovstorage.sock").unwrap(),
            "unix:///tmp/ovstorage.sock"
        );
        assert_eq!(
            normalize_discovery_url("npipe:/ovstorage-test").unwrap(),
            "npipe:/ovstorage-test"
        );
        assert_eq!(
            normalize_discovery_url("npipe:///ovstorage-test").unwrap(),
            "npipe:///ovstorage-test"
        );
    }

    #[test]
    fn broker_endpoint_parsing_accepts_grpc_aliases_and_rejects_remote_plaintext() {
        assert!(
            parse_broker_endpoint("grpc+tcp://127.0.0.1:4321", PlaintextPolicy::default()).is_ok()
        );
        assert!(parse_broker_endpoint("http://localhost:4321", PlaintextPolicy::default()).is_ok());
        assert!(
            parse_broker_endpoint(
                "grpc+tls://broker.example.com:443",
                PlaintextPolicy::default()
            )
            .is_ok()
        );
        assert!(
            parse_broker_endpoint("https://broker.example.com:443", PlaintextPolicy::default())
                .is_ok()
        );
        assert!(
            parse_broker_endpoint(
                "grpc+tcp://broker.example.com:4321",
                PlaintextPolicy::default()
            )
            .is_err()
        );
    }

    #[test]
    fn broker_endpoint_parsing_accepts_single_and_triple_slash_local_schemes() {
        assert_eq!(
            parse_broker_endpoint("unix:/tmp/ovstorage.sock", PlaintextPolicy::default()).unwrap(),
            BrokerEndpoint::UnixSocket("/tmp/ovstorage.sock".into())
        );
        assert_eq!(
            parse_broker_endpoint("unix:///tmp/ovstorage.sock", PlaintextPolicy::default())
                .unwrap(),
            BrokerEndpoint::UnixSocket("/tmp/ovstorage.sock".into())
        );
        assert_eq!(
            parse_broker_endpoint("npipe:/ovstorage-test", PlaintextPolicy::default()).unwrap(),
            BrokerEndpoint::NamedPipe("ovstorage-test".into())
        );
        assert_eq!(
            parse_broker_endpoint("npipe:///ovstorage-test", PlaintextPolicy::default()).unwrap(),
            BrokerEndpoint::NamedPipe("ovstorage-test".into())
        );
    }

    #[test]
    fn direct_endpoint_detection_keeps_http_urls_as_discovery_bases() {
        assert!(
            parse_direct_endpoint("grpc+tcp://127.0.0.1:4321", PlaintextPolicy::default())
                .unwrap()
                .is_some()
        );
        assert!(
            parse_direct_endpoint(
                "grpc+tls://broker.example.com:443",
                PlaintextPolicy::default()
            )
            .unwrap()
            .is_some()
        );
        assert!(
            parse_direct_endpoint("http://localhost:4321", PlaintextPolicy::default())
                .unwrap()
                .is_none()
        );
        assert!(
            parse_direct_endpoint("https://broker.example.com:443", PlaintextPolicy::default())
                .unwrap()
                .is_none()
        );
        assert!(
            parse_direct_endpoint("unix:/tmp/ovstorage.sock", PlaintextPolicy::default())
                .unwrap()
                .is_some()
        );
        assert!(
            parse_direct_endpoint("unix:///tmp/ovstorage.sock", PlaintextPolicy::default())
                .unwrap()
                .is_some()
        );
        assert!(
            parse_direct_endpoint("npipe:/ovstorage-test", PlaintextPolicy::default())
                .unwrap()
                .is_some()
        );
        assert!(
            parse_direct_endpoint("npipe:///ovstorage-test", PlaintextPolicy::default())
                .unwrap()
                .is_some()
        );
    }

    // Discovery status mapping:
    // 401 -> AuthRequired, 403 -> PermissionDenied,
    // 404/410 -> NotConfigured, 408/429/5xx -> BrokerUnavailable,
    // schema/parse -> NotConfigured.

    use reqwest::StatusCode;

    #[test]
    fn classify_401_surfaces_auth_required() {
        let err = classify_discovery_status(
            StatusCode::UNAUTHORIZED,
            "https://broker.example.com/api/v1/services",
            "https://broker.example.com",
        );
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        assert!(
            err.message().contains("auth-config"),
            "expected message to mention auth-config; got: {}",
            err.message()
        );
        match err.context() {
            Some(ErrorContext::Auth {
                reason, expired_at, ..
            }) => {
                assert_eq!(reason.as_deref(), Some("discovery_unauthorized"));
                assert!(expired_at.is_none());
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    #[test]
    fn classify_403_surfaces_permission_denied() {
        let err = classify_discovery_status(
            StatusCode::FORBIDDEN,
            "https://broker.example.com/api/v1/services",
            "https://broker.example.com",
        );
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(
            err.message().contains("403"),
            "expected message to mention 403; got: {}",
            err.message()
        );
        assert!(
            err.context().is_none(),
            "403 must not carry Auth context; got: {:?}",
            err.context()
        );
    }

    #[test]
    fn classify_404_410_surfaces_not_configured() {
        for status in [StatusCode::NOT_FOUND, StatusCode::GONE] {
            let err = classify_discovery_status(
                status,
                "https://broker.example.com/api/v1/services",
                "https://broker.example.com",
            );
            assert_eq!(err.code(), ErrorCode::NotConfigured);
        }
    }

    #[test]
    fn classify_transient_statuses_surface_broker_unavailable() {
        for status in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let err = classify_discovery_status(
                status,
                "https://broker.example.com/api/v1/services",
                "https://broker.example.com",
            );
            assert_eq!(
                err.code(),
                ErrorCode::BrokerUnavailable,
                "status {status} should map to BrokerUnavailable"
            );
        }
    }

    const BROKER_V2_DOCUMENT: &str = r#"{ "schema-version": 2, "services": [
        { "name": "rest", "rest": { "url": "https://rest.example.com", "endpoints": [] } },
        { "name": "broker", "grpc": { "url": "grpc+tls://broker.example.com:443",
          "endpoints": [ { "service": "ovstorage.v2.BrokerService" } ] } } ] }"#;

    async fn discovery_server() -> wiremock::MockServer {
        wiremock::MockServer::start().await
    }

    async fn serve(
        server: &wiremock::MockServer,
        path: &str,
        response: wiremock::ResponseTemplate,
    ) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(path))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn discovery_reads_the_broker_from_a_v2_document() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let endpoint = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap();
        assert_eq!(endpoint, "grpc+tls://broker.example.com:443");
        let requested: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| request.url.path().to_string())
            .collect();
        assert_eq!(requested, vec!["/api/v2/services".to_string()]);
    }

    /// The services the document lists, other than the broker service, are
    /// the connection's services, stamped with the fetch time.
    #[tokio::test]
    async fn discovery_yields_the_listed_services_without_the_broker_service() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{ "schema-version": 2, "services": [
                { "name": "broker", "grpc": { "url": "grpc+tls://broker.example.com:443",
                  "endpoints": [ { "service": "ovstorage.v2.BrokerService" } ] } },
                { "name": "live", "grpc": { "url": "https://live.example.com:443",
                  "endpoints": [ { "service": "nvidia.omniverse.live.v1alpha.LiveService" } ] } },
                { "name": "search", "rest": { "url": "https://search.example.com/api", "endpoints": [] } } ] }"#,
            ),
        )
        .await;
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let (endpoint, services) = fetch_discovery(&server.uri(), PlaintextPolicy::default())
            .await
            .unwrap();
        assert_eq!(endpoint, "grpc+tls://broker.example.com:443");
        assert!(services.refreshed_at_unix_nanos >= before);
        let kinds: Vec<(&str, &str, &str)> = services
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.transport.as_str(),
                    entry.kind.as_str(),
                    entry.endpoint.as_str(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                (
                    "grpc",
                    "nvidia.omniverse.live.v1alpha.LiveService",
                    "https://live.example.com:443"
                ),
                ("http", "search", "https://search.example.com/api"),
            ]
        );
    }

    /// A direct endpoint has no discovery document and so no services.
    #[tokio::test]
    async fn a_direct_endpoint_publishes_no_services() {
        let (_, services) = open_transport("grpc+tcp://127.0.0.1:1", None)
            .await
            .unwrap();
        assert_eq!(services, None);
    }

    /// The broker service matches whatever version a deployment advertises.
    #[tokio::test]
    async fn discovery_matches_the_broker_service_across_versions() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{ "schema-version": 2, "services": [ { "name": "b", "grpc": {
                    "url": "grpc://127.0.0.1:1", "endpoints": [ { "service": "ovstorage.v3.BrokerService" } ] } } ] }"#,
            ),
        )
        .await;
        assert_eq!(
            fetch_discovered_broker_endpoint(&server.uri())
                .await
                .unwrap(),
            "grpc://127.0.0.1:1"
        );
    }

    #[tokio::test]
    async fn discovery_without_a_broker_service_is_not_configured() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{ "schema-version": 2, "services": [ { "name": "s", "grpc": {
                    "url": "https://g", "endpoints": [ { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" } ] } } ] }"#,
            ),
        )
        .await;
        let err = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
        assert!(
            err.message().contains("ovstorage.v2.BrokerService"),
            "{}",
            err.message()
        );
    }

    /// A v2 401 is not a verdict on the token: discovery retries v1, and the
    /// v1 answer decides.
    #[tokio::test]
    async fn discovery_falls_back_to_v1_and_reports_its_status() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(401),
        )
        .await;
        serve(
            &server,
            "/api/v1/services",
            wiremock::ResponseTemplate::new(404),
        )
        .await;
        let err = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
        assert!(
            err.message().contains("/api/v1/services"),
            "{}",
            err.message()
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn discovery_reports_a_v1_401_as_auth_required() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(401),
        )
        .await;
        serve(
            &server,
            "/api/v1/services",
            wiremock::ResponseTemplate::new(401),
        )
        .await;
        let err = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
    }

    /// A rejection is classified by its status even when its body cannot be
    /// read: the server promises a longer body than it sends, then closes.
    #[tokio::test]
    async fn discovery_reports_a_401_with_a_truncated_body_as_auth_required() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = socket
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 100\r\n\r\nshort")
                    .await;
                let _ = socket.shutdown().await;
            }
        });
        let err = fetch_discovered_broker_endpoint(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired, "{}", err.message());
    }

    /// A v1 document cannot name the broker service: the client consumes no
    /// schema-version 1 token.
    #[tokio::test]
    async fn a_v1_document_never_yields_a_broker() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(404),
        )
        .await;
        serve(
            &server,
            "/api/v1/services",
            wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{ "schema-version": 1, "services": [ { "type": "ovstorage-broker", "grpc": "grpc://127.0.0.1:1" } ] }"#,
            ),
        )
        .await;
        let err = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
    }

    #[tokio::test]
    async fn an_unusable_v1_body_is_not_configured() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(404),
        )
        .await;
        serve(
            &server,
            "/api/v1/services",
            wiremock::ResponseTemplate::new(200).set_body_string("not json at all"),
        )
        .await;
        let err = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
        assert!(
            err.message().contains("invalid response"),
            "{}",
            err.message()
        );
    }

    #[tokio::test]
    async fn tonic_broker_starts_with_empty_channel_cell() {
        let client = TonicBrokerClient::new(BrokerEndpoint::Tcp {
            channel_uri: "http://127.0.0.1:1".into(),
            plaintext: true,
        });
        assert!(
            client.client.get().is_none(),
            "channel cell must start empty"
        );
        // Clones share the same Arc<OnceCell>: one channel per logical
        // client, not per `.clone()`.
        let cloned = client.clone();
        assert!(Arc::ptr_eq(&client.client, &cloned.client));
    }

    #[tokio::test]
    async fn backend_transport_cell_starts_empty() {
        let backend = BrokerClientBackend::new(
            "https://broker.example.com".into(),
            DiscoveryState::new("default"),
        );
        assert!(
            backend.transport.get().is_none(),
            "backend transport cell must start empty"
        );
    }

    #[tokio::test]
    async fn backend_transport_cache_reuses_set_value() {
        let backend = BrokerClientBackend::new(
            "https://broker.example.com".into(),
            DiscoveryState::new("default"),
        );
        let initial: Arc<dyn BrokerClientTransport> =
            Arc::new(TonicBrokerClient::new(BrokerEndpoint::Tcp {
                channel_uri: "http://127.0.0.1:1".into(),
                plaintext: true,
            }));
        if backend.transport.set(initial.clone()).is_err() {
            panic!("cell unexpectedly populated");
        }

        for _ in 0..10 {
            let t = backend.transport().await.unwrap();
            assert!(Arc::ptr_eq(&t, &initial), "transport Arc should be cached");
            std::mem::drop(t.list_address_roots());
        }
    }

    /// T2 (3539858355): the broker keys its keyring entries by origin + OIDC
    /// client identity, so two connections to the same discovery URL under
    /// different clients get DISTINCT entries — B's persist can't clobber A's
    /// token, and A's warm-continue reads A's token, not B's. Pins the
    /// derivation the write (`update_credentials`) and read (`authenticate`)
    /// paths share.
    #[test]
    fn broker_keyring_key_is_scoped_by_client() {
        let url = "https://broker.example.com/discovery";
        let a = ovstorage_plugin::oauth_secret_store::conn_id_from_url_and_client(url, "client-a");
        let b = ovstorage_plugin::oauth_secret_store::conn_id_from_url_and_client(url, "client-b");
        assert_ne!(
            a.0, b.0,
            "same URL, different client must not share a stored secret",
        );
        // The write and read paths derive the same key for the same (url, client).
        assert_eq!(
            a.0,
            ovstorage_plugin::oauth_secret_store::conn_id_from_url_and_client(url, "client-a").0,
        );
    }

    fn plaintext_state(opt_in: bool) -> DiscoveryState {
        DiscoveryState::with_plaintext_policy(
            "default",
            if opt_in {
                PlaintextPolicy::allowing_plaintext_credentials()
            } else {
                PlaintextPolicy::default()
            },
        )
    }

    fn assert_plaintext_refused(error: &Error) {
        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        assert!(
            error.message().contains(ALLOW_PLAINTEXT_CREDENTIALS_KEY),
            "{error}"
        );
    }

    /// The discovery fetch judges its origin by the connection's policy: a
    /// plaintext origin on a non-local host is refused before any request
    /// unless the connection opted in. The public name resolves to the mock
    /// through the client's resolver override only, never system DNS.
    #[tokio::test]
    async fn discovery_refuses_a_non_local_plaintext_origin_without_the_opt_in() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let address = *server.address();
        let client = reqwest::Client::builder()
            .resolve("broker.example.com", address)
            .build()
            .unwrap();
        let origin = format!("http://broker.example.com:{}", address.port());

        let refused = fetch_discovery_with(&client, &origin, PlaintextPolicy::default())
            .await
            .unwrap_err();
        assert_plaintext_refused(&refused);
        assert!(server.received_requests().await.unwrap().is_empty());
        // The configured-address path refuses the same origin before dialling.
        let Err(refused) = open_transport(&origin, Some(plaintext_state(false))).await else {
            panic!("a non-local plaintext origin was dialled without the opt-in");
        };
        assert_plaintext_refused(&refused);

        let (endpoint, _) = fetch_discovery_with(
            &client,
            &origin,
            PlaintextPolicy::allowing_plaintext_credentials(),
        )
        .await
        .expect("the opt-in permits the fetch");
        assert_eq!(endpoint, "grpc+tls://broker.example.com:443");

        // A bare non-local host infers https, so it never meets the refusal.
        assert_eq!(
            normalize_discovery_url("broker.example.com:8080").unwrap(),
            "https://broker.example.com:8080"
        );
    }

    /// The broker endpoint a discovery document names is judged by the same
    /// policy as a configured one: a plaintext endpoint on a non-local host
    /// needs the opt-in, a loopback one does not.
    #[tokio::test]
    async fn a_discovered_non_local_plaintext_broker_endpoint_needs_the_opt_in() {
        let document = |url: &str| {
            format!(
                r#"{{ "schema-version": 2, "services": [
                    {{ "name": "broker", "grpc": {{ "url": "{url}",
                      "endpoints": [ {{ "service": "ovstorage.v2.BrokerService" }} ] }} }} ] }}"#
            )
        };
        for endpoint in [
            "grpc+tcp://broker.example.com:50051",
            "http://broker.example.com:50051",
        ] {
            let server = discovery_server().await;
            serve(
                &server,
                "/api/v2/services",
                wiremock::ResponseTemplate::new(200).set_body_string(document(endpoint)),
            )
            .await;
            let Err(refused) = open_transport(&server.uri(), Some(plaintext_state(false))).await
            else {
                panic!("{endpoint} accepted without the opt-in");
            };
            assert_plaintext_refused(&refused);
            assert!(
                open_transport(&server.uri(), Some(plaintext_state(true)))
                    .await
                    .is_ok(),
                "{endpoint} refused with the opt-in"
            );
        }

        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200)
                .set_body_string(document("grpc+tcp://127.0.0.1:50051")),
        )
        .await;
        assert!(
            open_transport(&server.uri(), Some(plaintext_state(false)))
                .await
                .is_ok()
        );
    }

    /// A discovery redirect from a loopback origin to a non-local plaintext
    /// host is refused without the opt-in.
    #[tokio::test]
    async fn a_discovery_redirect_to_a_non_local_plaintext_host_is_refused() {
        let server = discovery_server().await;
        for path in ["/api/v2/services", "/api/v1/services"] {
            serve(
                &server,
                path,
                wiremock::ResponseTemplate::new(307)
                    .insert_header("location", format!("http://broker.example.com{path}")),
            )
            .await;
        }
        let error = fetch_discovered_broker_endpoint(&server.uri())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::BrokerUnavailable, "{error}");
        assert!(error.message().contains("refused redirect"), "{error}");
    }

    /// The services document carries no credential, so a private or `.local`
    /// origin needs no opt-in for it, though the credential paths that follow
    /// do. `broker.local` resolves to the mock, so the fetch really runs.
    #[tokio::test]
    async fn discovery_on_a_private_host_needs_no_opt_in() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let address = *server.address();
        let client = reqwest::Client::builder()
            .resolve("broker.local", address)
            .build()
            .unwrap();
        let origin = format!("http://broker.local:{}", address.port());
        let (endpoint, _) = fetch_discovery_with(&client, &origin, PlaintextPolicy::default())
            .await
            .expect("a private discovery origin needs no opt-in");
        assert_eq!(endpoint, "grpc+tls://broker.example.com:443");

        let refused = auth::fetch_auth_config(&client, &origin, PlaintextPolicy::default())
            .await
            .unwrap_err();
        assert_plaintext_refused(&refused);
    }

    async fn signed_in(opt_in: bool) -> DiscoveryState {
        let state = plaintext_state(opt_in);
        state.install_tokens("bearer".into(), None, None).await;
        state
    }

    /// Run the interceptor `establish` builds for `client`'s TCP endpoint once.
    fn call_establish_interceptor(
        client: &TonicBrokerClient,
    ) -> std::result::Result<tonic::Request<()>, Box<tonic::Status>> {
        let BrokerEndpoint::Tcp { channel_uri, .. } = &client.endpoint else {
            panic!("a TCP endpoint");
        };
        use tonic::service::Interceptor as _;
        client
            .tcp_interceptor(channel_uri)
            .unwrap()
            .call(tonic::Request::new(()))
            .map_err(Box::new)
    }

    /// The interceptor `establish` builds refuses a bearer on a plaintext
    /// channel that is not loopback, unless the connection opted in.
    #[tokio::test]
    async fn establish_gates_the_bearer_on_a_plaintext_private_channel() {
        let endpoint = || {
            parse_broker_endpoint("grpc+tcp://10.0.0.5:50051", PlaintextPolicy::default()).unwrap()
        };
        let client = TonicBrokerClient::new(endpoint()).with_auth_state(signed_in(false).await);
        let status = call_establish_interceptor(&client).expect_err("bearer refused");
        let error = protocol::status_to_error(*status);
        assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
        assert!(
            error.message().contains(ALLOW_PLAINTEXT_CREDENTIALS_KEY),
            "{error}"
        );

        let client = TonicBrokerClient::new(endpoint()).with_auth_state(signed_in(true).await);
        let request = call_establish_interceptor(&client).expect("opt-in");
        assert!(request.metadata().get("authorization").is_some());

        let client = TonicBrokerClient::new(endpoint()).with_auth_state(plaintext_state(false));
        let request = call_establish_interceptor(&client).expect("no bearer, no refusal");
        assert!(request.metadata().get("authorization").is_none());
    }

    /// A document fetched over plaintext from a host that is not loopback
    /// chooses who receives the bearer, so the endpoint it names gets none —
    /// even a TLS one — unless the connection opted in. `0.0.0.0` is a local
    /// (unspecified) address, so the discovery fetch itself is allowed and
    /// reaches the mock, but it is not loopback.
    #[tokio::test]
    async fn a_bearer_goes_only_to_an_endpoint_named_by_a_trusted_document() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let port = server.address().port();

        let untrusted = format!("http://0.0.0.0:{port}");
        let (client, _) = open_client(&untrusted, Some(signed_in(false).await))
            .await
            .expect("a local discovery origin needs no opt-in");
        let status = call_establish_interceptor(&client).expect_err("bearer refused");
        let error = protocol::status_to_error(*status);
        assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
        assert!(error.message().contains("discovery document"), "{error}");

        let (client, _) = open_client(&untrusted, Some(signed_in(true).await))
            .await
            .unwrap();
        call_establish_interceptor(&client).expect("the opt-in trusts the document");

        let (client, _) = open_client(&server.uri(), Some(signed_in(false).await))
            .await
            .unwrap();
        call_establish_interceptor(&client).expect("a loopback document is trusted");
    }

    /// A loopback discovery origin may not redirect the services request to a
    /// plaintext host that is not loopback; the redirect target is never
    /// asked. `0.0.0.0` reaches the mock if followed, so a follow is visible.
    #[tokio::test]
    async fn a_discovery_redirect_to_a_private_plaintext_host_needs_the_opt_in() {
        let server = discovery_server().await;
        let port = server.address().port();
        for path in ["/api/v2/services", "/api/v1/services"] {
            serve(
                &server,
                path,
                wiremock::ResponseTemplate::new(307)
                    .insert_header("location", format!("http://0.0.0.0:{port}/moved{path}")),
            )
            .await;
        }
        serve(
            &server,
            "/moved/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let moved = || async {
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| request.url.path().starts_with("/moved"))
                .count()
        };

        let error = fetch_discovery(&server.uri(), PlaintextPolicy::default())
            .await
            .unwrap_err();
        assert!(error.message().contains("refused redirect"), "{error}");
        assert_eq!(moved().await, 0);

        fetch_discovery(
            &server.uri(),
            PlaintextPolicy::allowing_plaintext_credentials(),
        )
        .await
        .expect("the opt-in permits the hop");
        assert_eq!(moved().await, 1);
    }

    /// A discovery address carrying userinfo sends it as Basic auth, so it
    /// is refused without the opt-in on a private host and never sent.
    #[tokio::test]
    async fn a_discovery_address_with_userinfo_is_judged_as_a_credential() {
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(BROKER_V2_DOCUMENT),
        )
        .await;
        let origin = format!("http://alice:secret@0.0.0.0:{}", server.address().port());
        let Err(refused) = open_client(&origin, Some(plaintext_state(false))).await else {
            panic!("userinfo sent over a plaintext private link without the opt-in");
        };
        assert_plaintext_refused(&refused);
        assert!(!refused.message().contains("secret"), "{refused}");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// A loopback stand-in for a broker that answers the HTTP/2 handshake and
    /// records whether any request HEADERS frame arrives; it never responds.
    async fn headers_recorder() -> (u16, Arc<std::sync::atomic::AtomicBool>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    // An empty server SETTINGS frame completes the handshake.
                    let _ = socket.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await;
                    let mut bytes = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while let Ok(read) = socket.read(&mut chunk).await {
                        if read == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..read]);
                        // Skip the 24-byte client preface, then walk frames.
                        let mut at = 24;
                        while bytes.len() >= at + 9 {
                            let length = (usize::from(bytes[at]) << 16)
                                | (usize::from(bytes[at + 1]) << 8)
                                | usize::from(bytes[at + 2]);
                            if bytes[at + 3] == 0x1 {
                                recorded.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            at += 9 + length;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    /// The watch bridge opens its own channel, and that channel carries the
    /// same gate: a watch on an endpoint named by an untrusted document sends
    /// no request (so no bearer) without the opt-in, and does with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_sends_no_bearer_to_an_endpoint_named_by_an_untrusted_document() {
        let (broker_port, headers_seen) = headers_recorder().await;
        let server = discovery_server().await;
        serve(
            &server,
            "/api/v2/services",
            wiremock::ResponseTemplate::new(200).set_body_string(format!(
                r#"{{ "schema-version": 2, "services": [
                    {{ "name": "broker", "grpc": {{ "url": "grpc+tcp://127.0.0.1:{broker_port}",
                      "endpoints": [ {{ "service": "ovstorage.v2.BrokerService" }} ] }} }} ] }}"#
            )),
        )
        .await;
        let untrusted = format!("http://0.0.0.0:{}", server.address().port());
        let prefix = Url::parse("omniverse://broker/watched/").unwrap();

        let (client, _) = open_client(&untrusted, Some(signed_in(false).await))
            .await
            .unwrap();
        let mut stream = client
            .watch_directory(prefix.clone(), WatchDirectoryOptions::default())
            .await
            .unwrap();
        let first = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::task::spawn_blocking(move || stream.next()),
        )
        .await
        .expect("the refused watch ends promptly")
        .unwrap();
        let Some(Err(error)) = first else {
            panic!("the watch was not refused: {first:?}");
        };
        assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
        assert!(error.message().contains("discovery document"), "{error}");
        assert!(
            !headers_seen.load(std::sync::atomic::Ordering::SeqCst),
            "a request reached the broker without the opt-in"
        );

        // Control: with the opt-in the same watch sends its request.
        let (client, _) = open_client(&untrusted, Some(signed_in(true).await))
            .await
            .unwrap();
        let stream = client
            .watch_directory(prefix, WatchDirectoryOptions::default())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !headers_seen.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the opted-in watch reaches the broker");
        tokio::task::spawn_blocking(move || drop(stream))
            .await
            .unwrap();
    }
}
