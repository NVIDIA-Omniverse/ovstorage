// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Nucleus auth handshake.
//!
//! Multi-leg flow:
//! 1. SOWS-connect to discovery (`{ws,wss}://{server}/omni/discovery`).
//! 2. `DiscoverySearch::find` for the `Connection` interface, and for `Tokens`
//!    when the selected credential method needs an auth exchange.
//! 3. SOWS-connect to `Tokens` when required; exchange credentials for a session
//!    `Auth` envelope.
//! 4. ConnLib-connect to `Connection`; `authorize_token` with the access_token to land
//!    `connection_id`, `lft_address`, `lft_threshold`, and session tokens.
//! 5. Build `LftClient` from that `Auth` and wrap the ConnLib transport in `RuntimeOps`.
//!
//! Four entry points: `establish_access_token`, `establish_api_token`,
//! `establish_username_password`, and `establish_interactive_auth`. All
//! converge on `complete_session`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context;

use nucleus_auth::flow::{DEFAULT_POLL_INTERVAL, start_interactive};
use nucleus_auth::generated::{Credentials, Tokens};
use nucleus_auth::types::{Auth as TokensAuth, AuthStatus};
use nucleus_client::LftClient;
use nucleus_client::types::{Auth as ConnectionAuth, StatusType};
use nucleus_discovery::types::SearchResult;
use nucleus_discovery::{
    discovery_url, generated::DiscoverySearch, is_local_cleartext, make_query,
    supported_transports, url_from_transport,
};
use nucleus_transport::{ConnLibTransport, SowsTransport, Subscription};
use ovstorage_plugin::{
    AuthEvent, CancellationToken, ConnectionId, Error, ErrorCode, ErrorContext, Result,
    SecretBundle, SecretValue,
};
use url::Url;

use crate::address::NUCLEUS_KIND;
use crate::config::NucleusConfig;
use crate::ops::{NucleusOps, RuntimeOps};

use nucleus_client::generated::Connection;

/// State installed into `NucleusShared` after a successful handshake.
pub(crate) struct HandshakeOutput {
    pub ops: Arc<dyn NucleusOps>,
    pub lft: Option<Arc<LftClient>>,
    pub session: NucleusSession,
}

/// Refresh-relevant state cached so refresh can avoid re-running discovery.
/// The ConnLib transport is short-lived: every refresh tears down the previous
/// `RuntimeOps`/ConnLib socket and authorizes a fresh one against the new access token.
#[derive(Clone)]
pub(crate) struct NucleusSession {
    #[allow(dead_code)]
    pub access_token: String,
    /// `None` on caller-supplied access-token sessions and on the api-token branch
    /// when the server returns no refresh_token; access-token sessions require a
    /// caller replacement, while api-token sessions fall back to re-
    /// `auth_with_api_token`.
    pub refresh_token: Option<String>,
    /// SOWS URL for `Tokens`, cached from discovery (stable per deployment).
    /// Empty for caller-supplied access-token sessions, which do not use
    /// the `Tokens` interface.
    pub tokens_url: String,
    pub principal: String,
}

/// Terminal outcome of `poll_interactive_outcome`.
pub(crate) enum InteractiveOutcome {
    /// Server published `Auth { status: OK, ... }`.
    Authenticated(TokensAuth),
    /// Server explicitly denied (Denied / Disabled / InvalidUsername / InvalidToken / etc.).
    Denied {
        status: AuthStatus,
        reason: &'static str,
    },
    /// `expires_at` reached before a terminal frame.
    Expired,
    /// Host dropped the stream or cancellation token fired.
    Cancelled,
    /// Transport-level error during polling (websocket close, JSON decode, etc.).
    TransportError(anyhow::Error),
}

/// Maximum size of a rendered polling transport error exposed to logs or the host.
const TRANSPORT_ERROR_MAX_BYTES: usize = 512;

/// Redact and bound a transport error before exposing it outside the handshake.
///
/// `redact_message` deliberately returns arbitrary prose unchanged unless it
/// contains `://` or `bearer`, and its parser-based URL pass preserves a URL
/// span it cannot parse. The transport redactor supplies the total lexical
/// fallback for those malformed spans and bounds its own synchronous scan.
/// Its bounded output is all the shared scanner receives, so a serde diagnostic
/// containing a multi-megabyte server-chosen value cannot turn this error path
/// into an avoidable denial-of-service surface.
///
/// Redaction is followed by a byte bound because arbitrary prose remains
/// arbitrary prose. The truncation marker is included in the cap, reports the
/// complete rendered input length, and the retained prefix ends at a UTF-8
/// character boundary.
pub(crate) fn sanitized_transport_error(err: &anyhow::Error) -> String {
    let rendered = format!("{err:#}");
    let original_len = rendered.len();

    // The standalone transport redactor is lexical and total, so malformed
    // credential-bearing URL spans do not inherit `redact_message`'s
    // parse-failure fallback of copying the original span. Keep the shared
    // redactor as the richer pass for valid signed cloud URLs. Passing the full
    // rendering also lets the transport redactor's marker report the true
    // input length; it owns the bounded working prefix internally.
    let lexically_redacted = nucleus_transport::redact::redact_server_text(&rendered);
    let redacted = ovstorage_plugin::redact::redact_message(&lexically_redacted);
    if redacted.len() <= TRANSPORT_ERROR_MAX_BYTES {
        return redacted.into_owned();
    }

    let marker = format!(" [truncated; original length: {original_len} bytes]");
    let mut prefix_len = redacted.len().min(TRANSPORT_ERROR_MAX_BYTES - marker.len());
    while !redacted.is_char_boundary(prefix_len) {
        prefix_len -= 1;
    }

    let mut bounded = String::with_capacity(prefix_len + marker.len());
    bounded.push_str(&redacted[..prefix_len]);
    bounded.push_str(&marker);
    bounded
}

/// Drive the Nucleus URL+nonce-poll handshake.
///
/// Discovers `Credentials` + `Tokens`, calls `start_interactive` for
/// `(login_url, nonce, subscription)`, emits `OpenBrowser` + `Progress`,
/// then polls until terminal `Auth { status: OK, ... }`, denial, timeout,
/// or cancellation.
///
/// Events are pushed through `tx` as they are produced (so the host can
/// surface the URL the moment it's known instead of waiting for the
/// minutes-long sign-in poll to terminate) — EXCEPT the terminal
/// `Succeeded`, which the caller sends after installing the returned
/// session: a host that reacts to `Succeeded` (e.g. the `ConnectionSet`
/// adapter's `on_authenticated`) must find the session already live, or a
/// completed sign-in would re-handshake an interactive-marker bundle and
/// park. On success the returned `(HandshakeOutput, Connection)` is the
/// session state to install plus the connection to echo in that terminal
/// event; every failure arm pushes its own terminal event and returns
/// `None`.
pub(crate) async fn establish_interactive_auth(
    config: &NucleusConfig,
    connection: ovstorage_plugin::Connection,
    cancel: Option<CancellationToken>,
    tx: std::sync::mpsc::Sender<Result<AuthEvent>>,
) -> Option<(HandshakeOutput, ovstorage_plugin::Connection)> {
    let span =
        tracing::info_span!("nucleus.handshake", plugin = "nucleus", server = %config.server);
    let _guard = span.enter();
    tracing::debug!("starting interactive auth handshake");

    let push = |evt: Result<AuthEvent>| {
        let _ = tx.send(evt);
    };

    push(Ok(AuthEvent::Progress {
        message: "Discovering Nucleus auth endpoints".into(),
    }));

    let endpoints = match discover_auth_endpoints(config).await {
        Ok(endpoints) => endpoints,
        Err(error) => {
            push(Ok(AuthEvent::Failed {
                error: error.with_context(ErrorContext::Auth {
                    connection_id: connection.id.clone(),
                    reason: Some("interactive_discovery_failed".into()),
                    expired_at: None,
                }),
            }));
            return None;
        }
    };

    let login_url = match endpoints.login_url.clone() {
        Some(url) => url,
        None => {
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::Unsupported,
                    "Nucleus discovery did not advertise an SSO login URL (meta.login_url missing)",
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id.clone(),
                    reason: Some("no_login_url".into()),
                    expired_at: None,
                }),
            }));
            return None;
        }
    };
    let tokens_transport = match crate::net::connect_sows(&endpoints.tokens_url).await {
        Ok(transport) => transport,
        Err(err) => {
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::Transient,
                    format!(
                        "Nucleus Tokens connect failed ({}): {err:#}",
                        endpoints.tokens_url
                    ),
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id.clone(),
                    reason: Some("tokens_connect_failed".into()),
                    expired_at: None,
                }),
            }));
            return None;
        }
    };

    let started = match start_interactive(&tokens_transport, &login_url, &config.server).await {
        Ok(s) => s,
        Err(err) => {
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::Transient,
                    format!("Nucleus interactive auth handshake start failed: {err:#}"),
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id.clone(),
                    reason: Some("interactive_start_failed".into()),
                    expired_at: None,
                }),
            }));
            return None;
        }
    };

    push(Ok(AuthEvent::OpenBrowser {
        url: started.auth_url,
        expires_at: started.expires_at,
    }));
    push(Ok(AuthEvent::Progress {
        message: "Waiting for Nucleus sign-in".into(),
    }));

    tracing::debug!("browser auth URL issued, polling for sign-in");
    let outcome = poll_interactive_outcome(
        started.subscription,
        started.expires_at,
        DEFAULT_POLL_INTERVAL,
        cancel,
    )
    .await;

    match outcome {
        InteractiveOutcome::Authenticated(tokens_auth) => {
            tracing::debug!("interactive sign-in completed, establishing session");
            match complete_session(
                config,
                endpoints.tokens_url,
                &endpoints.connection_url,
                tokens_auth,
            )
            .await
            {
                Ok(output) => {
                    tracing::info!("nucleus interactive auth succeeded");
                    // The caller installs `output` and THEN sends the
                    // terminal `Succeeded` with this connection.
                    Some((output, connection))
                }
                Err(error) => {
                    tracing::warn!(error.code = ?error.code(), "nucleus interactive auth session setup failed");
                    push(Ok(AuthEvent::Failed { error }));
                    None
                }
            }
        }
        InteractiveOutcome::Denied { status, reason } => {
            tracing::warn!(%reason, status = ?status, "nucleus interactive auth denied");
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::AuthRequired,
                    format!("Nucleus sign-in denied (status={status:?})"),
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id,
                    reason: Some(reason.into()),
                    expired_at: None,
                }),
            }));
            None
        }
        InteractiveOutcome::Expired => {
            tracing::warn!("nucleus interactive auth URL expired before sign-in completed");
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::AuthExpired,
                    "Nucleus sign-in URL expired before user completed sign-in",
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id,
                    reason: Some("interactive_url_expired".into()),
                    expired_at: Some(started.expires_at),
                }),
            }));
            None
        }
        InteractiveOutcome::Cancelled => {
            tracing::debug!("nucleus interactive auth cancelled by host");
            push(Ok(AuthEvent::Cancelled));
            None
        }
        InteractiveOutcome::TransportError(err) => {
            // Keep this plugin-side pass even when transports sanitize errors at
            // their source: `Subscription::recv` can return a serde error whose
            // Display text includes server-controlled frame content that the
            // transport cannot rewrite before it reaches this boundary.
            let sanitized = sanitized_transport_error(&err);
            tracing::warn!(err = %sanitized, "nucleus interactive auth transport error during polling");
            push(Ok(AuthEvent::Failed {
                error: Error::new(
                    ErrorCode::Transient,
                    format!("Nucleus subscription error during polling: {sanitized}"),
                )
                .with_context(ErrorContext::Auth {
                    connection_id: connection.id,
                    reason: Some("interactive_poll_failed".into()),
                    expired_at: None,
                }),
            }));
            None
        }
    }
}

/// Drive the polling state machine over an open `Tokens.subscribe` subscription.
///
/// Three-way `tokio::select!`: cancel, deadline, recv. `Pending`/`Subscribed`
/// are transitional; `OK`/`Denied`/`Disabled`/`InvalidUsername`/`InvalidToken`/
/// `Expired`/`NotFound` are terminal.
pub(crate) async fn poll_interactive_outcome(
    mut subscription: Subscription,
    expires_at: SystemTime,
    poll_interval: Duration,
    cancel: Option<CancellationToken>,
) -> InteractiveOutcome {
    // tokio's sleep_until is monotonic; convert SystemTime once.
    let now_sys = SystemTime::now();
    let until_expiry = expires_at.duration_since(now_sys).unwrap_or(Duration::ZERO);
    let deadline = tokio::time::Instant::now() + until_expiry;

    // poll_interval is informational; the SOWS subscription pushes frames, so the
    // select races recv vs. deadline vs. cancel without per-tick polling.
    let _ = poll_interval;

    loop {
        let cancel_fut = async {
            match cancel.as_ref() {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = cancel_fut => return InteractiveOutcome::Cancelled,
            _ = tokio::time::sleep_until(deadline) => return InteractiveOutcome::Expired,
            recv = subscription.recv::<TokensAuth>() => match recv {
                Ok((auth, _blob)) => match auth.status {
                    AuthStatus::OK => return InteractiveOutcome::Authenticated(auth),
                    AuthStatus::Pending | AuthStatus::Subscribed => continue,
                    AuthStatus::Denied => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "denied",
                    },
                    AuthStatus::Disabled => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "disabled",
                    },
                    AuthStatus::InvalidUsername => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "invalid_username",
                    },
                    AuthStatus::InvalidToken => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "invalid_token",
                    },
                    AuthStatus::NotFound => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "not_found",
                    },
                    AuthStatus::Expired => return InteractiveOutcome::Denied {
                        status: auth.status,
                        reason: "auth_expired",
                    },
                    other => return InteractiveOutcome::Denied {
                        status: other,
                        reason: "unexpected_status",
                    },
                },
                Err(err) => return InteractiveOutcome::TransportError(err.into()),
            }
        }
    }
}

/// SOWS-discovered URLs for the three interfaces the interactive flow uses.
struct InteractiveAuthEndpoints {
    credentials_url: String,
    tokens_url: String,
    connection_url: String,
    /// Browser sign-in URL pulled from the Credentials interface's discovery
    /// `meta.login_url`, with any `*` substituted to the connecting hostname.
    /// `None` if the server doesn't advertise it (older Nucleus deployments).
    login_url: Option<String>,
}

/// SOWS-discover `Credentials`, `Tokens`, `Connection` over a single short-lived discovery socket.
async fn discover_auth_endpoints(config: &NucleusConfig) -> Result<InteractiveAuthEndpoints> {
    let discovery_endpoint = config
        .endpoint
        .clone()
        .unwrap_or_else(|| discovery_url(&config.server));
    tracing::debug!(plugin = "nucleus", endpoint = %discovery_endpoint, "connecting to nucleus discovery");
    let discovery = crate::net::connect_sows(&discovery_endpoint)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus discovery connect failed ({discovery_endpoint}): {err:#}"),
            )
        })?;

    let sows_transports = supported_transports::<SowsTransport>();

    let (credentials_url, login_url) =
        find_interface(config, &discovery, credentials_spec(), &sows_transports).await?;
    let (tokens_url, _) =
        find_interface(config, &discovery, tokens_spec(), &sows_transports).await?;

    let connlib_transports = supported_transports::<ConnLibTransport>();
    let (connection_url, _) =
        find_interface(config, &discovery, connection_spec(), &connlib_transports).await?;

    drop(discovery);
    Ok(InteractiveAuthEndpoints {
        credentials_url,
        tokens_url,
        connection_url,
        login_url,
    })
}

/// Discover only the ConnLib endpoint needed to authorize a caller-supplied
/// access token. The token is already a Nucleus access token, so this path
/// does not call any SOWS credential-exchange method.
async fn discover_connection_endpoint(config: &NucleusConfig) -> Result<String> {
    let discovery_endpoint = config
        .endpoint
        .clone()
        .unwrap_or_else(|| discovery_url(&config.server));
    let discovery = crate::net::connect_sows(&discovery_endpoint)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus discovery connect failed ({discovery_endpoint}): {err:#}"),
            )
        })?;
    let connlib_transports = supported_transports::<ConnLibTransport>();
    let (connection_url, _) =
        find_interface(config, &discovery, connection_spec(), &connlib_transports).await?;
    Ok(connection_url)
}

/// Replace `*` in a discovery-supplied login URL with the connecting hostname
/// (port stripped). Mirrors Nucleus reference CLI behaviour.
fn substitute_login_url_host(login_url: &str, server: &str) -> String {
    let hostname = server.split(':').next().unwrap_or(server);
    login_url.replace('*', hostname)
}

/// Drive the full API-token auth handshake.
///
/// Error mapping: transport failures -> `Transient`; server auth failures
/// or missing/empty token -> `AuthRequired`; missing required `Auth` fields -> `Internal`.
pub(crate) async fn establish_api_token(
    config: &NucleusConfig,
    bundle: &SecretBundle,
) -> Result<HandshakeOutput> {
    let span =
        tracing::info_span!("nucleus.handshake", plugin = "nucleus", server = %config.server);
    let _guard = span.enter();
    tracing::debug!("starting API token handshake");

    let api_token = api_token_from_bundle(bundle)?;

    let discovery_endpoint = config
        .endpoint
        .clone()
        .unwrap_or_else(|| discovery_url(&config.server));
    let discovery = crate::net::connect_sows(&discovery_endpoint)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus discovery connect failed ({discovery_endpoint}): {err:#}"),
            )
        })?;

    let sows_transports = supported_transports::<SowsTransport>();
    let (tokens_url, _) =
        find_interface(config, &discovery, tokens_spec(), &sows_transports).await?;

    // Discover Connection up-front so the discovery socket can drop before `auth_with_api_token`.
    let connlib_transports = supported_transports::<ConnLibTransport>();
    let (connection_url, _) =
        find_interface(config, &discovery, connection_spec(), &connlib_transports).await?;

    tracing::debug!("exchanging API token");
    let tokens_auth = exchange_api_token(config, &tokens_url, &api_token).await?;
    tracing::debug!("API token exchanged, establishing session");
    complete_session(config, tokens_url, &connection_url, tokens_auth).await
}

/// Bring up a ConnLib session from an already-minted Nucleus access token.
///
/// Unlike `establish_api_token`, this path never calls
/// `Tokens.auth_with_api_token`: the supplied token is passed to
/// `Connection.authorize_token` unchanged.
pub(crate) async fn establish_access_token(
    config: &NucleusConfig,
    bundle: &SecretBundle,
) -> Result<HandshakeOutput> {
    let access_token = access_token_from_bundle(bundle)?;
    let connection_url = discover_connection_endpoint(config).await?;
    complete_session(
        config,
        String::new(),
        &connection_url,
        TokensAuth {
            status: AuthStatus::OK,
            access_token: Some(access_token),
            ..Default::default()
        },
    )
    .await
}

/// Drive the full username+password auth handshake.
///
/// Discover `Credentials`/`Tokens`/`Connection`, call `Credentials::auth`,
/// then bring up ConnLib + LFT via `complete_session`.
///
/// Error mapping: transport failures -> `Transient`; `Denied`/`Disabled`/
/// `InvalidUsername`/`InvalidToken`/`NotFound` -> `AuthRequired`; `Expired` ->
/// `AuthExpired`; missing/empty fields -> `AuthRequired`; wrong SecretValue ->
/// `InvalidArgument`; transitional or undocumented status on a sync reply -> `Internal`.
pub(crate) async fn establish_username_password(
    config: &NucleusConfig,
    bundle: &SecretBundle,
) -> Result<HandshakeOutput> {
    let span =
        tracing::info_span!("nucleus.handshake", plugin = "nucleus", server = %config.server);
    let _guard = span.enter();
    tracing::debug!("starting username/password handshake");

    let (username, password) = username_password_from_bundle(bundle)?;

    let endpoints = discover_auth_endpoints(config).await?;

    let credentials_transport = crate::net::connect_sows(&endpoints.credentials_url)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!(
                    "Nucleus Credentials connect failed ({}): {err:#}",
                    endpoints.credentials_url
                ),
            )
        })?;

    let auth = authenticate_credentials(&credentials_transport, config, username, password)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus Credentials.auth call failed: {err:#}"),
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("credentials_auth_call_failed".into()),
                expired_at: None,
            })
        })?;

    match auth.status {
        AuthStatus::OK => {
            tracing::debug!("Credentials.auth succeeded, establishing session");
            complete_session(
                config,
                endpoints.tokens_url,
                &endpoints.connection_url,
                auth,
            )
            .await
        }
        AuthStatus::Denied
        | AuthStatus::Disabled
        | AuthStatus::InvalidUsername
        | AuthStatus::InvalidToken
        | AuthStatus::NotFound => {
            tracing::warn!(status = ?auth.status, "Credentials.auth denied");
            let reason = match auth.status {
                AuthStatus::Denied => "credentials_auth_denied",
                AuthStatus::Disabled => "credentials_auth_disabled",
                AuthStatus::InvalidUsername => "credentials_auth_invalid_username",
                AuthStatus::InvalidToken => "credentials_auth_invalid_token",
                AuthStatus::NotFound => "credentials_auth_not_found",
                _ => unreachable!(),
            };
            Err(Error::new(
                ErrorCode::AuthRequired,
                format!(
                    "Nucleus Credentials.auth rejected (status={:?})",
                    auth.status
                ),
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some(reason.into()),
                expired_at: None,
            }))
        }
        AuthStatus::Expired => {
            tracing::warn!("Credentials.auth returned Expired");
            Err(Error::new(
                ErrorCode::AuthExpired,
                "Nucleus Credentials.auth returned Expired",
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("credentials_auth_expired".into()),
                expired_at: None,
            }))
        }
        other => Err(Error::new(
            ErrorCode::Internal,
            format!(
                "Nucleus Credentials.auth returned unexpected status={other:?} \
                 (synchronous reply should carry a terminal Auth)"
            ),
        )),
    }
}

/// missing -> `AuthRequired`, wrong kind -> `InvalidArgument`, empty -> `AuthRequired`.
fn username_password_from_bundle(bundle: &SecretBundle) -> Result<(String, String)> {
    let username = secret_string_field(bundle, "username")?;
    let password = secret_string_field(bundle, "password")?;
    Ok((username, password))
}

fn secret_string_field(bundle: &SecretBundle, key: &str) -> Result<String> {
    let value = bundle.fields.get(key).ok_or_else(|| {
        Error::new(
            ErrorCode::AuthRequired,
            format!(
                "Nucleus username/password credential missing (`{key}` not present in SecretBundle)"
            ),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some(format!("{key}_missing")),
            expired_at: None,
        })
    })?;
    let bytes = match value {
        SecretValue::Bytes(b) => &b.0,
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("Nucleus `{key}` credential must be SecretBytes"),
            ));
        }
    };
    if bytes.is_empty() {
        return Err(Error::new(
            ErrorCode::AuthRequired,
            format!("Nucleus `{key}` credential is empty"),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some(format!("{key}_empty")),
            expired_at: None,
        }));
    }
    std::str::from_utf8(bytes)
        .with_context(|| format!("Nucleus {key} bytes are not UTF-8"))
        .map(|s| s.to_string())
        .map_err(|err| Error::new(ErrorCode::InvalidArgument, format!("{err:#}")))
}

/// Cold-start warm continuation: rediscover `tokens_url`, then drive a
/// refresh-token grant + ConnLib re-auth via `refresh_session`. Used by the
/// factory when a prior process persisted a refresh_token in the secret store.
/// On any error, the caller should fall through to interactive sign-in
/// (and clear the stored secret on `AuthRequired`/`AuthExpired`/`PermissionDenied`).
pub(crate) async fn try_warm_continue(
    config: &NucleusConfig,
    refresh_token: String,
) -> Result<HandshakeOutput> {
    tracing::debug!(plugin = "nucleus", server = %config.server, "nucleus warm continuation: rediscovering tokens_url");
    let discovery_endpoint = config
        .endpoint
        .clone()
        .unwrap_or_else(|| discovery_url(&config.server));
    let discovery = crate::net::connect_sows(&discovery_endpoint)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus discovery connect failed ({discovery_endpoint}): {err:#}"),
            )
        })?;
    warm_continue_from_discovery(config, discovery, refresh_token).await
}

/// Resolve the Tokens endpoint and release the discovery transport before the refresh grant.
pub(crate) async fn warm_continue_from_discovery<T: nucleus_transport::Transport + Sync>(
    config: &NucleusConfig,
    discovery: T,
    refresh_token: String,
) -> Result<HandshakeOutput> {
    let sows_transports = supported_transports::<SowsTransport>();
    let (tokens_url, _) = find_interface(config, &discovery, tokens_spec(), &sows_transports)
        .await
        .map_err(refresh_discovery_error)?;
    drop(discovery);

    // refresh_session takes the refresh_token branch when prior_session.refresh_token is Some,
    // so the bundle is unused here (no api-token fallback).
    let prior = NucleusSession {
        access_token: String::new(),
        refresh_token: Some(refresh_token),
        tokens_url,
        principal: String::new(),
    };
    refresh_session(config, &SecretBundle::default(), &prior).await
}

/// Refresh round-trip for sessions that support plugin-managed refresh.
/// Refresh-token grants take precedence; sessions without a refresh token
/// fall back to re-running `auth_with_api_token`. Caller-supplied access-token
/// sessions have no plugin-managed refresh path and return `AuthExpired` so
/// the caller can provide a replacement token. Returns a fresh
/// `HandshakeOutput` bound to a new ConnLib socket on success.
pub(crate) async fn refresh_session(
    config: &NucleusConfig,
    bundle: &SecretBundle,
    prior_session: &NucleusSession,
) -> Result<HandshakeOutput> {
    tracing::debug!(plugin = "nucleus", server = %config.server, "refreshing nucleus session");

    // An access-token session deliberately has no Tokens endpoint or refresh
    // token. Do this check before discovery so expiry is reported as the
    // caller-actionable condition it is, rather than as a missing API token.
    if matches!(
        crate::auth::classify_credentials(bundle),
        crate::auth::CredentialShape::AccessToken
    ) || prior_session.tokens_url.is_empty()
    {
        return Err(Error::new(
            ErrorCode::AuthExpired,
            "Nucleus access-token session expired; supply a replacement `access_token`",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("access_token_expired".into()),
            expired_at: None,
        }));
    }

    let tokens_url =
        validate_discovered_url(config, prior_session.tokens_url.clone(), &["ws", "wss"])
            .map_err(refresh_discovery_error)?;
    // Re-discover Connection on every refresh; rediscovery is cheap and avoids stashing two URLs on `NucleusSession`.
    let connection_url = discover_connection_endpoint(config)
        .await
        .map_err(refresh_discovery_error)?;

    // OAuth-backed deployments mint refresh_tokens; raw api-token deployments do not.
    let tokens_auth = if let Some(refresh_token) = prior_session.refresh_token.clone() {
        let tokens_transport = crate::net::connect_sows(&tokens_url).await.map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus Tokens connect (refresh) failed ({tokens_url}): {err:#}"),
            )
        })?;
        refresh_tokens(&tokens_transport, config, refresh_token)
            .await
            .map_err(|err| {
                Error::new(
                    ErrorCode::AuthExpired,
                    format!("Nucleus Tokens.refresh failed: {err:#}"),
                )
                .with_context(ErrorContext::Auth {
                    connection_id: ConnectionId(String::new()),
                    reason: Some("tokens_refresh_failed".into()),
                    expired_at: None,
                })
            })?
    } else {
        let api_token = api_token_from_bundle(bundle)?;
        exchange_api_token(config, &tokens_url, &api_token).await?
    };
    complete_session(config, tokens_url, &connection_url, tokens_auth).await
}

/// Shared by the initial handshake and the refresh fallback when no refresh_token is available.
async fn exchange_api_token(
    config: &NucleusConfig,
    tokens_url: &str,
    api_token: &str,
) -> Result<TokensAuth> {
    let tokens_transport = crate::net::connect_sows(tokens_url).await.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("Nucleus Tokens connect failed ({tokens_url}): {err:#}"),
        )
    })?;
    authenticate_api_token(&tokens_transport, config, api_token.to_string())
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::AuthRequired,
                format!("Nucleus Tokens.auth_with_api_token failed: {err:#}"),
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("auth_with_api_token_failed".into()),
                expired_at: None,
            })
        })
}

/// `connection_url` carrying `access_token` as a query parameter.
///
/// The token is placed with `query_pairs_mut`, matching how the auth flow
/// builds its login URL, rather than by string concatenation. Two properties
/// follow from that and neither holds for a concatenated URL:
///
/// - The value is percent-encoded, so a token containing `&` or `#` cannot
///   introduce further parameters. `connection_url` comes from the discovery
///   response and the token from the Tokens service, so both are chosen by the
///   server; concatenation lets either steer the other's parsing.
/// - The parameter lands in the query even when `connection_url` carries a
///   fragment. Appending after a `#` would put it in the fragment, which is
///   never sent, so the parameter would silently not reach the server at all.
///
/// The scheme is checked for the same reason the auth flow checks it: the URL
/// is server-supplied, and a websocket connect is the wrong place to discover
/// that it is not one.
fn connect_url_with_token(connection_url: &str, access_token: &str) -> Result<String> {
    let mut parsed = Url::parse(connection_url).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("Nucleus connection URL is not a valid URL: {err}"),
        )
    })?;
    let scheme = parsed.scheme();
    if scheme != "ws" && scheme != "wss" {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("Nucleus connection URL has unsupported scheme {scheme:?}; expected ws or wss"),
        ));
    }
    parsed
        .query_pairs_mut()
        .append_pair("access_token", access_token);
    Ok(parsed.into())
}

// Keep identification on the transport calls shared by handshake paths.
async fn authenticate_credentials(
    transport: &impl nucleus_transport::Transport,
    config: &NucleusConfig,
    username: String,
    password: String,
) -> anyhow::Result<TokensAuth> {
    Credentials::auth(
        transport,
        username,
        password,
        None,
        Some(config.client_identity()),
    )
    .await
}

async fn authenticate_api_token(
    transport: &impl nucleus_transport::Transport,
    config: &NucleusConfig,
    api_token: String,
) -> anyhow::Result<TokensAuth> {
    transport
        .auth_with_api_token(api_token, Some(config.client_identity()))
        .await
}

async fn refresh_tokens(
    transport: &impl nucleus_transport::Transport,
    config: &NucleusConfig,
    refresh_token: String,
) -> anyhow::Result<TokensAuth> {
    transport
        .refresh(refresh_token, Some(config.client_identity()))
        .await
}

/// Client Library 2's minimum levels from `omniverse/client-library`,
/// `source/library/provider_nucleus/authentication/ApiMinimumCapabilities.cpp`.
/// The source says "This is from Nucleus 111.6" at main commit `765a2c33`
/// (2026-10-30). Its last change is `ae89995d` (2026-04-30, auto-format).
///
/// The source marks these entries "Not used": `create_asset_with_hash`,
/// `get_mount_info`, `get_transaction_id`, `mount`, `read_asset_resolved`,
/// `read_object_resolved`, `set_path_options`, `set_path_options2`,
/// `subscribe_server_notifications`, `unmount`, `update_asset`, `update_asset_with_hash`.
///
/// The server sets the connection's capability pointer only when it receives at
/// least one entry. Its `subscribe_list` handler reads that pointer unconditionally.
const CLIENT_LIBRARY_2_MINIMUM_CAPABILITIES: &[(&str, u64)] = &[
    ("add_user_to_group", 0),
    ("auth", 2),
    ("authorize_token", 1),
    ("change_acl", 0),
    ("checkpoint_version", 1),
    ("copy", 1),
    ("copy2", 0),
    ("create", 2),
    ("create_asset", 0),
    ("create_directory", 0),
    ("create_group", 0),
    ("create_object", 0),
    ("delete", 0),
    ("delete2", 0),
    ("get_acl", 0),
    ("get_acl_v2", 0),
    ("get_branches", 0),
    ("get_checkpoints", 0),
    ("get_group_users", 0),
    ("get_groups", 0),
    ("get_user_groups", 0),
    ("get_users", 0),
    ("list", 4),
    ("list2", 2),
    ("lock", 2),
    ("ping", 0),
    ("read", 0),
    ("read_asset_version", 0),
    ("read_object_version", 0),
    ("remove_group", 0),
    ("remove_user_from_group", 0),
    ("rename", 0),
    ("rename_group", 0),
    ("replace_version", 0),
    ("set_acl_v2", 0),
    ("stat2", 1),
    ("subscribe_list", 0),
    ("subscribe_read_asset", 0),
    ("subscribe_read_object", 1),
    ("unlock", 1),
    ("update", 1),
    ("update_object", 0),
];

pub(crate) fn client_capabilities() -> HashMap<String, u64> {
    let mut capabilities: HashMap<_, _> = CLIENT_LIBRARY_2_MINIMUM_CAPABILITIES
        .iter()
        .map(|&(name, level)| (name.to_owned(), level))
        .collect();
    // At level 1, backend/watch.rs maps CheckpointsChanged to MetadataChanged,
    // and the generated List2ResponsePathEntry carries the optional checkpoint_count.
    // The watch iterator skips level 2's QuotaReached and lacks level 3 mount handling.
    capabilities.insert("subscribe_list".into(), 1);
    capabilities
}

async fn authorize_connection(
    transport: &impl nucleus_transport::Transport,
    config: &NucleusConfig,
    access_token: String,
) -> anyhow::Result<ConnectionAuth> {
    transport
        .authorize_token(
            access_token,
            nucleus_client::types::VERSION.into(),
            client_capabilities(),
            Some(config.client_identity()),
            None,
        )
        .await
}

/// The LFT client for an authorized session, with the stack's identity and
/// a flag recording whether the ConnLib connection uses cleartext WebSockets.
///
/// LFT requires a server-advertised address; threshold defaults to 0 (use LFT
/// for everything). Token/username/signature are filtered for empties so an
/// empty server response does not masquerade as real auth at the LFT layer.
/// `None` when the connection disables LFT or the server advertises none.
fn lft_client(
    config: &NucleusConfig,
    session: &ConnectionAuth,
    access_token: &str,
    connection_url: &str,
) -> Result<Option<Arc<LftClient>>> {
    if !config.use_lft {
        return Ok(None);
    }
    let Some(address) = session.lft_address.clone().filter(|a| !a.is_empty()) else {
        return Ok(None);
    };
    let threshold = session.lft_threshold.unwrap_or(0);
    let signature = session
        .connection_id_signature
        .clone()
        .filter(|s| !s.is_empty());
    let session_token = Some(session.token.clone()).filter(|s| !s.is_empty());
    let username = Some(session.username.clone()).filter(|s| !s.is_empty());
    // 5 MiB matches the Nucleus LFT server's `DEFAULT_MULTIPART_CHUNK_SIZE`,
    // well below its 24 MiB per-PUT cap. Single-PUT fallback would defer 413s
    // to the upload itself, so always chunk on missing.
    let multipart_chunk_size = session.multipart_chunk_size.unwrap_or(5 * 1024 * 1024);
    let cleartext_session = Url::parse(connection_url).is_ok_and(|url| url.scheme() == "ws");
    let client = crate::net::lft_client(
        address,
        threshold,
        session.connection_id.clone(),
        signature,
        session_token,
        Some(access_token.to_string()),
        username,
        multipart_chunk_size,
    )
    .map_err(|err| Error::new(ErrorCode::Transient, format!("LFT client init: {err}")))?
    .with_user_agent(config.client_identity())
    .with_cleartext_session(cleartext_session);
    Ok(Some(Arc::new(client)))
}

/// Bring up ConnLib + LFT from an already-issued `TokensAuth`. Shared by
/// the initial-handshake and refresh paths.
async fn complete_session(
    config: &NucleusConfig,
    tokens_url: String,
    connection_url: &str,
    tokens_auth: TokensAuth,
) -> Result<HandshakeOutput> {
    tracing::debug!(plugin = "nucleus", server = %config.server, "completing nucleus session via ConnLib authorize_token");
    let access_token = tokens_auth.access_token.clone().ok_or_else(|| {
        Error::new(
            ErrorCode::AuthRequired,
            "Nucleus Tokens auth returned no access_token",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("no_access_token".into()),
            expired_at: None,
        })
    })?;

    // Some deployments put a reverse proxy in front of Nucleus that rejects
    // requests carrying no valid token, added to protect deployments reachable
    // from the public web against DDoS. Such a proxy has to rule on the HTTP
    // request that opens the websocket, before any frame exists, so the token
    // has to be readable in the URL query. `authorize_token` below is the check
    // Nucleus itself applies; it runs after the upgrade and cannot answer for
    // the edge.
    let connect_url = connect_url_with_token(connection_url, &access_token)?;
    let connlib = crate::net::connect_connlib(&connect_url)
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::Transient,
                format!("Nucleus Connection connect failed ({connection_url}): {err:#}"),
            )
        })?;

    let session = authorize_connection(&connlib, config, access_token.clone())
        .await
        .map_err(|err| {
            Error::new(
                ErrorCode::AuthRequired,
                format!("Nucleus Connection.authorize_token failed: {err:#}"),
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("authorize_token_failed".into()),
                expired_at: None,
            })
        })?;
    // Server can return non-empty connection_id with a non-OK status (e.g. Denied,
    // TokenExpired). Without this check we'd silently install a denied session and
    // surface an opaque error on the first RPC.
    match session.status {
        StatusType::OK => {}
        denied @ (StatusType::Denied | StatusType::Unauthenticated) => {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                format!("Nucleus authorize_token denied (status={denied:?})"),
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("authorize_token_denied".into()),
                expired_at: None,
            }));
        }
        StatusType::TokenExpired => {
            return Err(Error::new(
                ErrorCode::AuthExpired,
                "Nucleus authorize_token reported token expired",
            )
            .with_context(ErrorContext::Auth {
                connection_id: ConnectionId(String::new()),
                reason: Some("authorize_token_expired".into()),
                expired_at: None,
            }));
        }
        other => {
            return Err(Error::new(
                ErrorCode::Internal,
                format!("Nucleus authorize_token returned unexpected status {other:?}"),
            ));
        }
    }
    if session.connection_id.is_empty() {
        return Err(Error::new(
            ErrorCode::Internal,
            "Nucleus authorize_token returned empty connection_id",
        ));
    }

    let lft = lft_client(config, &session, &access_token, connection_url)?;

    // Discovery + Tokens transports drop here; only the ConnLib socket survives.
    let _ = NUCLEUS_KIND;
    let ops: Arc<dyn NucleusOps> = Arc::new(RuntimeOps::new(connlib));

    tracing::info!(
        plugin = "nucleus",
        server = %config.server,
        "nucleus session established",
    );
    Ok(HandshakeOutput {
        ops,
        lft,
        session: NucleusSession {
            access_token,
            refresh_token: tokens_auth.refresh_token.clone(),
            tokens_url,
            principal: session.username,
        },
    })
}

fn access_token_from_bundle(bundle: &SecretBundle) -> Result<String> {
    let value = bundle.fields.get("access_token").ok_or_else(|| {
        Error::new(
            ErrorCode::AuthRequired,
            "Nucleus access token credential missing (`access_token` not present in SecretBundle)",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("access_token_missing".into()),
            expired_at: None,
        })
    })?;
    let bytes = match value {
        SecretValue::Bytes(bytes) => &bytes.0,
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "Nucleus `access_token` credential must be SecretBytes",
            ));
        }
    };
    if bytes.is_empty() {
        return Err(Error::new(
            ErrorCode::AuthRequired,
            "Nucleus `access_token` credential is empty",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("access_token_empty".into()),
            expired_at: None,
        }));
    }
    std::str::from_utf8(bytes)
        .context("Nucleus access_token bytes are not UTF-8")
        .map(str::to_owned)
        .map_err(|err| Error::new(ErrorCode::InvalidArgument, format!("{err:#}")))
}

fn api_token_from_bundle(bundle: &SecretBundle) -> Result<String> {
    let value = bundle.fields.get("api_token").ok_or_else(|| {
        Error::new(
            ErrorCode::AuthRequired,
            "Nucleus API token credential missing (`api_token` not present in SecretBundle)",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("api_token_missing".into()),
            expired_at: None,
        })
    })?;
    let bytes = match value {
        SecretValue::Bytes(b) => &b.0,
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "Nucleus `api_token` credential must be SecretBytes",
            ));
        }
    };
    if bytes.is_empty() {
        return Err(Error::new(
            ErrorCode::AuthRequired,
            "Nucleus `api_token` credential is empty",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("api_token_empty".into()),
            expired_at: None,
        }));
    }
    let token = std::str::from_utf8(bytes)
        .context("Nucleus api_token bytes are not UTF-8")
        .map_err(|err| Error::new(ErrorCode::InvalidArgument, format!("{err:#}")))?
        .to_string();
    Ok(token)
}

/// SOWS interface coordinates. `origin` is the IDL file the interface is
/// declared in; `capabilities` is the per-method version map the client
/// supports. The Nucleus discovery registry is keyed on `(origin, name)`.
struct InterfaceSpec {
    origin: &'static str,
    name: &'static str,
    capabilities: std::collections::HashMap<String, u64>,
}

fn credentials_spec() -> InterfaceSpec {
    InterfaceSpec {
        origin: nucleus_auth::generated::credentials::ORIGIN,
        name: nucleus_auth::generated::credentials::INTERFACE,
        capabilities: nucleus_auth::generated::credentials::capabilities(),
    }
}

fn tokens_spec() -> InterfaceSpec {
    InterfaceSpec {
        origin: nucleus_auth::generated::tokens::ORIGIN,
        name: nucleus_auth::generated::tokens::INTERFACE,
        capabilities: nucleus_auth::generated::tokens::capabilities(),
    }
}

fn connection_spec() -> InterfaceSpec {
    InterfaceSpec {
        origin: nucleus_client::generated::connection::ORIGIN,
        name: nucleus_client::generated::connection::INTERFACE,
        capabilities: client_capabilities(),
    }
}

/// Read the service URL and, for Credentials, the optional browser login URL.
async fn find_interface<T>(
    config: &NucleusConfig,
    discovery: &T,
    spec: InterfaceSpec,
    supported: &[nucleus_discovery::types::SupportedTransport],
) -> Result<(String, Option<String>)>
where
    T: nucleus_transport::Transport + Sync,
{
    let InterfaceSpec {
        origin,
        name,
        capabilities,
    } = spec;
    let query = make_query(
        origin,
        name,
        Some(capabilities),
        Some("external"),
        supported,
    );
    let result = discovery.find(query).await.map_err(|err| {
        Error::new(
            ErrorCode::Transient,
            format!("Nucleus discovery {name} failed: {err:#}"),
        )
    })?;
    let SearchResult {
        found,
        transport,
        service_interface,
        meta,
        ..
    } = result;
    if !found {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!("Nucleus discovery: no {name} interface registered (origin={origin})"),
        ));
    }
    let _ = service_interface;
    let transport = transport.ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            format!("Nucleus discovery {name}: result missing transport settings"),
        )
    })?;
    let endpoint = url_from_transport(&transport).ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            format!("Nucleus {name} transport settings missing host/port"),
        )
    })?;
    let endpoint = validate_discovered_url(config, endpoint, &["ws", "wss"])?;
    let login_url = if name == nucleus_auth::generated::credentials::INTERFACE {
        meta.as_ref()
            .and_then(|m| m.get("login_url"))
            .map(|raw| {
                let login = substitute_login_url_host(raw, &config.server);
                validate_discovered_url(config, login, &["http", "https"])
            })
            .transpose()?
    } else {
        None
    };
    Ok((endpoint, login_url))
}

/// Validate the destination before the fallback uses it for a dial or browser event.
fn validate_discovered_url(
    config: &NucleusConfig,
    raw: String,
    allowed_schemes: &[&str],
) -> Result<String> {
    if !config.signed_in_fallback {
        return Ok(raw);
    }
    let url = Url::parse(&raw).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus discovery returned an invalid URL",
        )
    })?;
    if !allowed_schemes.contains(&url.scheme()) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "Nucleus discovery URL must use {}",
                allowed_schemes.join(" or ")
            ),
        ));
    }
    ovstorage_plugin::instance_metadata::refuse_instance_metadata(&url)?;
    if matches!(url.scheme(), "ws" | "http") && !url.host_str().is_some_and(is_local_cleartext) {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "signed-in Nucleus fallback requires TLS for non-local destinations",
        ));
    }
    Ok(url.into())
}

/// A refused discovery destination precedes the grant. Keep the stored token
/// available for a later attempt with valid discovery data.
fn refresh_discovery_error(error: Error) -> Error {
    if error.code() == ErrorCode::PermissionDenied {
        Error::new(ErrorCode::PreconditionFailed, error.message())
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc as StdArc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use nucleus_transport::{RawResponse, Subscription};
    use ovstorage_plugin::CancellationToken;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn fallback_checks_discovered_services_and_the_substituted_login_url() {
        use crate::fallback::NucleusFallback;
        use crate::test_support::{CannedResponse, MockTransport, RawFrame};
        use serde_json::json;

        let request = NucleusFallback::connection_request("google.internal");
        let mut config = NucleusConfig::from_request(&request).unwrap();
        for (spec, endpoint, login, refusal) in [
            (
                credentials_spec as fn() -> InterfaceSpec,
                "ws://169.254.169.254/credentials",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                tokens_spec,
                "wss://metadata.google.internal/tokens",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                connection_spec,
                "ws://[fd00:ec2::254]/connection",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                credentials_spec,
                "wss://services.invalid/credentials",
                Some("https://metadata.*/login"),
                Some(ErrorCode::PermissionDenied),
            ),
            (
                tokens_spec,
                "custom://2852039166:80/tokens",
                None,
                Some(ErrorCode::InvalidArgument),
            ),
            (
                tokens_spec,
                "ws://2852039166:80/tokens",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                tokens_spec,
                "ws://tokens.example/tokens",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                connection_spec,
                "ws://services.invalid:8443/connection",
                None,
                Some(ErrorCode::PermissionDenied),
            ),
            (
                credentials_spec,
                "wss://services.invalid/credentials",
                Some("http://auth.*/login"),
                Some(ErrorCode::PermissionDenied),
            ),
            (
                connection_spec,
                "https://services.invalid/connection",
                None,
                Some(ErrorCode::InvalidArgument),
            ),
            (
                credentials_spec,
                "wss://services.invalid/credentials",
                Some("ws://auth.*/login"),
                Some(ErrorCode::InvalidArgument),
            ),
            (
                credentials_spec,
                "WSS://SERVICES.invalid:443/credentials",
                Some("HTTPS://AUTH.*:443/login"),
                None,
            ),
            (tokens_spec, "ws://127.0.0.1:8080/tokens", None, None),
            (connection_spec, "ws://[::1]:8081/connection", None, None),
            (
                credentials_spec,
                "ws://localhost/credentials",
                Some("http://localhost/login"),
                None,
            ),
        ] {
            let reply = json!({
                "found": true,
                "transport": { "name": "websocket", "params": json!({ "url": endpoint }).to_string(), "meta": {} },
                "meta": login.map(|url| json!({ "login_url": url })),
            });
            for signed_in_fallback in [false, true] {
                config.signed_in_fallback = signed_in_fallback;
                let discovery = MockTransport::new();
                discovery.enqueue(CannedResponse {
                    interface: "DiscoverySearch".into(),
                    method: "find".into(),
                    frames: vec![RawFrame::from_json(&reply)],
                });
                let result = find_interface(&config, &discovery, spec(), &[]).await;
                if signed_in_fallback && let Some(code) = refusal {
                    assert_eq!(result.unwrap_err().code(), code, "{endpoint}");
                    continue;
                }
                let (service, login_url) = result.unwrap();
                let expected_login = login.map(|s| s.replace('*', "google.internal"));
                if signed_in_fallback {
                    assert_eq!(service, Url::parse(endpoint).unwrap().as_str());
                    assert_eq!(
                        login_url,
                        expected_login.map(|s| Url::parse(&s).unwrap().to_string())
                    );
                } else {
                    assert_eq!(service, endpoint);
                    assert_eq!(login_url, expected_login);
                }
            }
        }
    }

    #[tokio::test]
    async fn fallback_refresh_refuses_a_cached_public_cleartext_tokens_url_before_discovery() {
        let request = crate::fallback::NucleusFallback::connection_request("fallback.invalid");
        let mut config = NucleusConfig::from_request(&request).unwrap();
        config.signed_in_fallback = true;
        // If refresh reaches discovery, this non-WebSocket URL yields a transport error.
        config.endpoint = Some("http://127.0.0.1/".into());
        let prior = NucleusSession {
            access_token: String::new(),
            refresh_token: Some("stored-refresh-token".into()),
            tokens_url: "ws://tokens.invalid/service".into(),
            principal: String::new(),
        };

        let Err(error) = refresh_session(&config, &SecretBundle::default(), &prior).await else {
            panic!("refresh accepted a public cleartext Tokens endpoint");
        };
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    }

    #[derive(Default)]
    struct Capture(std::sync::Mutex<Vec<(String, String, serde_json::Value)>>);
    impl nucleus_transport::Transport for Capture {
        async fn send(
            &self,
            interface: &str,
            method: &str,
            params: serde_json::Value,
            _binary: Option<&[u8]>,
        ) -> anyhow::Result<Subscription> {
            self.0
                .lock()
                .unwrap()
                .push((interface.into(), method.into(), params));
            anyhow::bail!("captured before network dispatch")
        }
    }

    #[tokio::test]
    async fn connection_discovery_and_authorize_send_client_library_2_minimum_capabilities() {
        const MINIMUM: &[(&str, u64)] = &[
            ("add_user_to_group", 0),
            ("auth", 2),
            ("authorize_token", 1),
            ("change_acl", 0),
            ("checkpoint_version", 1),
            ("copy", 1),
            ("copy2", 0),
            ("create", 2),
            ("create_asset", 0),
            ("create_directory", 0),
            ("create_group", 0),
            ("create_object", 0),
            ("delete", 0),
            ("delete2", 0),
            ("get_acl", 0),
            ("get_acl_v2", 0),
            ("get_branches", 0),
            ("get_checkpoints", 0),
            ("get_group_users", 0),
            ("get_groups", 0),
            ("get_user_groups", 0),
            ("get_users", 0),
            ("list", 4),
            ("list2", 2),
            ("lock", 2),
            ("ping", 0),
            ("read", 0),
            ("read_asset_version", 0),
            ("read_object_version", 0),
            ("remove_group", 0),
            ("remove_user_from_group", 0),
            ("rename", 0),
            ("rename_group", 0),
            ("replace_version", 0),
            ("set_acl_v2", 0),
            ("stat2", 1),
            ("subscribe_list", 0),
            ("subscribe_read_asset", 0),
            ("subscribe_read_object", 1),
            ("unlock", 1),
            ("update", 1),
            ("update_object", 0),
        ];
        let request = crate::fallback::NucleusFallback::connection_request("example.test");
        let config = NucleusConfig::from_request(&request).unwrap();
        let transport = Capture::default();
        assert!(
            find_interface(&config, &transport, connection_spec(), &[])
                .await
                .is_err()
        );
        assert!(
            authorize_connection(&transport, &config, "synthetic-access-token".into())
                .await
                .is_err()
        );

        let calls = transport.0.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!((&*calls[0].0, &*calls[0].1), ("DiscoverySearch", "find"));
        let discovered = &calls[0].2["query"]["service_interface"];
        assert_eq!(discovered["name"], "Connection");
        assert_eq!(
            (&*calls[1].0, &*calls[1].1),
            ("Connection", "authorize_token")
        );
        assert_eq!(
            discovered["capabilities"],
            calls[1].2["client_capabilities"]
        );
        let sent = calls[1].2["client_capabilities"].as_object().unwrap();
        assert_eq!(sent.len(), 42);
        for &(name, minimum) in MINIMUM {
            let level = sent[name].as_u64().unwrap();
            assert!(level >= minimum, "{name}: {level} is below {minimum}");
            let expected = if name == "subscribe_list" { 1 } else { minimum };
            assert_eq!(level, expected, "{name}");
        }
        for unused in [
            "create_asset_with_hash",
            "get_mount_info",
            "get_transaction_id",
            "mount",
            "read_asset_resolved",
            "read_object_resolved",
            "set_path_options",
            "set_path_options2",
            "subscribe_server_notifications",
            "unmount",
            "update_asset",
            "update_asset_with_hash",
        ] {
            assert!(!sent.contains_key(unused), "{unused}");
        }
    }

    #[tokio::test]
    async fn product_identity_reaches_serialized_auth_and_authorization_calls() {
        use ovstorage_plugin::product_identity::ProductIdentity;
        use ovstorage_plugin::{ConfigValue, ConnectionRequest};

        let mut request = ConnectionRequest {
            backend_kind: NUCLEUS_KIND.into(),
            config: [("server".into(), ConfigValue::String("example.test".into()))].into(),
            credentials: Default::default(),
            persist: false,
            display_name: None,
        };
        let original_id = NucleusConfig::from_request(&request).unwrap().stable_id;
        for (version, connection_url, cleartext_session) in [
            ("107.0", "wss://example.test", false),
            ("107.1", "ws://example.test", true),
            ("107.1", "invalid URL", false),
        ] {
            ProductIdentity::new(Some("Kit".into()), Some(version.into()))
                .apply(&mut request.config);
            let config = NucleusConfig::from_request(&request).unwrap();
            assert_eq!(config.stable_id, original_id);
            let transport = Capture::default();
            assert!(
                authenticate_credentials(
                    &transport,
                    &config,
                    "synthetic-user".into(),
                    "synthetic-password".into()
                )
                .await
                .is_err()
            );
            assert!(
                authenticate_api_token(&transport, &config, "synthetic-api-token".into())
                    .await
                    .is_err()
            );
            assert!(
                refresh_tokens(&transport, &config, "synthetic-refresh-token".into())
                    .await
                    .is_err()
            );
            assert!(
                authorize_connection(&transport, &config, "synthetic-access-token".into())
                    .await
                    .is_err()
            );
            let calls = transport.0.lock().unwrap();
            let expected = format!(
                "Kit/{version} ovstorage-plugin-nucleus/{}",
                env!("CARGO_PKG_VERSION")
            );
            let rpcs: Vec<(&str, &str)> = calls
                .iter()
                .map(|(interface, method, _)| (interface.as_str(), method.as_str()))
                .collect();
            assert_eq!(
                rpcs,
                [
                    ("Credentials", "auth"),
                    ("Tokens", "auth_with_api_token"),
                    ("Tokens", "refresh"),
                    ("Connection", "authorize_token"),
                ]
            );
            for call in &calls[..3] {
                assert_eq!(call.2["client_id"], expected, "{call:?}");
            }
            assert_eq!(calls[3].2["userAgent"], expected);

            // The same identity heads every LFT setup and transfer request.
            let session = ConnectionAuth {
                lft_address: Some("https://lft.example.test".into()),
                connection_id: "conn-1".into(),
                token: "connlib-token".into(),
                username: "synthetic-user".into(),
                ..Default::default()
            };
            let lft = lft_client(&config, &session, "synthetic-access-token", connection_url)
                .unwrap()
                .expect("an advertised LFT address yields a client");
            assert_eq!(
                lft.cleartext_session(),
                cleartext_session,
                "{connection_url}"
            );
            let headers = lft.auth_headers();
            let agents: Vec<&str> = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(agents, [expected.as_str()]);
            let mut disabled = config.clone();
            disabled.use_lft = false;
            assert!(
                lft_client(&disabled, &session, "t", connection_url)
                    .unwrap()
                    .is_none()
            );
            let unadvertised = ConnectionAuth {
                lft_address: Some(String::new()),
                ..session.clone()
            };
            assert!(
                lft_client(&config, &unadvertised, "t", connection_url)
                    .unwrap()
                    .is_none()
            );
        }
    }

    fn fake_subscription() -> (Subscription, mpsc::Sender<anyhow::Result<RawResponse>>) {
        let (tx, rx) = mpsc::channel(8);
        let (stop_tx, _stop_rx) = mpsc::unbounded_channel();
        let finished = StdArc::new(AtomicBool::new(false));
        (Subscription::new(rx, 1, stop_tx, finished), tx)
    }

    #[test]
    fn sanitized_transport_error_redacts_signed_url_in_rendered_chain() {
        let err = anyhow::anyhow!(
            "server rejected https://bucket.example/key?X-Amz-Signature=super-secret&versionId=7"
        )
        .context("subscription receive failed");

        let sanitized = sanitized_transport_error(&err);

        assert!(sanitized.starts_with("subscription receive failed: server rejected"));
        assert!(
            sanitized.contains("X-Amz-Signature=REDACTED"),
            "{sanitized}"
        );
        assert!(sanitized.contains("versionId=7"), "{sanitized}");
        assert!(!sanitized.contains("super-secret"), "{sanitized}");
    }

    #[test]
    fn sanitized_transport_error_bounds_oversized_message_at_char_boundary() {
        let oversized = "é".repeat(400);
        let err = anyhow::anyhow!(oversized);

        let sanitized = sanitized_transport_error(&err);

        assert_eq!(sanitized.len(), TRANSPORT_ERROR_MAX_BYTES);
        assert!(
            sanitized.ends_with(" [truncated; original length: 800 bytes]"),
            "{sanitized}"
        );
    }

    #[test]
    fn sanitized_transport_error_bounds_work_before_scanning_server_diagnostic() {
        // A long scheme-shaped ASCII run is the adversarial case for a scanner
        // that retries URL detection at every byte. The server can place one
        // verbatim in serde's Display text, so keep this substantially larger
        // than the working-prefix cap without making a regression test itself
        // expensive to allocate.
        let oversized = format!(
            "invalid type: string \"://{}\", expected TokensAuth",
            "a".repeat(2 * 1024 * 1024)
        );
        let original_len = oversized.len();
        let err = anyhow::anyhow!(oversized);

        let sanitized = sanitized_transport_error(&err);

        assert!(sanitized.len() <= TRANSPORT_ERROR_MAX_BYTES, "{sanitized}");
        assert!(
            sanitized.ends_with(&format!(
                " [truncated; original length: {original_len} bytes]"
            )),
            "{sanitized}"
        );
    }

    #[test]
    fn sanitized_transport_error_keeps_one_marker_when_redaction_shrinks_input() {
        let oversized = format!(
            "server rejected wss://h/p?access_token={}",
            "x".repeat(2 * 1024 * 1024)
        );
        let original_len = oversized.len();
        let err = anyhow::anyhow!(oversized);

        let sanitized = sanitized_transport_error(&err);

        assert!(sanitized.len() <= TRANSPORT_ERROR_MAX_BYTES, "{sanitized}");
        assert!(sanitized.contains("access_token=REDACTED"), "{sanitized}");
        assert_eq!(
            sanitized.matches("[truncated; original length:").count(),
            1,
            "{sanitized}"
        );
        assert!(
            sanitized.ends_with(&format!("original length: {original_len} bytes]")),
            "{sanitized}"
        );
    }

    #[tokio::test]
    async fn sanitized_transport_error_redacts_malformed_url_from_auth_frame() {
        let credential = "malformed-password-sentinel";
        let (subscription, tx) = fake_subscription();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let task = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_millis(50), None)
                .await
        });
        tx.send(Ok(RawResponse {
            json: format!(r#"{{"status":"https://alice:{credential}@","version":1}}"#).into_bytes(),
            blob: None,
        }))
        .await
        .unwrap();
        let outcome = task.await.unwrap();
        let InteractiveOutcome::TransportError(err) = outcome else {
            panic!("expected malformed auth frame to produce a transport error");
        };
        assert!(
            format!("{err:#}").contains(credential),
            "test input must reach serde's diagnostic before sanitization"
        );

        let sanitized = sanitized_transport_error(&err);

        assert!(sanitized.contains("https://alice:REDACTED@"), "{sanitized}");
        assert!(!sanitized.contains(credential), "{sanitized}");
    }

    #[test]
    fn sanitized_transport_error_preserves_short_benign_text() {
        let err = anyhow::anyhow!("websocket dropped");

        assert_eq!(sanitized_transport_error(&err), "websocket dropped");
    }

    #[tokio::test]
    async fn poll_outcome_returns_authenticated_on_ok() {
        let (subscription, tx) = fake_subscription();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let task = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_millis(50), None)
                .await
        });
        tokio::task::yield_now().await;
        let auth = TokensAuth {
            status: AuthStatus::OK,
            access_token: Some("at".into()),
            refresh_token: Some("rt".into()),
            ..Default::default()
        };
        tx.send(Ok(RawResponse {
            json: serde_json::to_vec(&auth).unwrap(),
            blob: None,
        }))
        .await
        .unwrap();
        let outcome = task.await.unwrap();
        match outcome {
            InteractiveOutcome::Authenticated(a) => {
                assert_eq!(a.access_token.as_deref(), Some("at"));
                assert_eq!(a.refresh_token.as_deref(), Some("rt"));
            }
            _ => panic!("expected Authenticated"),
        }
    }

    #[tokio::test]
    async fn poll_outcome_skips_pending_frames() {
        let (subscription, tx) = fake_subscription();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let task = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_millis(50), None)
                .await
        });
        for status in [AuthStatus::Pending, AuthStatus::OK] {
            let auth = TokensAuth {
                status,
                access_token: if status == AuthStatus::OK {
                    Some("final".into())
                } else {
                    None
                },
                ..Default::default()
            };
            tx.send(Ok(RawResponse {
                json: serde_json::to_vec(&auth).unwrap(),
                blob: None,
            }))
            .await
            .unwrap();
        }
        let outcome = task.await.unwrap();
        assert!(
            matches!(outcome, InteractiveOutcome::Authenticated(a) if a.access_token.as_deref() == Some("final"))
        );
    }

    #[tokio::test]
    async fn poll_outcome_returns_denied_on_denied_status() {
        let (subscription, tx) = fake_subscription();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let task = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_millis(50), None)
                .await
        });
        let denied = TokensAuth {
            status: AuthStatus::Denied,
            ..Default::default()
        };
        tx.send(Ok(RawResponse {
            json: serde_json::to_vec(&denied).unwrap(),
            blob: None,
        }))
        .await
        .unwrap();
        let outcome = task.await.unwrap();
        match outcome {
            InteractiveOutcome::Denied { status, reason } => {
                assert_eq!(status, AuthStatus::Denied);
                assert_eq!(reason, "denied");
            }
            _ => panic!("expected Denied"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn poll_outcome_returns_expired_when_deadline_elapses() {
        let (subscription, _tx) = fake_subscription();
        // Hold `_tx` so the channel stays open; otherwise recv races the deadline arm.
        let expires_at = SystemTime::now() + Duration::from_secs(30);
        let handle = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_secs(1), None).await
        });
        tokio::time::advance(Duration::from_secs(31)).await;
        let outcome = handle.await.unwrap();
        assert!(matches!(outcome, InteractiveOutcome::Expired));
    }

    /// Subscription's Drop must fire the SOWS stop signal; observed via the stop channel id.
    #[tokio::test]
    async fn poll_outcome_returns_cancelled_when_token_fires() {
        let (tx, rx) = mpsc::channel(4);
        let (stop_tx, mut stop_rx) = mpsc::unbounded_channel();
        let finished = StdArc::new(AtomicBool::new(false));
        let subscription = Subscription::new(rx, 7, stop_tx, finished);
        // Hold `_frame_tx` so the recv arm parks forever and only cancel can complete.
        let _frame_tx = tx;
        let cancel = CancellationToken::new();
        let cancel_for_task = cancel.clone();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let handle = tokio::spawn(async move {
            poll_interactive_outcome(
                subscription,
                expires_at,
                Duration::from_millis(50),
                Some(cancel_for_task),
            )
            .await
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        let outcome = handle.await.unwrap();
        assert!(matches!(outcome, InteractiveOutcome::Cancelled));
        let stopped_id = stop_rx.recv().await.expect("stop signal must fire on Drop");
        assert_eq!(stopped_id, 7);
    }

    #[tokio::test]
    async fn poll_outcome_returns_transport_error_on_recv_failure() {
        let (subscription, tx) = fake_subscription();
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let task = tokio::spawn(async move {
            poll_interactive_outcome(subscription, expires_at, Duration::from_millis(50), None)
                .await
        });
        tx.send(Err(anyhow::anyhow!("websocket dropped")))
            .await
            .unwrap();
        let outcome = task.await.unwrap();
        assert!(matches!(outcome, InteractiveOutcome::TransportError(_)));
    }

    fn make_user_pass_bundle(username: SecretValue, password: SecretValue) -> SecretBundle {
        let mut bundle = SecretBundle::default();
        bundle.fields.insert("username".into(), username);
        bundle.fields.insert("password".into(), password);
        bundle
    }

    #[test]
    fn username_password_from_bundle_happy_path() {
        use ovstorage_plugin::SecretBytes;
        let bundle = make_user_pass_bundle(
            SecretValue::Bytes(SecretBytes(b"alice".to_vec())),
            SecretValue::Bytes(SecretBytes(b"hunter2".to_vec())),
        );
        let (user, pass) = username_password_from_bundle(&bundle).unwrap();
        assert_eq!(user, "alice");
        assert_eq!(pass, "hunter2");
    }

    #[test]
    fn access_token_from_bundle_preserves_the_supplied_token() {
        use ovstorage_plugin::SecretBytes;
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "access_token".into(),
            SecretValue::Bytes(SecretBytes(b"already-issued&token".to_vec())),
        );
        assert_eq!(
            access_token_from_bundle(&bundle).unwrap(),
            "already-issued&token"
        );
    }

    #[test]
    fn access_token_from_bundle_rejects_empty_tokens() {
        use ovstorage_plugin::SecretBytes;
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "access_token".into(),
            SecretValue::Bytes(SecretBytes(Vec::new())),
        );
        let error = access_token_from_bundle(&bundle).unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert!(error.message().contains("access_token"));
    }

    #[test]
    fn username_password_from_bundle_rejects_missing_password() {
        use ovstorage_plugin::SecretBytes;
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "username".into(),
            SecretValue::Bytes(SecretBytes(b"alice".to_vec())),
        );
        let err = username_password_from_bundle(&bundle).unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth { reason, .. }) => {
                assert_eq!(reason.as_deref(), Some("password_missing"));
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    /// `password_empty` is distinct from `password_missing` so the host can render a different message.
    #[test]
    fn username_password_from_bundle_rejects_empty_password() {
        use ovstorage_plugin::SecretBytes;
        let bundle = make_user_pass_bundle(
            SecretValue::Bytes(SecretBytes(b"alice".to_vec())),
            SecretValue::Bytes(SecretBytes(Vec::new())),
        );
        let err = username_password_from_bundle(&bundle).unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth { reason, .. }) => {
                assert_eq!(reason.as_deref(), Some("password_empty"));
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    #[test]
    fn username_password_from_bundle_rejects_wrong_kind() {
        use ovstorage_plugin::SecretBytes;
        let bundle = make_user_pass_bundle(
            SecretValue::File(SecretBytes(b"alice".to_vec())),
            SecretValue::Bytes(SecretBytes(b"hunter2".to_vec())),
        );
        let err = username_password_from_bundle(&bundle).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn username_password_from_bundle_rejects_non_utf8() {
        use ovstorage_plugin::SecretBytes;
        let bundle = make_user_pass_bundle(
            SecretValue::Bytes(SecretBytes(b"alice".to_vec())),
            SecretValue::Bytes(SecretBytes(vec![0xFF, 0xFE, 0xFD])),
        );
        let err = username_password_from_bundle(&bundle).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// A stand-in for a token. Not a credential in any format; its job is to be
    /// a string whose delimiters would break a concatenated URL.
    const HOSTILE_TOKEN: &str = "head&injected=1#fragment";

    #[test]
    fn the_token_lands_in_the_query() {
        let url = connect_url_with_token("ws://h:3019/connection", "plain").unwrap();
        assert_eq!(url, "ws://h:3019/connection?access_token=plain");
    }

    #[test]
    fn an_existing_query_parameter_is_preserved() {
        let url = connect_url_with_token("ws://h/connection?v=2", "plain").unwrap();
        assert_eq!(url, "ws://h/connection?v=2&access_token=plain");
    }

    /// Concatenation lets a token's own `&` and `#` introduce parameters and a
    /// fragment into the client's connect URL. Encoding is what forecloses it.
    #[test]
    fn a_token_cannot_introduce_further_parameters() {
        let url = connect_url_with_token("ws://h/connection", HOSTILE_TOKEN).unwrap();
        let parsed = Url::parse(&url).unwrap();
        let pairs: Vec<_> = parsed.query_pairs().collect();
        assert_eq!(pairs.len(), 1, "extra parameters appeared in {url}");
        assert_eq!(pairs[0].0, "access_token");
        assert_eq!(pairs[0].1, HOSTILE_TOKEN, "the token must survive intact");
        assert_eq!(parsed.fragment(), None, "a fragment appeared in {url}");
    }

    /// Appending after a `#` would put the parameter in the fragment, which is
    /// never sent, so the server would not receive it at all.
    #[test]
    fn a_fragment_does_not_capture_the_token() {
        let url = connect_url_with_token("ws://h/connection#frag", "plain").unwrap();
        let parsed = Url::parse(&url).unwrap();
        assert_eq!(
            parsed.query_pairs().next().unwrap().0,
            "access_token",
            "the token missed the query in {url}"
        );
    }

    #[test]
    fn a_non_websocket_scheme_is_refused() {
        let err = connect_url_with_token("file:///etc/passwd", "plain").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn an_unparseable_connection_url_is_refused() {
        let err = connect_url_with_token("not a url", "plain").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
    /// `Url::parse` normalises, and the connection URL is what a deployment
    /// advertised. Anything it rewrites changes the request the server
    /// receives, so the shapes discovery actually produces are pinned here.
    #[test]
    fn a_discovery_shaped_url_is_not_rewritten() {
        for base in [
            "ws://host:3019/connection",
            "wss://host:3019/omni/connection",
            "ws://127.0.0.1:3019/connection",
            "ws://[::1]:3019/connection",
            "wss://host:3019/connection?v=2",
        ] {
            let built = connect_url_with_token(base, "T").unwrap();
            let expected_prefix = if base.contains('?') {
                format!("{base}&")
            } else {
                format!("{base}?")
            };
            assert_eq!(
                built,
                format!("{expected_prefix}access_token=T"),
                "`{base}` was rewritten"
            );
        }
    }

    /// Default ports and an empty path are the two rewrites `Url` performs
    /// that a reader would not expect. Asserted so they stay known.
    #[test]
    fn default_ports_and_empty_paths_are_normalised() {
        assert_eq!(
            connect_url_with_token("ws://host:80/p", "T").unwrap(),
            "ws://host/p?access_token=T"
        );
        assert_eq!(
            connect_url_with_token("wss://host:443/p", "T").unwrap(),
            "wss://host/p?access_token=T"
        );
        assert_eq!(
            connect_url_with_token("ws://host:3019", "T").unwrap(),
            "ws://host:3019/?access_token=T"
        );
    }
}
