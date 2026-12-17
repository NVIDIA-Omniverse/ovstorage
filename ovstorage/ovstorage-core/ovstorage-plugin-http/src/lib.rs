// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

mod content_cache;
mod credentials;
mod fallback;
mod read_helpers;
mod redirect;
mod redirect_follower;
mod retry;

pub use redirect::{
    RedirectMint, RedirectTransport, StreamedReadRedirect, WriteBody, drive_write_redirects,
    drive_write_redirects_with_transport, follow_read_redirect_streaming,
    follow_read_redirect_streaming_with_transport, follow_write_redirects,
    follow_write_redirects_with_transport,
};

#[cfg(test)]
use credentials::credential_header;
use credentials::{
    CredentialShape, HttpCredentials, SignedQueryScope, apply_credential_headers,
    parse_signed_query_scope, resolve_credentials, sign_url, strip_held_query,
};

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use parking_lot::RwLock;

use content_cache::CacheClient;
use ovstorage_layer::{normalize_optional_wire_etag, normalize_wire_etag};
use ovstorage_plugin::address;
use ovstorage_plugin::content_cache::reqwest::checksum::{
    StreamingVerifier, parse_content_md5, verified_stream,
};
use ovstorage_plugin::content_cache::reqwest::parallel::{
    self, LayerPartLimits, ParallelRead, ParallelReadConfig, PartAnswer, PartGuard, PartLimiter,
    PartSender,
};
use ovstorage_plugin::content_cache::reqwest::resource::same_http_resource;
use ovstorage_plugin::content_cache::{
    ContentCache, RequestClass, Route, header_name_survives_proxy,
};
use ovstorage_plugin::fallback::{
    ANONYMOUS_FALLBACK_KEY, decode_anonymous_fallback, is_anonymous_fallback_key, schemes_for_kind,
    split_anonymous_fallback_keys,
};
use ovstorage_plugin::*;
use ovstorage_plugin::{ReadResult, race_cancel};

pub struct HttpBackend {
    /// The client for a request carrying a per-principal bearer. It never
    /// takes a process-wide proxy or the content cache.
    credentialed_client: Arc<reqwest::Client>,
    /// The anonymous client, without the content cache. It builds every
    /// request, verifies a rotated credential, and carries every request the
    /// content cache does not, header-authorized payload reads included.
    direct_client: Arc<reqwest::Client>,
    /// The clients for a hop that left `root_url`'s origin, one beside each
    /// client above and with its proxy rule. They resolve names with no
    /// exemption for the root's host ([`HopClient`]).
    credentialed_hop_client: Arc<HopClient>,
    direct_hop_client: Arc<HopClient>,
    /// The content-cache route, when one serves this connection's reads.
    cache_client: Option<CacheClient>,
    /// A fallback URL's opaque query may authorize the request. Its HTTP hops
    /// use this proxy-free client; its HTTPS hops retain end-to-end TLS.
    fallback_query_client: Option<Arc<reqwest::Client>>,
    content_cache: Option<ContentCache>,
    parallel: PartLimiter,
    allow_range_stat_fallback: bool,
    /// Whether ranged reads may use a full-body 200 response.
    full_body_range_fallback: bool,
    root_url: Option<Url>,
    prefix: Option<Url>,
    /// One atomic credential snapshot. An operation clones the `Arc` once and
    /// uses it for every request and redirect hop it issues.
    credentials: RwLock<Arc<HttpCredentials>>,
    /// Serialize async validate/probe/swap rotations without blocking reads.
    rotation_guard: tokio::sync::Mutex<()>,
    signed_query_scope: Option<SignedQueryScope>,
    credential_shape: ConnectionCredentialShape,
    /// The configured redirect follow set. `None` means never follow.
    redirects: Option<FollowScope>,
    /// The pinned `default_headers` only `root_url`'s origin receives: every
    /// one whose name is not on the cross-origin list
    /// (`redirect_chain::CROSS_ORIGIN_HEADERS`). The redirect loop attaches
    /// them per request; the listed names are client defaults and ride every
    /// hop.
    origin_headers: reqwest::header::HeaderMap,
    /// Pinned `default_headers` ride every request to the root's origin and
    /// may scope authorization (an API key or tenant selector), so reads
    /// carrying them are header-authorized and their payloads go direct.
    sends_default_headers: bool,
    /// Whether any pinned header is one that crosses origins (the first
    /// map of [`split_default_headers`]). Those ride a hop to another
    /// origin too, so such a hop is routed as a pinned request is.
    sends_crossing_default_headers: bool,
}

/// Everything about a connection's credential channels that rotation may not
/// change. Root userinfo lives in configuration rather than the bundle, but is
/// included explicitly so the invariant has one named representation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConnectionCredentialShape {
    bundle: CredentialShape,
    root_userinfo: bool,
}

impl HttpBackend {
    pub fn capabilities() -> Capabilities {
        Capabilities {
            stat_fields: InfoFields::ETAG | InfoFields::SIZE | InfoFields::MTIME,
            ..Capabilities::empty()
        }
    }

    pub fn new() -> Self {
        let direct_client = default_client();
        let credentialed_client = default_credentialed_client();
        Self {
            // The default clients resolve with no exemption, so each serves
            // its own hops.
            direct_hop_client: Arc::new(HopClient::ready(direct_client.clone())),
            credentialed_hop_client: Arc::new(HopClient::ready(credentialed_client.clone())),
            direct_client: Arc::new(direct_client),
            credentialed_client: Arc::new(credentialed_client),
            cache_client: None,
            fallback_query_client: None,
            content_cache: None,
            parallel: PartLimiter::new(ParallelReadConfig::default()),
            allow_range_stat_fallback: true,
            full_body_range_fallback: false,
            root_url: None,
            prefix: None,
            credentials: RwLock::new(Arc::new(HttpCredentials::default())),
            rotation_guard: tokio::sync::Mutex::new(()),
            signed_query_scope: None,
            credential_shape: ConnectionCredentialShape {
                bundle: HttpCredentials::default().shape(),
                root_userinfo: false,
            },
            redirects: Some(FollowScope::AnyOrigin),
            origin_headers: reqwest::header::HeaderMap::new(),
            sends_default_headers: false,
            sends_crossing_default_headers: false,
        }
    }

    /// The operation's direct client, the client for its hops to another
    /// origin, and the content cache it may take. A per-principal bearer
    /// uses the credentialed clients and no cache, because such an operation
    /// never takes the content cache.
    fn clients_for(
        &self,
        bearer: Option<&SecretBytes>,
    ) -> (Arc<reqwest::Client>, Arc<HopClient>, Option<CacheClient>) {
        if bearer.is_some() {
            (
                self.credentialed_client.clone(),
                self.credentialed_hop_client.clone(),
                None,
            )
        } else {
            (
                self.direct_client.clone(),
                self.direct_hop_client.clone(),
                self.cache_client.clone(),
            )
        }
    }

    fn physical_url(&self, dispatch_url: &Url) -> Result<Url> {
        match (self.prefix.as_ref(), self.root_url.as_ref()) {
            (Some(prefix), Some(root)) if prefix != root => {
                // Nothing of the route's own is spliced onto the result.
                // `root_url` and `prefix` are configuration addresses and both
                // are refused a query at load (`config_url`), so projection
                // carries only the caller's query. A held `signed_query` is a
                // credential and is appended later by `sign_url`, after this
                // address-space rewrite.
                address::replace_prefix(dispatch_url, prefix, root)
            }
            // The identity arm needs the userinfo strip, and that is not
            // symmetry with the projection arm — it is the same fact read the
            // other way. Routing compares scheme, host, port and path, so an
            // address carrying caller-chosen credentials reaches a connection
            // whose published prefix has none. This arm is reached when
            // `prefix == root`, and a prefix never carries userinfo (an
            // explicit one is refused at `default_prefix`, a defaulted one is
            // stripped there), so the root has none either: any credential on
            // the URL that leaves here is the CALLER's, and `request` hands
            // this string to reqwest, which lifts URL userinfo into
            // `Authorization: Basic` and sends it from the broker's network
            // position. The projection arm needs no equivalent because
            // `replace_prefix` builds its answer from the root.
            //
            // Stripping rather than refusing is what this branch's model
            // says: userinfo is not part of what an address names, so it is
            // not part of what goes on the wire either.
            _ => Ok(address::wire_address(dispatch_url)),
        }
    }
}

impl Default for HttpBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
pub struct HttpBackendFactory;

/// A freshly-instantiated HTTP connection: the concrete backend plus the
/// metadata [`HttpBackendLayer`] needs to build a `Connection` and its
/// `RootInfo`s.
struct InstantiatedBackend {
    backend_id: BackendId,
    backend: Arc<HttpBackend>,
    address_roots: Vec<AddressRoot>,
    display_name: Option<String>,
    auth_state: ConnectionAuthState,
    /// `None` when no probe reached an origin, so `Connection.last_probed`
    /// never claims one that did not happen.
    probed_at: Option<SystemTime>,
}

// Connection lifecycle methods driven by `HttpBackendLayer` below.
impl HttpBackendFactory {
    pub(crate) fn descriptor(&self) -> StorageBackendKindDescriptor {
        StorageBackendKindDescriptor {
            kind: "http".into(),
            display_name: "HTTP".into(),
            description: Some("Read-only HTTP / HTTPS object access".into()),
            config_schema: {
                let mut fields = vec![ConfigField {
                    key: "root_url".into(),
                    display_name: "Root URL".into(),
                    kind: ConfigFieldKind::Url,
                    required: true,
                    default: None,
                    help: Some("HTTP(S) URL prefix served by this connection".into()),
                    example: Some("https://cdn.example.com/assets/".into()),
                    group: None,
                    advanced: false,
                },
                ConfigField {
                    key: "prefix".into(),
                    display_name: "Address prefix".into(),
                    kind: ConfigFieldKind::Url,
                    required: false,
                    default: None,
                    help: Some(
                        "Optional caller-facing route prefix; defaults to root_url with its \
                         userinfo removed. It must not carry a query or a fragment, and \
                         neither may root_url"
                            .into(),
                    ),
                    example: None,
                    group: None,
                    advanced: true,
                },
                ConfigField {
                    key: "redirect_policy".into(),
                    display_name: "Redirect policy".into(),
                    kind: ConfigFieldKind::Text,
                    required: false,
                    default: Some(ConfigValue::String("any_origin".into())),
                    help: Some(
                        "How HTTP redirects are handled: 'any_origin' follows every redirect, 'same_origin' follows only redirects that stay on the same scheme, host and port, 'allow_list' follows hosts in redirect_allow_hosts, 'none' surfaces them as errors. A redirect to another origin never carries this connection's credentials, and carries a default_headers entry only when its name is Range, If-Match, If-None-Match, If-Modified-Since, Accept, Accept-Encoding or User-Agent."
                            .into(),
                    ),
                    example: Some("same_origin".into()),
                    group: None,
                    advanced: true,
                },
                ConfigField {
                    key: "redirect_allow_hosts".into(),
                    display_name: "Redirect allow-list".into(),
                    kind: ConfigFieldKind::Text,
                    required: false,
                    default: None,
                    help: Some(
                        "Comma-separated host names. Only consulted when redirect_policy = 'allow_list'."
                            .into(),
                    ),
                    example: None,
                    group: None,
                    advanced: true,
                },
                ConfigField {
                    key: "default_headers".into(),
                    display_name: "Default headers".into(),
                    kind: ConfigFieldKind::Text,
                    required: false,
                    default: None,
                    help: Some(
                        "Comma-separated 'Name=Value' pairs sent with every request. Authorization, Cookie, and Proxy-Authorization are rejected at config time."
                            .into(),
                    ),
                    example: Some("X-User-Agent=ovstorage,X-Tenant=corp".into()),
                    group: None,
                    advanced: true,
                },
                ConfigField {
                    key: "signed_query_scope".into(),
                    display_name: "Signed query scope".into(),
                    kind: ConfigFieldKind::Enum {
                        source: EnumSource::Static(vec!["prefix".into(), "object".into()]),
                    },
                    required: false,
                    default: None,
                    help: Some(
                        "Scope family of the signed_query credential. 'prefix' means the token authorizes everything under root_url; 'object' names a per-object presign, which this connection-wide channel refuses."
                            .into(),
                    ),
                    example: Some("prefix".into()),
                    group: None,
                    advanced: false,
                },
                ConfigField {
                    key: "allow_range_stat_fallback".into(),
                    display_name: "Allow range-fallback stat".into(),
                    kind: ConfigFieldKind::Bool,
                    required: false,
                    default: Some(ConfigValue::Bool(true)),
                    help: Some(
                        "When the origin refuses a stat's HEAD with 403 or 405 (for example, a URL presigned for GET or an origin without HEAD support), stat sends a one-byte ranged GET (Range: bytes=0-0) to the same URL. Stat uses that GET's result, reading size from Content-Range, ETag and modification time from the response, or returning its error. On by default. Set false to stat by HEAD only."
                            .into(),
                    ),
                    example: Some("false".into()),
                    group: None,
                    advanced: true,
                },
                ConfigField {
                    key: "full_body_range_fallback".into(),
                    display_name: "Serve ranges from a full-body 200".into(),
                    kind: ConfigFieldKind::Bool,
                    required: false,
                    default: Some(ConfigValue::Bool(false)),
                    help: Some(
                        "When the origin answers a ranged read with 200 and the whole object, stream the body and return only the requested window. Each ranged read then transfers everything up to the window's end, so enable it per origin deliberately."
                            .into(),
                    ),
                    example: Some("true".into()),
                    group: None,
                    advanced: true,
                }];
                fields.extend(ovstorage_plugin::content_cache::config_fields());
                fields.extend(parallel::config_fields());
                fields
            },
            // Field names follow nucleus (`username` / `password`) so a host
            // UI prompts with one vocabulary across plugins. `bearer_token`
            // is spelled out rather than reusing nucleus's `api_token`
            // because the wire scheme is literally RFC 6750
            // `Authorization: Bearer`.
            //
            // No `default: Some("${ENV}")`. S3 and Azure carry env defaults
            // because a universally-agreed variable exists; there is none for
            // "the token for arbitrary HTTP origin X", and this plugin can be
            // routed at any host, so an ambient pickup would be an
            // exfiltration hazard.
            credential_schema: vec![
                CredentialField {
                    key: "bearer_token".into(),
                    display_name: "Bearer token".into(),
                    default: None,
                    help: Some(
                        "Token sent as 'Authorization: Bearer <token>' to the root_url origin."
                            .into(),
                    ),
                    advanced: false,
                },
                CredentialField {
                    key: "username".into(),
                    display_name: "Username".into(),
                    default: None,
                    help: Some("Username for HTTP Basic authentication.".into()),
                    advanced: false,
                },
                CredentialField {
                    key: "password".into(),
                    display_name: "Password".into(),
                    default: None,
                    help: Some("Password for HTTP Basic authentication.".into()),
                    advanced: false,
                },
                CredentialField {
                    key: "signed_query".into(),
                    display_name: "Signed query".into(),
                    default: None,
                    help: Some(
                        "Prefix-scoped query string appended byte-for-byte to every request; signed_query_scope is required."
                            .into(),
                    ),
                    advanced: false,
                },
                CredentialField {
                    key: "secret_headers".into(),
                    display_name: "Secret headers".into(),
                    default: None,
                    help: Some(
                        "Credential-bearing headers, one 'Name: Value' per line. Authority, framing, Range, and If-Match headers are refused."
                            .into(),
                    ),
                    advanced: false,
                },
            ],
            credential_methods: vec![
                CredentialMethod {
                    key: "bearer".into(),
                    display_name: "Bearer token".into(),
                    fields: vec!["bearer_token".into()],
                    help: Some("Send a pre-obtained token as an RFC 6750 bearer.".into()),
                    advanced: false,
                },
                CredentialMethod {
                    key: "basic".into(),
                    display_name: "Username and password".into(),
                    fields: vec!["username".into(), "password".into()],
                    help: Some("Send RFC 7617 HTTP Basic credentials.".into()),
                    advanced: false,
                },
                CredentialMethod {
                    key: "signed_query".into(),
                    display_name: "Signed query".into(),
                    fields: vec!["signed_query".into()],
                    help: Some("Present a pre-issued prefix-scoped signed query.".into()),
                    advanced: false,
                },
                CredentialMethod {
                    key: "secret_headers".into(),
                    display_name: "Secret headers".into(),
                    fields: vec!["secret_headers".into()],
                    help: Some("Present an explicit set of secret-bearing headers.".into()),
                    advanced: false,
                },
            ],
            icon: None,
            supports_runtime_add: true,
            // Read-only: every mutating verb is the `Layer` trait's
            // `Unsupported` default, and `stat` reports an always-empty
            // `user_metadata`. There is no write for a stamp to ride on.
            supports_user_metadata: false,
        }
    }

    pub(crate) async fn instantiate(
        &self,
        request: &ConnectionRequest,
        cancel: Option<CancellationToken>,
        part_limits: &LayerPartLimits,
    ) -> Result<InstantiatedBackend> {
        self.instantiate_configured(
            request,
            cancel,
            fallback::MetadataRefusingResolver::system(),
            part_limits,
        )
        .await
    }

    /// [`Self::instantiate`] with the resolver the connection's direct
    /// clients are built on given, so a test can pass one built from a
    /// table.
    ///
    /// A configured connection resolves through `resolver` with one
    /// exemption: its own `root_url`'s origin. The operator chose that
    /// origin, so its host resolves wherever it points, as a root written as
    /// an instance-metadata address is honoured with a warning. Every other
    /// destination is a server's choice (the target of a redirect) and is
    /// refused when its name resolves to an instance-metadata address: the
    /// root's own host on another scheme or port included.
    ///
    /// A resolver is asked for a name and never sees the scheme or port, so
    /// the exemption is a client rather than a rule inside one: the clients
    /// that send to the root's origin resolve with the host exempted, and a
    /// hop to any other origin goes out on a client that resolves through
    /// `resolver` as given ([`HopClient`]).
    async fn instantiate_configured(
        &self,
        request: &ConnectionRequest,
        cancel: Option<CancellationToken>,
        resolver: fallback::MetadataRefusingResolver,
        part_limits: &LayerPartLimits,
    ) -> Result<InstantiatedBackend> {
        let root_url = config_url(&request.config, "root_url")?;
        let hop_resolver = Arc::new(resolver.clone());
        let root_resolver = match root_url.host_str() {
            Some(host) => Arc::new(resolver.trusting(host)),
            None => Arc::clone(&hop_resolver),
        };
        self.instantiate_with_resolver(request, cancel, &root_resolver, &hop_resolver, part_limits)
            .await
    }

    /// [`Self::instantiate`], with the direct clients resolving names through
    /// the resolvers exactly as given: `root_resolver` for a request to
    /// `root_url`'s origin, `hop_resolver` for a hop to any other. Every
    /// connection's direct clients resolve through a
    /// [`fallback::MetadataRefusingResolver`]: a connection follows redirects
    /// to other origins by default, so the host it dials can be a server's
    /// choice, and the literal-host check on a `Location` cannot see a name
    /// that resolves to an instance-metadata address. The anonymous fallback
    /// passes the resolver it shares across its backends for both, with no
    /// exemption: there the origin itself is the caller's choice.
    ///
    /// The resolver judges the names this process resolves, which on the
    /// direct route are the origin's own: the connector dials only the
    /// addresses it returned and judged. A request that goes through a proxy
    /// — the ambient `HTTP_PROXY` or the content cache, both honoured here as
    /// for any connection — is resolved by the proxy on its own side, so on
    /// that route only the proxy's own name passes through `resolver`.
    #[tracing::instrument(level = "debug", skip_all, fields(plugin = "http", op = "instantiate"))]
    pub(crate) async fn instantiate_with_resolver(
        &self,
        request: &ConnectionRequest,
        cancel: Option<CancellationToken>,
        root_resolver: &Arc<fallback::MetadataRefusingResolver>,
        hop_resolver: &Arc<fallback::MetadataRefusingResolver>,
        part_limits: &LayerPartLimits,
    ) -> Result<InstantiatedBackend> {
        let root_url = config_url(&request.config, "root_url")?;
        validate_physical_scheme(&root_url)?;
        // Advisory only. A configured root is the operator's own choice, made
        // in configuration rather than steered by a remote server, so it is
        // named in a warning and kept. The redirect path refuses the same
        // hosts outright because there the destination is the server's choice.
        if ovstorage_plugin::instance_metadata::is_instance_metadata_url(&root_url) {
            tracing::warn!(
                plugin = "http",
                root = %ovstorage_plugin::redact::origin_only(&root_url),
                "configured root_url names a cloud instance-metadata endpoint; every \
                 request on this connection reaches it from this process's network \
                 position"
            );
        }
        let content_cache = ContentCache::from_config(&request.config)?;
        let parallel =
            part_limits.for_connection(ParallelReadConfig::from_config(&request.config)?);
        let signed_query_scope = config_string(&request.config, "signed_query_scope")?
            .as_deref()
            .map(parse_signed_query_scope)
            .transpose()?;
        let credentials = resolve_credentials(&request.credentials, signed_query_scope, &root_url)?;
        validate_credential_conflict(&root_url, &credentials)?;
        // Userinfo is an older credential channel the transport turns into a
        // Basic Authorization header. It participates in every wire-security
        // decision even though it is not part of the SecretBundle.
        let root_userinfo = url_carries_userinfo(&root_url);
        let carries_wire_auth = !credentials.is_anonymous() || root_userinfo;
        if carries_wire_auth {
            validate_credential_transport(&root_url)?;
        }
        // The cleartext exemption is granted because a loopback destination
        // never leaves the machine — but reqwest honours `HTTP_PROXY` by
        // default (`auto_sys_proxy`), and a proxied cleartext request carries
        // `Authorization` in absolute form to a host that is not loopback at
        // all. Make the exemption mean what it claims.
        let bypass_proxy =
            carries_wire_auth && root_url.scheme() == "http" && is_loopback_host(&root_url);
        // An explicit content cache is the same hazard with a name. A forward
        // proxy on another host can never reach this process's loopback
        // interface (its upstream connect would land on ITS OWN loopback), so
        // routing an exempt connection through it could only disclose the
        // credential, in cleartext absolute form, to a host that is not
        // loopback — the one outcome the exemption denies. The cache is
        // dropped from the whole connection rather than from the client
        // alone, so every cache-conditional behaviour — the transmit scheme
        // rewrite, `Cache-Control` marking, the header-name rule, and cache
        // observability — agrees with the transport actually in use.
        let content_cache = match content_cache {
            Some(cache) if bypass_proxy => {
                tracing::info!(
                    plugin = "http",
                    proxy = %cache.proxy,
                    "http: content cache not applied; a credentialed loopback cleartext \
                     connection is served directly"
                );
                None
            }
            other => other,
        };
        let prefix = default_prefix(&request.config, &root_url)?;
        let redirect_policy = config_string_opt(&request.config, "redirect_policy")
            .unwrap_or_else(|| "any_origin".into());
        let redirect_allow_hosts = config_string_opt(&request.config, "redirect_allow_hosts");
        let default_headers = parse_default_headers(
            config_string_opt(&request.config, "default_headers").as_deref(),
        )?;
        validate_content_cache_header_names(
            content_cache.as_ref(),
            &default_headers,
            &credentials,
        )?;
        // The host-declared product identity, rendered as the `User-Agent`
        // product token every client this connection builds carries.
        let product_token = ovstorage_plugin::product_identity::product_token(&request.config);
        let allow_range_stat_fallback = match request.config.get("allow_range_stat_fallback") {
            None => true,
            Some(ConfigValue::Bool(enabled)) => *enabled,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "http config `allow_range_stat_fallback` must be a bool",
                ));
            }
        };
        let full_body_range_fallback = matches!(
            request.config.get("full_body_range_fallback"),
            Some(ConfigValue::Bool(true))
        );
        let redirects = redirect_scope(&redirect_policy, redirect_allow_hosts.as_deref())?;
        let sends_default_headers = !default_headers.is_empty();
        // Only the pinned headers that may cross an origin are client
        // defaults. The rest belong to the root's origin, and the redirect
        // loop attaches them to the requests that go there.
        let (default_headers, origin_headers) = split_default_headers(default_headers);
        let sends_crossing_default_headers = !default_headers.is_empty();
        // Probe on a client of its own, built and dropped before the retained
        // one, so a cancelled or refused bring-up costs nothing further.
        //
        // It follows the configured policy intersected with same-origin: the
        // redirect loop sends the connection's credential only to the root's
        // origin, so a same-origin chain stays attributable to the configured
        // root and `301 /files` -> `/files/` still resolves, while a chain
        // that left the origin would be answered without the credential and
        // establish nothing about it.
        //
        // Credential verification is control-plane traffic and goes direct to
        // the origin even when a content cache serves this connection's reads.
        let (auth_state, probed_at) = if carries_wire_auth {
            let probe_client = build_client(
                bypass_proxy,
                default_headers.clone(),
                product_token.as_deref(),
                root_resolver,
            )?;
            probe_credential(
                &probe_client,
                &root_url,
                &credentials,
                &origin_headers,
                redirects.as_ref(),
                cancel,
            )
            .await?
        } else {
            (ConnectionAuthState::Anonymous, None)
        };
        // Bearer-carrying requests always bypass a process-wide HTTP proxy:
        // the loopback cleartext exemption a bearer may be granted means
        // nothing if the proxy receives the header first. Same manual
        // redirect handling and client defaults as the retained client.
        let credentialed_client = build_client(
            true,
            default_headers.clone(),
            product_token.as_deref(),
            root_resolver,
        )?;
        // A rotated credential is verified on the same direct route as the
        // bring-up probe above, and header-authorized payloads are read on it.
        let direct_client = Arc::new(build_client(
            bypass_proxy,
            default_headers.clone(),
            product_token.as_deref(),
            root_resolver,
        )?);
        // A hop to another origin takes the proxy rule of the client it
        // leaves and the resolver with no exemption.
        let hop_client = |bypass_proxy| {
            Arc::new(HopClient::new(
                bypass_proxy,
                default_headers.clone(),
                product_token.clone(),
                Arc::clone(hop_resolver),
            ))
        };
        let credentialed_hop_client = hop_client(true);
        let direct_hop_client = hop_client(bypass_proxy);
        let cache_client = content_cache
            .as_ref()
            .map(|cache| build_cache_client(default_headers, product_token.as_deref(), cache))
            .transpose()?;
        let credential_shape = ConnectionCredentialShape {
            bundle: credentials.shape(),
            root_userinfo,
        };

        let backend = Arc::new(HttpBackend {
            credentialed_client: Arc::new(credentialed_client),
            direct_client,
            credentialed_hop_client,
            direct_hop_client,
            cache_client,
            fallback_query_client: None,
            content_cache,
            parallel,
            allow_range_stat_fallback,
            full_body_range_fallback,
            root_url: Some(root_url),
            prefix: Some(prefix.clone()),
            credentials: RwLock::new(Arc::new(credentials)),
            rotation_guard: tokio::sync::Mutex::new(()),
            signed_query_scope,
            credential_shape,
            redirects,
            origin_headers,
            sends_default_headers,
            sends_crossing_default_headers,
        });
        Ok(InstantiatedBackend {
            backend_id: BackendId(format!("http:{prefix}")),
            backend,
            address_roots: vec![AddressRoot {
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
                case_insensitive: false,
                address: prefix,
                display_name: None,
                backend_kind: "http".into(),
                connection_id: None,
                capabilities: HttpBackend::capabilities(),
                source: RouteSource::Static {
                    layer: ConfigLayer::Programmatic,
                },
                visibility: AddressVisibility::Visible,
                user_metadata: UserMetadata::new(),
            }],
            display_name: request.display_name.clone().or_else(|| Some("http".into())),
            auth_state,
            probed_at,
        })
    }
}

// Object operations routed by `HttpBackendLayer`. The HTTP backend is
// read-only: it supports only `stat` and `read`, and every other Layer slot
// keeps its default.
impl HttpBackend {
    #[cfg(test)]
    async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.stat_with_bearer(target, opts, None, cancel).await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(plugin = "http", op = "stat"))]
    async fn stat_with_bearer(
        &self,
        target: ResolvedTarget,
        _opts: StatOptions,
        bearer: Option<SecretBytes>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let (client, hop_client, cache) = self.clients_for(bearer.as_ref());
        let allow_fallback = self.allow_range_stat_fallback;
        let physical = self.physical_url(&target.resolved_address)?;
        validate_credentialed_origin(&physical, bearer.as_ref())?;
        let credentials = self.credentials.read().clone();
        let redirects = self.redirects.clone();
        let sends_default_headers = self.sends_default_headers;
        let sends_crossing_default_headers = self.sends_crossing_default_headers;
        race_cancel(cancel.as_ref(), async move {
            let context = HttpRequestContext {
                client: &client,
                hop_client: &hop_client,
                cache: cache.as_ref(),
                fallback_query_client: self.fallback_query_client.as_deref(),
                credentials: &credentials,
                redirects: redirects.as_ref(),
                origin_headers: &self.origin_headers,
                sends_default_headers,
                sends_crossing_default_headers,
                // Stat's ranged GET refuses a 200 before reading its body; the setting covers reads only.
                full_body_range_fallback: false,
            };
            let head = request(
                &context,
                "HEAD",
                &physical,
                RequestHeaders {
                    authorization: bearer.clone(),
                    ..RequestHeaders::default()
                },
                RequestClass::Metadata,
                None,
            )
            .await;
            let (response, total) = match head {
                Ok(response) => {
                    let total = parse_content_range_total(response.headers.get("content-range"));
                    (response, total)
                }
                Err(err) if allow_fallback && head_refused(&err) => {
                    // Restart at the request URL so every redirect hop receives GET.
                    // The ranged GET's response or error determines the stat result.
                    let resp = request(
                        &context,
                        "GET",
                        &physical,
                        RequestHeaders {
                            range: Some(ByteRange {
                                start: 0,
                                end_inclusive: Some(0),
                            }),
                            authorization: bearer,
                            ..RequestHeaders::default()
                        },
                        RequestClass::Metadata,
                        Some(2),
                    )
                    .await?;
                    if resp.status == 200 {
                        return Err(Error::new(
                            ErrorCode::Unsupported,
                            "HTTP origin ignored Range during stat fallback (returned 200 OK)",
                        ));
                    }
                    let total = resp
                        .headers
                        .get("content-range")
                        .and_then(|value| parallel::parse_content_range(value))
                        .and_then(|range| range.total);
                    if resp.status == 206 && total.is_none() {
                        return Err(Error::new(
                            ErrorCode::Internal,
                            "HTTP stat fallback requires a Content-Range with a known total",
                        ));
                    }
                    (resp, total)
                }
                Err(err) => return Err(err),
            };
            let identity = identity_from_headers(&response.headers, None, total);
            let checksums = checksums_from_headers(response.status, &response.headers);
            Ok(ObjectInfo {
                etag_strength: identity.etag_strength,
                address: target.resolved_address,
                kind: ObjectKind::File,
                etag: identity.etag,
                version: None,
                size: identity.size,
                mtime: identity.mtime,
                checksums,
                effective_permissions: None,
                system_metadata: Some(headers_to_metadata(response.headers)),
                user_metadata: Some(UserMetadata::new()),
                modified_by: None,
                versioned_address: None,
            })
        })
        .await
    }

    #[cfg(test)]
    async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        self.read_with_bearer(target, opts, None, cancel).await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(plugin = "http", op = "read"))]
    async fn read_with_bearer(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        bearer: Option<SecretBytes>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let (client, hop_client, cache) = self.clients_for(bearer.as_ref());
        let physical = self.physical_url(&target.resolved_address)?;
        validate_credentialed_origin(&physical, bearer.as_ref())?;
        let context = OwnedHttpRequestContext {
            client,
            hop_client,
            cache,
            fallback_query_client: self.fallback_query_client.clone(),
            credentials: self.credentials.read().clone(),
            redirects: self.redirects.clone(),
            origin_headers: self.origin_headers.clone(),
            sends_default_headers: self.sends_default_headers,
            sends_crossing_default_headers: self.sends_crossing_default_headers,
            full_body_range_fallback: self.full_body_range_fallback,
        };
        let (info, stream) = race_cancel(
            cancel.as_ref(),
            request_streaming(
                context,
                physical,
                target.resolved_address,
                RequestHeaders {
                    range: opts.range,
                    authorization: bearer,
                    if_match: opts.if_match,
                    precondition: None,
                },
                &self.parallel,
                cancel.clone(),
            ),
        )
        .await?;
        Ok(ReadResult::Stream { stream, info })
    }

    // write / delete / list / create_directory / delete_directory:
    // HTTP supports none of these; the trait defaults to
    // `Unsupported` and the host's capability gating shortcuts the call
    // before it reaches us.
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    #[cfg(test)]
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct RequestHeaders {
    /// Compared after the response. A pin also requires a fresh response from the cache.
    if_match: Option<String>,
    range: Option<ByteRange>,
    precondition: Option<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>,
    authorization: Option<SecretBytes>,
}

/// The per-principal OAuth bearer as an `Authorization` header value, marked
/// sensitive so it is never HPACK-indexed and prints redacted.
fn bearer_header_value(token: &SecretBytes) -> Result<reqwest::header::HeaderValue> {
    let token = std::str::from_utf8(token.as_bytes()).map_err(|_| {
        Error::new(
            ErrorCode::CredentialUnavailable,
            "HTTP OAuth access token is not valid UTF-8",
        )
    })?;
    let mut value =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            Error::new(
                ErrorCode::CredentialUnavailable,
                "HTTP OAuth access token is not a valid Authorization header value",
            )
        })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Immutable transport and credential snapshot shared by one operation and
/// all redirect hops it issues.
struct HttpRequestContext<'a> {
    /// The direct client: it builds every request and carries every one the
    /// shared rule routes direct.
    client: &'a reqwest::Client,
    /// The client for a hop to another origin than the one the operation
    /// started on.
    hop_client: &'a HopClient,
    /// The content cache this operation may take; `None` sends everything
    /// direct.
    cache: Option<&'a CacheClient>,
    fallback_query_client: Option<&'a reqwest::Client>,
    credentials: &'a HttpCredentials,
    redirects: Option<&'a FollowScope>,
    /// The pinned headers a request to the origin it started on carries
    /// ([`split_default_headers`]).
    origin_headers: &'a reqwest::header::HeaderMap,
    sends_default_headers: bool,
    /// Whether a pinned header rides a hop to another origin as well: one
    /// of the names that cross origins is pinned.
    sends_crossing_default_headers: bool,
    full_body_range_fallback: bool,
}

/// A streaming read retains its connection snapshot for requests issued after
/// the initial response, including any retries of an individual part.
struct OwnedHttpRequestContext {
    client: Arc<reqwest::Client>,
    hop_client: Arc<HopClient>,
    cache: Option<CacheClient>,
    fallback_query_client: Option<Arc<reqwest::Client>>,
    credentials: Arc<HttpCredentials>,
    redirects: Option<FollowScope>,
    origin_headers: reqwest::header::HeaderMap,
    sends_default_headers: bool,
    sends_crossing_default_headers: bool,
    full_body_range_fallback: bool,
}

impl OwnedHttpRequestContext {
    fn borrow(&self) -> HttpRequestContext<'_> {
        HttpRequestContext {
            client: &self.client,
            hop_client: &self.hop_client,
            cache: self.cache.as_ref(),
            fallback_query_client: self.fallback_query_client.as_deref(),
            credentials: &self.credentials,
            redirects: self.redirects.as_ref(),
            origin_headers: &self.origin_headers,
            sends_default_headers: self.sends_default_headers,
            sends_crossing_default_headers: self.sends_crossing_default_headers,
            full_body_range_fallback: self.full_body_range_fallback,
        }
    }
}

/// The direct client for a hop that left the origin its operation started
/// on, built on the first such hop.
///
/// A connection's other direct clients resolve `root_url`'s host wherever it
/// points, because the operator chose that origin. The exemption is for that
/// origin alone, and a resolver is asked for a name without the scheme or
/// port: a redirect to the same host on another port is a server's choice
/// like any other. So a request to the root's origin and a hop anywhere else
/// never share a client, and this one resolves every name, the root's host
/// included, with no exemption.
struct HopClient {
    built: tokio::sync::OnceCell<reqwest::Client>,
    build: Box<dyn Fn() -> Result<reqwest::Client> + Send + Sync>,
}

impl HopClient {
    /// A client like [`build_client`]'s, built when a hop first needs it.
    fn new(
        bypass_proxy: bool,
        default_headers: reqwest::header::HeaderMap,
        product_token: Option<String>,
        resolver: Arc<fallback::MetadataRefusingResolver>,
    ) -> Self {
        Self {
            built: tokio::sync::OnceCell::new(),
            build: Box::new(move || {
                build_client(
                    bypass_proxy,
                    default_headers.clone(),
                    product_token.as_deref(),
                    &resolver,
                )
            }),
        }
    }

    /// `client` as the hop client, for one that already resolves with no
    /// exemption, or whose operation follows no hop off its origin.
    fn ready(client: reqwest::Client) -> Self {
        Self {
            built: tokio::sync::OnceCell::new(),
            build: Box::new(move || Ok(client.clone())),
        }
    }

    /// The client, built by the first hop to ask. Operations that reach
    /// their first hop together wait for that one build rather than each
    /// loading the trust store for a client all but one would discard.
    async fn get(&self) -> Result<&reqwest::Client> {
        self.built
            .get_or_try_init(|| async { (self.build)() })
            .await
    }
}

/// A direct client: no content cache, HTTP/1.1 only. Names resolve through
/// `resolver`, which refuses one that resolves to an instance-metadata
/// address.
fn build_client(
    bypass_proxy: bool,
    default_headers: reqwest::header::HeaderMap,
    product_token: Option<&str>,
    resolver: &Arc<fallback::MetadataRefusingResolver>,
) -> Result<reqwest::Client> {
    build_client_with_idle(
        bypass_proxy,
        default_headers,
        product_token,
        resolver,
        BODY_IDLE_TIMEOUT,
    )
}

/// [`build_client`] with the idle budget given explicitly, so a test can use
/// one short enough to observe.
fn build_client_with_idle(
    bypass_proxy: bool,
    default_headers: reqwest::header::HeaderMap,
    product_token: Option<&str>,
    resolver: &Arc<fallback::MetadataRefusingResolver>,
    idle: Duration,
) -> Result<reqwest::Client> {
    let builder =
        client_builder(default_headers, product_token, idle)?.dns_resolver(Arc::clone(resolver));
    let builder = if bypass_proxy {
        // The guarantee behind the cleartext exemption is that the request
        // never leaves the loopback interface, and no forward proxy on
        // another host can serve it there. So the bypass wins over every
        // proxy source alike: reqwest's ambient `HTTP_PROXY` discovery and an
        // explicit content cache. `instantiate` drops the cache from a
        // bypassed connection, so transmit policy and transport agree.
        builder.no_proxy().http1_only()
    } else {
        builder.http1_only()
    };
    builder
        .build()
        .map_err(|err| Error::new(ErrorCode::Internal, format!("HTTP client init: {err}")))
}

/// The content-cache client. An explicit content-cache proxy is the complete
/// routing policy for this client; adding one disables reqwest's ambient
/// proxy discovery.
fn build_cache_client(
    default_headers: reqwest::header::HeaderMap,
    product_token: Option<&str>,
    cache: &ContentCache,
) -> Result<CacheClient> {
    CacheClient::new(
        client_builder(default_headers, product_token, BODY_IDLE_TIMEOUT)?,
        cache,
    )
}

/// The settings every client this connection builds shares.
///
/// `idle` is a read timeout, not a total one: it bounds the wait for
/// response headers as a total deadline would, then restarts on every body
/// chunk, so a body of any size succeeds while bytes keep arriving. The
/// redirect chain's header budget is [`REQUEST_TIMEOUT`], enforced by
/// [`send_following_redirects_with_timeout`].
fn client_builder(
    default_headers: reqwest::header::HeaderMap,
    product_token: Option<&str>,
    idle: Duration,
) -> Result<reqwest::ClientBuilder> {
    let mut builder = ovstorage_http::client_builder()
        .read_timeout(idle)
        // No `Referer` on a redirect hop. The transport's default sends the
        // previous URL, and it strips only userinfo and the fragment — so a
        // query would travel to the next host in a header no redirect policy
        // short of `none` inspects. The query on a projected request is the
        // CALLER's: a presigned URL pasted in as a dispatch address carries its
        // signature there, and disclosing it to a redirect target cannot be
        // undone. This is the protection for a secret carried in the URL; the
        // redirect loop's origin rule is the one for a secret carried in a
        // header or added to the query, and neither substitutes for the other.
        .referer(false)
        // The plugin follows explicitly so it decides, hop by hop, which
        // request carries the held query, the credential headers and the
        // pinned headers: only one to the origin the request started on.
        .redirect(reqwest::redirect::Policy::none());
    let default_headers = lead_user_agent(default_headers, product_token)?;
    if !default_headers.is_empty() {
        builder = builder.default_headers(default_headers);
    }
    Ok(builder)
}

/// Lead the pinned `User-Agent` with the stack's product token, the rule every
/// other product-identity transport follows: a configured agent is kept after
/// the token unless it already leads with it, and an absent one becomes the
/// token alone.
fn lead_user_agent(
    mut headers: reqwest::header::HeaderMap,
    product_token: Option<&str>,
) -> Result<reqwest::header::HeaderMap> {
    let Some(token) = product_token else {
        return Ok(headers);
    };
    let agent = match headers
        .get(reqwest::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
    {
        Some(configured) if configured.split_whitespace().next() == Some(token) => {
            return Ok(headers);
        }
        Some(configured) => format!("{token} {configured}"),
        None => token.to_string(),
    };
    let value = reqwest::header::HeaderValue::from_str(&agent).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            "HTTP User-Agent is not a valid header value",
        )
    })?;
    headers.insert(reqwest::header::USER_AGENT, value);
    Ok(headers)
}

fn default_client() -> reqwest::Client {
    ovstorage_http::client_builder()
        .http1_only()
        .read_timeout(Duration::from_secs(10))
        .referer(false)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(fallback::MetadataRefusingResolver::system()))
        .build()
        .expect("reqwest client init")
}

fn default_credentialed_client() -> reqwest::Client {
    ovstorage_http::client_builder()
        .http1_only()
        .read_timeout(Duration::from_secs(10))
        // Bearers permitted for literal loopback HTTP must connect directly;
        // a process-wide HTTP proxy would otherwise receive them in cleartext.
        .no_proxy()
        .referer(false)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(fallback::MetadataRefusingResolver::system()))
        .build()
        .expect("credentialed reqwest client init")
}

/// OAuth bearer requests require TLS. Literal IPv4 loopback HTTP is retained
/// solely for local development and hermetic integration tests; hostnames and
/// every non-loopback cleartext origin fail before a header is constructed.
fn validate_credentialed_origin(address: &Url, bearer: Option<&SecretBytes>) -> Result<()> {
    if bearer.is_none() || address.scheme() == "https" {
        return Ok(());
    }
    let loopback_http = address.scheme() == "http" && address.host_str() == Some("127.0.0.1");
    if loopback_http {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::PermissionDenied,
        "HTTP OAuth bearer credentials require HTTPS or a literal IPv4 loopback origin",
    ))
}

use ovstorage_plugin::content_cache::reqwest::{MAX_REDIRECT_HOPS, redirect_location};
use ovstorage_plugin::redirect_chain::same_origin;

/// Total wall-clock budget for request headers across the whole redirect
/// chain. A per-client timeout alone restarts at every explicit `send()`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle budget of one request on the connection's clients: the wait from
/// sending it to its response headers, then the longest gap between two body
/// chunks. It is not a deadline on the whole body.
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Deadline for the connect-time credential probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Which targets a redirect may reach.
#[derive(Clone, Debug)]
enum FollowScope {
    /// Every hop is followed, whatever origin it names. The default.
    AnyOrigin,
    SameOrigin,
    AllowList(Vec<String>),
}

/// Whether one redirect hop may be followed.
///
/// `previous` is the chain so far, oldest first; its **last** element is the
/// URL the 3xx came from, which is what `same_origin` compares a hop against.
///
/// The HTTP client is built with `redirect::Policy::none()`;
/// [`send_following_redirects`] builds every hop itself and consults this
/// function for each one. It is split out so it can be tested directly.
///
/// The answer is about where a request may go, never about what it carries.
/// What a followed hop carries is decided by its origin alone, in
/// [`send_following_redirects`]: the connection's credential fields, its
/// `signed_query`, `root_url` userinfo, a per-principal OAuth bearer and the
/// pinned `default_headers` outside the cross-origin list reach only the
/// origin the request started on, under every scope. So no scope can send a
/// credential to another host or over another scheme, and none needs a
/// cleartext rule of its own.
///
/// `restrict_to_origin` is set by the credential probe, whose verdict is
/// about the configured root: a chain that left the root's origin would be
/// answered without the credential and establish nothing about it.
fn redirect_is_allowed(
    previous: &[Url],
    next: &Url,
    scope: &FollowScope,
    restrict_to_origin: bool,
) -> bool {
    let Some(last) = previous.last() else {
        return false;
    };
    if previous.len() > MAX_REDIRECT_HOPS {
        return false;
    }
    if restrict_to_origin && !same_origin(last, next) {
        return false;
    }
    scope_allows(scope, last, next)
}

/// Whether the configured follow scope admits the hop `last` -> `next`.
fn scope_allows(scope: &FollowScope, last: &Url, next: &Url) -> bool {
    match scope {
        FollowScope::AnyOrigin => true,
        FollowScope::SameOrigin => same_origin(last, next),
        FollowScope::AllowList(hosts) => match next.host_str() {
            Some(host) => {
                let host = host.to_ascii_lowercase();
                hosts.iter().any(|allowed| allowed == &host)
            }
            None => false,
        },
    }
}

/// The `redirect_policy` spelling of a follow scope.
fn redirect_policy_name(scope: Option<&FollowScope>) -> &'static str {
    match scope {
        None => "none",
        Some(FollowScope::AnyOrigin) => "any_origin",
        Some(FollowScope::SameOrigin) => "same_origin",
        Some(FollowScope::AllowList(_)) => "allow_list",
    }
}

/// Marks a 3xx [`send_following_redirects`] handed back because the
/// connection's `redirect_policy` does not admit the destination. Attached to
/// the returned response's extensions so the data path can report the refusal
/// rather than an unexplained 3xx status. It carries the `redirect_policy`
/// spelling in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RedirectRefusal(&'static str);

/// The error for a 3xx the plugin declined to follow. It names the status and
/// the policy, and never the `Location`, which may carry a signed URL, a
/// query credential or userinfo.
fn redirect_refused_error(status: u16, refusal: RedirectRefusal) -> Error {
    let RedirectRefusal(policy) = refusal;
    Error::new(
        ErrorCode::Unsupported,
        format!("HTTP {status} redirect refused by the connection's redirect_policy '{policy}'"),
    )
    .with_next_action(
        "to follow it, set redirect_policy to 'any_origin' (the default), or to \
         'allow_list' with the destination host in redirect_allow_hosts; a redirect \
         to another origin never carries this connection's credentials",
    )
}

/// Map a non-2xx data-path response to an `Error`: a redirect the policy
/// declined reports that refusal, anything else goes through [`map_status`].
fn map_response_status(
    response: &reqwest::Response,
    headers: Option<&HashMap<String, String>>,
) -> Error {
    let status = response.status().as_u16();
    match response.extensions().get::<RedirectRefusal>() {
        Some(refusal) => redirect_refused_error(status, *refusal),
        None => map_status(status, headers),
    }
}

/// The configured follow set, or `None` for `redirect_policy = "none"`.
fn redirect_scope(policy: &str, allow_hosts: Option<&str>) -> Result<Option<FollowScope>> {
    match policy {
        "none" => Ok(None),
        "any_origin" => Ok(Some(FollowScope::AnyOrigin)),
        "same_origin" => Ok(Some(FollowScope::SameOrigin)),
        "allow_list" => Ok(Some(FollowScope::AllowList(
            allow_hosts
                .unwrap_or("")
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        ))),
        other => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "unknown HTTP redirect_policy '{other}' (expected 'any_origin', 'same_origin', 'allow_list', 'none')"
            ),
        )),
    }
}

/// Split the pinned `default_headers` into the ones every hop carries and
/// the ones only `root_url`'s origin receives.
///
/// The first map holds the names on the cross-origin list
/// (`redirect_chain::CROSS_ORIGIN_HEADERS`). It becomes the clients' default
/// headers, so those names ride every request. The second map holds
/// everything else: an operator can pin an `X-Api-Key` or a tenant selector
/// here, so an unlisted name is treated as a credential, and the redirect
/// loop attaches it only to a request for the origin it started on.
fn split_default_headers(
    default_headers: reqwest::header::HeaderMap,
) -> (reqwest::header::HeaderMap, reqwest::header::HeaderMap) {
    let mut crossing = default_headers.clone();
    ovstorage_plugin::redirect_chain::retain_cross_origin_headers(&mut crossing);
    let mut origin_bound = default_headers;
    for name in crossing.keys() {
        origin_bound.remove(name);
    }
    (crossing, origin_bound)
}

/// Refuse operator-supplied names the content cache would drop from proxied
/// requests. nginx's default `ignore_invalid_headers on` silently discards a
/// name carrying any byte outside `[A-Za-z0-9_-]`, and the reference cache
/// keeps `_` through `underscores_in_headers on`, so `_` is admitted while
/// `.` and every other non-alphanumeric byte stay refused (the rule itself is
/// `header_name_survives_proxy`). Losing a tenant selector or API-key header
/// at the cache boundary can change both authorization and the cache key seen
/// by the origin, so the refusal happens here, before any I/O.
fn validate_content_cache_header_names(
    cache: Option<&ContentCache>,
    default_headers: &reqwest::header::HeaderMap,
    credentials: &HttpCredentials,
) -> Result<()> {
    if cache.is_none() {
        return Ok(());
    }
    for name in default_headers.keys().map(|name| name.as_str()) {
        validate_content_cache_header_name("default_headers", name)?;
    }
    validate_content_cache_credential_header_names(cache, credentials)
}

fn validate_content_cache_credential_header_names(
    cache: Option<&ContentCache>,
    credentials: &HttpCredentials,
) -> Result<()> {
    if cache.is_none() {
        return Ok(());
    }
    for name in credentials.secret_header_names() {
        validate_content_cache_header_name("secret_headers", name)?;
    }
    Ok(())
}

fn validate_content_cache_header_name(field: &str, name: &str) -> Result<()> {
    if header_name_survives_proxy(name) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "{field} contains a header name that is not supported with a content cache; use only ASCII letters, digits, '-', and '_'"
        ),
    ))
}

fn parse_default_headers(raw: Option<&str>) -> Result<reqwest::header::HeaderMap> {
    let mut map = reqwest::header::HeaderMap::new();
    let Some(raw) = raw else {
        return Ok(map);
    };
    // Numbered over the entries an operator would count, not over comma
    // positions: the index is the *only* identifier a rejected entry gets, so
    // "entry #3" has to mean the third header they wrote, not the third slot
    // in a string that may hold empty ones.
    let mut index = 0;
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        index += 1;
        // Identify a rejected entry by position and length, never by its
        // text. An operator who spells the separator as `:` writes
        // `Authorization: Basic <base64>`, which misses the credential
        // banlist below; the shared redaction pass matches `Bearer` only, so
        // echoing any part of the entry would publish a Basic or opaque
        // credential verbatim to the caller. That applies to the *name* as
        // much as the whole entry, because splitting on the first `=` puts
        // everything before the Base64 padding into `name` — for
        // `Authorization: Basic dXNlcjpwYXM=` the "name" is the credential.
        let malformed = |detail: &str| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "malformed default_headers entry #{index} ({} bytes): {detail}",
                    entry.len()
                ),
            )
        };
        let (name, value) = entry
            .split_once('=')
            .ok_or_else(|| malformed("expected Name=Value"))?;
        let name = name.trim();
        let value = value.trim();
        // Compared without lowercasing a copy: when the split lands on Base64
        // padding this `name` *is* the credential, and `to_ascii_lowercase`
        // would put a second, never-wiped plaintext copy on the heap on the
        // way to rejecting it.
        let banned = ["authorization", "cookie", "proxy-authorization"]
            .into_iter()
            .find(|banned| name.eq_ignore_ascii_case(banned));
        if let Some(banned) = banned {
            // `banned` is the matched literal, so this names a constant
            // rather than echoing operator text.
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "default_headers must not include credential header '{banned}' (use credential providers instead)"
                ),
            ));
        }
        let header_name: reqwest::header::HeaderName = name
            .parse()
            .map_err(|_| malformed("the part before '=' is not a valid header name"))?;
        let mut header_value = reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| malformed("the part after '=' is not a valid header value"))?;
        // The redirect loop already treats a pinned header as a credential
        // unless its name is on the cross-origin list, because nothing stops
        // an operator putting an `X-Api-Key` here. Treat it the same way on
        // the wire and in `Debug`: sensitive values are never HPACK-indexed
        // and print redacted.
        header_value.set_sensitive(true);
        map.insert(header_name, header_value);
    }
    Ok(map)
}

/// Strip userinfo injected by a `Location`, and give a hop that lands on the
/// origin the request started on that request's own userinfo. A chain that
/// leaves the origin and returns is credentialed again; no other origin ever
/// receives it.
fn carry_userinfo(start: &Url, next: &mut Url) {
    let _ = next.set_username("");
    let _ = next.set_password(None);
    if url_carries_userinfo(start) && same_origin(start, next) {
        let _ = next.set_username(start.username());
        let _ = next.set_password(start.password());
    }
}

#[derive(Debug)]
struct FollowedResponse {
    response: reqwest::Response,
    /// The signed target before the cache transport rewrites its scheme.
    logical_url: Url,
    via_cache: bool,
}

#[derive(Clone, Copy)]
enum RedirectMode<'a> {
    Configured,
    SameOrigin,
    DirectPart(&'a PartLimiter),
}

/// Follow authorized hops under one deadline and report the logical final target.
async fn send_following_redirects(
    context: &HttpRequestContext<'_>,
    method: reqwest::Method,
    start: &Url,
    restrict_to_origin: bool,
    headers: &RequestHeaders,
    class: RequestClass,
) -> Result<FollowedResponse> {
    let mode = if restrict_to_origin {
        RedirectMode::SameOrigin
    } else {
        RedirectMode::Configured
    };
    let followed = send_following_redirects_with_timeout(
        context,
        method,
        start,
        mode,
        headers,
        class,
        REQUEST_TIMEOUT,
    )
    .await?;
    Ok(followed.expect("only direct part requests decline cache-routed hops"))
}

async fn send_following_redirects_with_timeout(
    context: &HttpRequestContext<'_>,
    method: reqwest::Method,
    start: &Url,
    mode: RedirectMode<'_>,
    headers: &RequestHeaders,
    class: RequestClass,
    timeout: Duration,
) -> Result<Option<FollowedResponse>> {
    let restrict_to_origin = matches!(mode, RedirectMode::SameOrigin);
    let timed_out = |_| {
        Error::new(
            ErrorCode::Transient,
            "HTTP request timed out while following redirects",
        )
    };
    let chain = async {
        let mut current = start.clone();
        let mut previous = Vec::with_capacity(MAX_REDIRECT_HOPS + 1);
        let mut remaining = timeout;
        loop {
            if !matches!(current.scheme(), "http" | "https") {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "HTTP backend supports http:// and https:// only",
                ));
            }
            // Everything the connection or the caller adds to authorize a
            // request belongs to the origin the request started on: the held
            // `signed_query`, the credential headers, `root_url` userinfo
            // (`carry_userinfo`), a per-principal bearer and the pinned
            // headers outside the cross-origin list. A hop to any other
            // origin (another scheme, host or port) is sent without them, and
            // a later hop back to the first origin carries them again. `Range`
            // and the clients' default headers ride every hop.
            let on_origin = same_origin(start, &current);
            // The client goes with the origin as the credentials do: the one
            // that resolves the root's host as the operator wrote it sends
            // only to that origin.
            // The fallback treats every query as a possible credential, including
            // a query supplied by Location. HTTPS keeps its TLS tunnel through
            // an ambient proxy; a cleartext HTTP proxy would receive the query.
            let fallback_query_client = context
                .fallback_query_client
                .filter(|_| current.query().is_some());
            let client = if let Some(direct) =
                fallback_query_client.filter(|_| current.scheme() == "http")
            {
                direct
            } else if on_origin {
                context.client
            } else {
                context.hop_client.get().await?
            };
            // The URL this hop requests: the held `signed_query` is added on
            // the starting origin only.
            let target = if on_origin {
                sign_url(context.credentials, &current)?
            } else {
                current.clone()
            };
            let mut request = if on_origin {
                let mut request = apply_credential_headers(
                    client.request(method.clone(), target.as_str()),
                    context.credentials,
                );
                if let Some(bearer) = headers.authorization.as_ref() {
                    validate_credentialed_origin(&current, Some(bearer))?;
                    request = request
                        .header(reqwest::header::AUTHORIZATION, bearer_header_value(bearer)?);
                }
                request
            } else {
                client.request(method.clone(), target.as_str())
            };
            if let Some(range) = headers.range.as_ref() {
                request =
                    request.header(reqwest::header::RANGE, redirect::format_range_header(range));
            }
            let mut request = request.build().map_err(map_reqwest_error)?;
            if let Some((name, value)) = &headers.precondition {
                request.headers_mut().insert(name, value.clone());
            }
            if on_origin {
                // As a client default would be: a header the request already
                // carries under the same name wins.
                for (name, value) in context.origin_headers {
                    if !request.headers().contains_key(name) {
                        request.headers_mut().insert(name.clone(), value.clone());
                    }
                }
            }
            // A declared bearer or Basic credential and `root_url` userinfo all
            // arrive as `Authorization`, which the shared rule recognises.
            // `secret_headers` and pinned `default_headers` travel under names
            // only this connection knows, so it says so. A cache keyed without
            // them would replay one tenant's payload to another, so such a
            // payload goes direct; metadata keeps the cache, marked no-store.
            //
            // The verdict follows what this hop actually carries. A hop to
            // another origin sheds the credentials and the origin-bound
            // pinned headers, but a pinned header under a name that crosses
            // origins (an `If-Match`, an `Accept`) is a client default and
            // rides it. The cache keys on `If-Match` and not on `Accept`, so
            // a payload fetched with either pinned must not be stored or
            // served across connections: such a hop goes direct as well.
            let header_credential = if on_origin {
                context.credentials.sends_secret_headers() || context.sends_default_headers
            } else {
                context.sends_crossing_default_headers
            };
            let cache = context.cache.filter(|_| {
                fallback_query_client.is_none()
                    && content_cache::route(&request, class, header_credential)
                        == Route::ContentCache
            });
            let permit = if let RedirectMode::DirectPart(limiter) = mode {
                if cache.is_some() {
                    return Ok(None);
                }
                Some(limiter.acquire_for(&target).await?)
            } else {
                None
            };
            if headers.if_match.is_some() && cache.is_some() {
                request.headers_mut().insert(
                    reqwest::header::CACHE_CONTROL,
                    reqwest::header::HeaderValue::from_static("no-cache, no-store"),
                );
            }
            let send = async {
                match cache {
                    Some(cache) => cache.send(request, class).await?,
                    None => client.execute(request).await,
                }
                .map_err(map_reqwest_error)
            };
            let mut response = if let Some(permit) = permit {
                // Queued parts spend their network timeout only while sending.
                let started = tokio::time::Instant::now();
                let mut response = tokio::time::timeout(remaining, send)
                    .await
                    .map_err(timed_out)??;
                remaining = remaining.saturating_sub(started.elapsed());
                // A followed redirect drops its slot before the next hop queues.
                // A final response owns the slot through the worker's body read.
                response.extensions_mut().insert(Arc::new(permit));
                response
            } else {
                send.await?
            };
            content_cache::observe_response(&response, cache, class, &method, &current);
            let finish = |response| {
                Some(FollowedResponse {
                    response,
                    logical_url: target,
                    via_cache: cache.is_some(),
                })
            };
            let Some(location) = redirect_location(&response) else {
                return Ok(finish(response));
            };
            // The destination is judged before the follow policy is consulted,
            // so the refusal holds under every `redirect_policy`, `none`
            // included. An instance-metadata endpoint is the one destination
            // whose payoff is the process's own cloud credentials rather than
            // data, and no operator setting makes that fetch acceptable. That
            // is also why this is a typed error rather than a clause in
            // `redirect_is_allowed`: that function answers a bare bool and its
            // caller hands the 3xx back, so a refusal there would be
            // indistinguishable from a hop the policy merely declined.
            // `strip_held_query` and `carry_userinfo` touch only the query and
            // userinfo, so the verdict on the raw join is the verdict on `next`.
            let resolved = current.join(location);
            if let Ok(destination) = &resolved {
                ovstorage_plugin::instance_metadata::refuse_instance_metadata(destination)?;
            }
            let Some(scope) = context.redirects else {
                // `none` follows nothing.
                response
                    .extensions_mut()
                    .insert(RedirectRefusal(redirect_policy_name(None)));
                return Ok(finish(response));
            };
            let mut next = resolved.map_err(|_| {
                Error::new(
                    ErrorCode::Unsupported,
                    "HTTP redirect Location is not a URL this plugin can resolve",
                )
            })?;
            // A `Location` on the starting origin that echoes the held query
            // back would carry it twice once `sign_url` adds it above, so it
            // is removed here. A `Location` on any other origin is the URL
            // the server named and goes out as written: the plugin never
            // added the held query there, so a query that happens to end
            // with the same grant is the server's, not a copy to take back.
            if same_origin(start, &next) {
                next = strip_held_query(context.credentials, &next);
            }
            carry_userinfo(start, &mut next);

            previous.push(current.clone());
            if !redirect_is_allowed(&previous, &next, scope, restrict_to_origin) {
                // A chain past the hop limit is not a policy verdict; leave it
                // to the plain status mapping.
                if previous.len() <= MAX_REDIRECT_HOPS {
                    response
                        .extensions_mut()
                        .insert(RedirectRefusal(redirect_policy_name(Some(scope))));
                }
                return Ok(finish(response));
            }
            if previous.len() > MAX_REDIRECT_HOPS {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    format!("HTTP request exceeded {MAX_REDIRECT_HOPS} redirects"),
                ));
            }
            current = next;
        }
    };

    match mode {
        RedirectMode::DirectPart(_) => chain.await,
        _ => tokio::time::timeout(timeout, chain)
            .await
            .map_err(timed_out)?,
    }
}

fn response_headers(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    let mut hmap = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        if name == reqwest::header::DATE || name == reqwest::header::LAST_MODIFIED {
            continue;
        }
        // An opaque ETag can contain UTF-8 outside HeaderValue::to_str's ASCII range.
        let text = if name == reqwest::header::ETAG {
            std::str::from_utf8(value.as_bytes()).ok()
        } else {
            value.to_str().ok()
        };
        if let Some(text) = text {
            hmap.insert(name.as_str().to_ascii_lowercase(), text.to_string());
        }
    }
    for name in [reqwest::header::DATE, reqwest::header::LAST_MODIFIED] {
        if let Some(date) = parallel::response_http_date(headers, name.as_str()) {
            hmap.insert(name.as_str().into(), date.into());
        }
    }
    hmap
}

struct HttpPartSender {
    context: Arc<OwnedHttpRequestContext>,
    limiter: PartLimiter,
    physical: Url,
    // ETags are scoped to a resource. A redirect can land elsewhere on replay.
    expected_url: Url,
    headers: RequestHeaders,
    guard: PartGuard,
    total: u64,
}

impl PartSender for HttpPartSender {
    fn manages_origin_permits(&self) -> bool {
        true
    }

    fn send_part(
        &self,
        range: ByteRange,
        is_probe: bool,
    ) -> futures::future::BoxFuture<'static, Result<PartAnswer>> {
        let context = self.context.clone();
        let limiter = self.limiter.clone();
        let physical = self.physical.clone();
        let expected_url = self.expected_url.clone();
        let headers = RequestHeaders {
            range: Some(range.clone()),
            precondition: self.guard.precondition.clone(),
            ..self.headers.clone()
        };
        let guard = self.guard.clone();
        let total = self.total;
        Box::pin(async move {
            let Some(followed) = send_following_redirects_with_timeout(
                &context.borrow(),
                reqwest::Method::GET,
                &physical,
                RedirectMode::DirectPart(&limiter),
                &headers,
                RequestClass::Data,
                REQUEST_TIMEOUT,
            )
            .await?
            else {
                return Ok(PartAnswer::Declined);
            };
            let response = followed.response;
            match response.status() {
                reqwest::StatusCode::PRECONDITION_FAILED => {
                    return Err(Error::new(
                        ErrorCode::ObjectModified,
                        "HTTP part precondition failed (HTTP 412)",
                    ));
                }
                status if !PartAnswer::handles_status(status, is_probe) => {
                    return Ok(PartAnswer::HttpError(
                        map_response_status(&response, Some(&response_headers(response.headers()))),
                        parallel::retry_after(response.headers()),
                    ));
                }
                _ => {}
            }
            if !same_http_resource(&expected_url, &followed.logical_url) {
                return Ok(PartAnswer::Declined);
            }
            PartAnswer::from_response(response, &range, total, &guard, is_probe)
        })
    }
}

fn response_content_range(response: &reqwest::Response) -> Option<parallel::ContentRange> {
    let value = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)?
        .to_str()
        .ok()?;
    parallel::parse_content_range(value)
}

/// Only split when the initial response can supply the exact requested span on its own.
fn split_span(
    response: &reqwest::Response,
    requested: Option<&ByteRange>,
    config: ParallelReadConfig,
) -> Option<(ByteRange, u64)> {
    let total = match (response.status(), requested) {
        (reqwest::StatusCode::OK, None) => response.content_length()?,
        (reqwest::StatusCode::PARTIAL_CONTENT, Some(_)) => {
            response_content_range(response)?.total?
        }
        _ => return None,
    };
    let last = total.checked_sub(1)?;
    let start = requested.map_or(0, |range| range.start);
    let end = requested
        .and_then(|range| range.end_inclusive)
        .unwrap_or(last)
        .min(last);
    if !parallel::should_split(config, end.checked_sub(start)? + 1) {
        return None;
    }
    let span = ByteRange {
        start,
        end_inclusive: Some(end),
    };
    if requested.is_some() {
        parallel::validate_part_206(response, &span, total).ok()?;
    }
    Some((span, total))
}

async fn request_streaming(
    context: OwnedHttpRequestContext,
    physical: Url,
    dispatch_address: Url,
    headers: RequestHeaders,
    limiter: &PartLimiter,
    cancel: Option<CancellationToken>,
) -> Result<(ObjectInfo, ovstorage_plugin::ReadStream)> {
    use futures::StreamExt;
    let FollowedResponse {
        response,
        logical_url,
        via_cache,
    } = send_following_redirects(
        &context.borrow(),
        reqwest::Method::GET,
        &physical,
        false,
        &headers,
        RequestClass::Data,
    )
    .await?;
    let status = response.status().as_u16();
    let hmap = response_headers(response.headers());
    if !(200..=299).contains(&status) {
        return Err(map_response_status(&response, Some(&hmap)));
    }
    let closed_range = headers.range.clone().filter(|r| r.end_inclusive.is_some());
    let full_body_window = full_body_window(&context.borrow(), headers.range.clone(), status)?;
    if full_body_window.is_none()
        && let Some(range) = &closed_range
    {
        redirect::validate_range(range)?;
        check_closed_range_content_range(range, &hmap)?;
    }
    let advertised_size = hmap
        .get("content-length")
        .and_then(|value| value.parse::<u64>().ok());
    let total = parse_content_range_total(hmap.get("content-range"));
    if let Some(pin) = headers.if_match.as_deref() {
        for etag in response.headers().get_all(reqwest::header::ETAG) {
            check_etag(pin, etag.as_bytes())?;
        }
    }
    let identity = identity_from_headers(&hmap, advertised_size, total);
    let checksums = checksums_from_headers(status, &hmap);
    let info = ObjectInfo {
        etag_strength: identity.etag_strength,
        address: dispatch_address,
        kind: ObjectKind::File,
        etag: identity.etag,
        version: None,
        size: identity.size,
        mtime: identity.mtime,
        checksums,
        effective_permissions: None,
        system_metadata: Some(headers_to_metadata(hmap)),
        user_metadata: Some(UserMetadata::new()),
        modified_by: None,
        versioned_address: None,
    };
    let body = |response: reqwest::Response| {
        response
            .bytes_stream()
            .map(|item| item.map_err(map_reqwest_error))
    };
    if !via_cache
        && full_body_window.is_none()
        && let Some((span, total)) = split_span(&response, headers.range.as_ref(), limiter.config())
        && let Some(guard) = PartGuard::for_direct_parts(response.headers())
    {
        // Direct HTTP connections use a fixed per-part budget.
        const MAX_PART_RESUMES: u32 = 5;
        let parts = parallel::parallel_read_stream(ParallelRead {
            origin: logical_url.clone(),
            first: Box::pin(body(response)),
            span,
            sender: Arc::new(HttpPartSender {
                context: Arc::new(context),
                limiter: limiter.clone(),
                physical,
                expected_url: logical_url,
                headers,
                guard,
                total,
            }),
            limiter: limiter.clone(),
            max_part_resumes: MAX_PART_RESUMES,
        });
        // The part stream already enforces the exact span. Verify after assembly
        // so a closed range covering the whole object also observes the EOF check.
        let parts = match info.checksums.get(&ChecksumAlgorithm::md5()) {
            Some(expected) => verified_stream(
                parts,
                StreamingVerifier::Md5 {
                    hasher: Default::default(),
                    expected: expected.to_vec(),
                },
            ),
            None => parts,
        };
        return Ok((info, parallel::cancellable_read_stream(parts, cancel)));
    }
    let stream: ReadStream = Box::pin(CancelableStream::new(body(response), cancel));
    let stream = match full_body_window {
        Some(range) => redirect::range_filter_stream(stream, range),
        None => match closed_range {
            Some(range) => redirect::range_filter_stream(
                stream,
                ByteRange {
                    start: 0,
                    end_inclusive: Some(range.end_inclusive.unwrap() - range.start),
                },
            ),
            None => stream,
        },
    };
    Ok((info, stream))
}

fn check_closed_range_content_range(
    range: &ByteRange,
    headers: &HashMap<String, String>,
) -> Result<()> {
    let parsed = headers
        .get("content-range")
        .and_then(|value| redirect::parse_content_range(value))
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "HTTP closed-range response has a missing or malformed Content-Range; \
                 cannot verify byte alignment",
            )
        })?;
    let requested_end = range.end_inclusive.unwrap();
    let expected_end = match parsed.total {
        Some(total) => {
            let last_byte = total.checked_sub(1).ok_or_else(|| {
                Error::new(ErrorCode::Internal, "HTTP Content-Range has a zero total")
            })?;
            requested_end.min(last_byte)
        }
        None => requested_end,
    };
    if parsed.start != range.start || parsed.end != expected_end {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "HTTP Content-Range served bytes {}-{} for requested bytes {}-{}",
                parsed.start, parsed.end, range.start, requested_end,
            ),
        ));
    }
    Ok(())
}

/// The window to slice from a full-body 200 that answered a ranged request,
/// or `None` when the response needs no slicing.
fn full_body_window(
    context: &HttpRequestContext<'_>,
    range: Option<ByteRange>,
    status: u16,
) -> Result<Option<ByteRange>> {
    let range = match range {
        Some(range) if status == 200 => range,
        _ => return Ok(None),
    };
    if !context.full_body_range_fallback {
        // Reject before buffering: open-ended `bytes=N-` has no cap, so draining first risks a multi-GB OOM.
        return Err(Error::new(
            ErrorCode::Unsupported,
            "HTTP origin ignored Range during ranged read (returned 200 OK)",
        ));
    }
    redirect::validate_range(&range)?;
    Ok(Some(range))
}

async fn request(
    context: &HttpRequestContext<'_>,
    method: &str,
    address: &Url,
    headers: RequestHeaders,
    class: RequestClass,
    byte_budget: Option<u64>,
) -> Result<HttpResponse> {
    use futures::StreamExt;
    let method_obj = match method {
        "GET" => reqwest::Method::GET,
        "HEAD" => reqwest::Method::HEAD,
        other => {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!("HTTP method {other} not supported"),
            ));
        }
    };
    let response = send_following_redirects(context, method_obj, address, false, &headers, class)
        .await?
        .response;
    let status = response.status().as_u16();
    let hmap = response_headers(response.headers());
    if !(200..=299).contains(&status) {
        let error = map_response_status(&response, Some(&hmap));
        drop(response);
        return Err(error);
    }
    let full_body_window = full_body_window(context, headers.range, status)?;
    let cap = byte_budget.unwrap_or(u64::MAX);
    let mut drained = 0u64;
    #[cfg(test)]
    let mut body = Vec::new();
    let upstream: ovstorage_plugin::ReadStream = Box::pin(
        response
            .bytes_stream()
            .map(|item| item.map_err(map_reqwest_error)),
    );
    let mut stream = match full_body_window {
        Some(range) => redirect::range_filter_stream(upstream, range),
        None => upstream,
    };
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let remaining = cap.saturating_sub(drained);
        if remaining == 0 {
            break;
        }
        let take = (chunk.len() as u64).min(remaining) as usize;
        drained += take as u64;
        #[cfg(test)]
        body.extend_from_slice(&chunk[..take]);
        if (chunk.len() as u64) > remaining {
            break;
        }
    }
    Ok(HttpResponse {
        status,
        headers: hmap,
        #[cfg(test)]
        body,
    })
}

fn parse_content_range_total(header: Option<&String>) -> Option<u64> {
    parallel::parse_content_range(header?)?.total
}

/// True when the host is one the local machine serves itself, so a cleartext
/// request never leaves the loopback interface.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        // `Ipv6Addr::is_loopback` is false for `::ffff:127.0.0.1`, which is
        // the same interface written another way.
        Some(url::Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        // RFC 6761 reserves `localhost` as loopback. Match it exactly: by
        // suffix would admit `localhost.evil.test`, and the trailing-root-dot
        // spelling `localhost.` is resolver-dependent — glibc forwards it to
        // DNS rather than answering `127.0.0.1` — so treating it as loopback
        // would waive the cleartext guard for a name that leaves the machine.
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// What one probe established about the credential.
///
/// Spelled out as an enum with an exhaustive match, and with `Accepted`
/// requiring *positive* evidence rather than being the fallthrough. Three
/// successive rounds on this branch shipped a version where "anything that is
/// not a 401" became a claim of success, and each time a response class nobody
/// had considered — a redirect the policy stopped, a `404`, a `503` — turned
/// into `Authenticated` for a credential nothing had accepted. The default
/// arm now claims nothing, so a class nobody considered is merely unproven.
enum ProbeOutcome {
    /// The origin refused the credential.
    Refused,
    /// The origin served the request: a `2xx`. This is the only class that
    /// shows the credential being honoured rather than merely not producing a
    /// challenge.
    Accepted,
    /// The origin answered, but with something that establishes nothing about
    /// the credential: a redirect the policy would not follow, a `404` or
    /// `405` that may equally have been produced before any authentication, a
    /// `429`, a `5xx` — or a `403`.
    ///
    /// `403` deserves its own note, because treating it as acceptance is
    /// tempting and wrong. S3's driver spells out why: "the raw status alone
    /// cannot distinguish 'bad credentials' from 'valid credentials,
    /// restricted policy' — the modeled code can". S3 therefore discriminates
    /// on modeled error codes in the response body, and deliberately chose a
    /// verb that returns one. This probe is a `HEAD`, which carries no body,
    /// so it has no such discriminator and must not borrow the conclusion.
    ///
    /// The status is carried so the note can name it. It is directly
    /// observed and is not a secret, and `403`, `404`, `405`, `429` and
    /// `503` call for entirely different operator actions.
    Unproven(u16),
    /// A `2xx`, but from an address other than the one the probe asked about.
    ///
    /// Bouncing a credential the origin does not accept to a login page is
    /// the ordinary form-auth pattern, and that page answers `200` exactly as
    /// an honoured credential does. The hop is same-origin, so the redirect
    /// loop sends the credential on it too and nothing downstream distinguishes
    /// the two. Only the landing address does.
    Diverted,
    /// No HTTP response arrived at all.
    Unreachable(Error),
}

/// True when the probe's final address is the one it asked about.
///
/// Compared component-wise, not as strings, because reqwest strips userinfo
/// out of the request URL before sending (`extract_authority`), so a
/// `root_url` that authenticates *through* userinfo never string-matches its
/// own response.
///
/// The query is compared and `root_url` cannot carry one — `config_url`
/// refuses it — so that clause reads as "the landing URL carries no query
/// either". A redirect that appended one landed on a different resource, and
/// the probe's answer is about the address it asked about.
///
/// Only the trailing-slash normalization an origin performs on a directory is
/// allowed to differ — the `301 /files -> /files/` case the probe follows
/// deliberately, which lands on the same resource. One slash, not any number:
/// `/protected/` and `/protected///` are different paths to HTTP, and an
/// origin is free to answer them differently.
fn probe_landed_on_root(final_url: &Url, root_url: &Url) -> bool {
    /// `/files` and `/files/` are the same resource; `/files//` is not.
    fn without_one_trailing_slash(path: &str) -> &str {
        path.strip_suffix('/')
            .filter(|rest| !rest.is_empty())
            .unwrap_or(path)
    }
    final_url.scheme() == root_url.scheme()
        && final_url.host_str() == root_url.host_str()
        && final_url.port_or_known_default() == root_url.port_or_known_default()
        && final_url.query() == root_url.query()
        && without_one_trailing_slash(final_url.path())
            == without_one_trailing_slash(root_url.path())
}

/// One `HEAD` on `root_url`, so a connection reporting `Authenticated` has
/// actually had its credential honoured by the origin.
///
/// It cannot be better than a black-box check: an origin that ignores
/// `Authorization` entirely answers `2xx` to anything. What it does rule out
/// is the case that matters in practice — a credential the origin actively
/// refuses — without borrowing a conclusion from a status that does not
/// support one.
///
/// The probe follows a strict subset of the data path's redirects — the
/// configured policy intersected with same-origin — so it can neither
/// establish a credential through a hop an ordinary read would refuse, nor
/// base its verdict on an answer from another origin, which the credential
/// never reaches.
///
/// The outcome is *recorded*; it never decides whether the connection is
/// accepted. A `[[ovstorage.connections]]` entry is materialized during stack
/// construction, so failing the add here would let one expired token stop a
/// whole host from starting and take every unrelated backend with it.
async fn probe_credential(
    client: &reqwest::Client,
    root_url: &Url,
    credentials: &HttpCredentials,
    origin_headers: &reqwest::header::HeaderMap,
    redirects: Option<&FollowScope>,
    cancel: Option<CancellationToken>,
) -> Result<(ConnectionAuthState, Option<SystemTime>)> {
    // A deadline of its own, well under the data-path timeout: a connection is
    // materialized during stack construction and the loop over declared
    // connections is serial, so an origin that completes its handshake and
    // then stalls would otherwise hold up the whole host for the read timeout,
    // once per connection.
    let raced = tokio::time::timeout(
        PROBE_TIMEOUT,
        race_cancel(
            cancel.as_ref(),
            send_following_redirects(
                &HttpRequestContext {
                    client,
                    // The probe is restricted to the root's origin
                    // (`restrict_to_origin` below), so it sends no hop on
                    // this client.
                    hop_client: &HopClient::ready(client.clone()),
                    cache: None,
                    fallback_query_client: None,
                    credentials,
                    redirects,
                    origin_headers,
                    sends_default_headers: false,
                    sends_crossing_default_headers: false,
                    full_body_range_fallback: false,
                },
                reqwest::Method::HEAD,
                root_url,
                true,
                &RequestHeaders::default(),
                RequestClass::ControlPlane,
            ),
        ),
    )
    .await;

    let outcome = match raced {
        Err(_) => ProbeOutcome::Unreachable(Error::new(
            ErrorCode::Transient,
            "HTTP credential probe timed out",
        )),
        // The host cancelled: fail the whole `instantiate` rather than register
        // a connection nobody asked to keep.
        Ok(Err(cancelled)) if cancelled.code() == ErrorCode::Cancelled => return Err(cancelled),
        Ok(Err(error)) => ProbeOutcome::Unreachable(error),
        Ok(Ok(FollowedResponse { response, .. })) => match response.status().as_u16() {
            401 => ProbeOutcome::Refused,
            status if (200..=299).contains(&status) => {
                let landed = strip_held_query(credentials, response.url());
                if probe_landed_on_root(&landed, root_url) {
                    ProbeOutcome::Accepted
                } else {
                    ProbeOutcome::Diverted
                }
            }
            status => ProbeOutcome::Unproven(status),
        },
    };

    let now = SystemTime::now();
    Ok(match outcome {
        ProbeOutcome::Refused => (
            ConnectionAuthState::AuthFailed {
                error: map_status(401, None),
                attempts: 1,
            },
            Some(now),
        ),
        ProbeOutcome::Accepted => (
            ConnectionAuthState::Authenticated {
                last_authenticated_at: now,
                expires_at: None,
            },
            Some(now),
        ),
        ProbeOutcome::Unproven(status) => (
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::Unknown {
                    // Says only what was observed, and says all of it. The
                    // status is the operator's whole handle on what to do
                    // next — `405` means the origin refuses `HEAD`, `404`
                    // means the root has no index, `403` and `429` mean
                    // something else again. What it does not say is where
                    // the response came from or why the origin sent it;
                    // neither is something this check can see.
                    details: format!(
                        "root_url answered the credential probe with HTTP {status}, \
                         which neither accepts nor refuses the credential"
                    ),
                },
                last_attempt: Some(AuthAttempt {
                    at: now,
                    error: None,
                }),
            },
            // The origin did answer, so a probe genuinely landed.
            Some(now),
        ),
        ProbeOutcome::Diverted => (
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::Unknown {
                    // Name the shape, not the address: the redirect target is
                    // origin-controlled text and the probe does not publish
                    // it. An operator who sees this checks whether their root
                    // bounces to a sign-in page.
                    details:
                        "the credential probe was redirected away from root_url to an address \
                         that answered 2xx, which a sign-in page does exactly as an accepted \
                         credential does"
                            .to_string(),
                },
                last_attempt: Some(AuthAttempt {
                    at: now,
                    error: None,
                }),
            },
            Some(now),
        ),
        ProbeOutcome::Unreachable(error) => unreachable_state(Some(error)),
    })
}

/// Nothing was proven and nothing was refuted, so claim neither. `last_probed`
/// stays `None` — no probe reached an origin — while `last_attempt` records
/// that one was made, and why it did not land.
fn unreachable_state(error: Option<Error>) -> (ConnectionAuthState, Option<SystemTime>) {
    (
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            last_attempt: Some(AuthAttempt {
                at: SystemTime::now(),
                error,
            }),
        },
        None,
    )
}

/// True when the URL embeds userinfo, which reqwest turns into an
/// `Authorization: Basic` header on every request built from it.
///
/// The wholly-empty spelling needs no guard of its own: `Url` normalizes
/// `http://:@host/` to an empty username and a `None` password, so this
/// answers false, no `Authorization` is built, and the connection is
/// anonymous. Measured against `url` 2.5.8 — an empty password survives
/// parsing only when a username accompanies it, and `classify`'s
/// wholly-empty rejection covers the declared-field spelling.
fn url_carries_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// Refuse two writers for the singleton `Authorization` header.
///
/// `reqwest::RequestBuilder::new` lifts userinfo out of the URL into its own
/// `Authorization` header, and `header()` *appends*, so the request would
/// carry two `Authorization` headers with no rule for which the origin
/// honours. Refuse rather than silently pick one.
fn validate_credential_conflict(root_url: &Url, credentials: &HttpCredentials) -> Result<()> {
    if url_carries_userinfo(root_url) && credentials.writes_authorization() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "root_url userinfo and the credential bundle both write Authorization; \
             use exactly one Basic, Bearer, or secret-header Authorization source",
        ));
    }
    Ok(())
}

/// Guard the transport a credential will travel over.
///
/// Applied to any connection that authenticates, whether through the declared
/// fields or through userinfo the HTTP client lifts out of `root_url` — a
/// guard that saw only the declared fields would leave the older channel
/// sending Basic credentials in clear.
fn validate_credential_transport(root_url: &Url) -> Result<()> {
    if root_url.scheme() == "http" && !is_loopback_host(root_url) {
        // Name the host, never the URL. The host is the part of this
        // diagnostic that helps, and interpolating a `root_url` that carries
        // userinfo — one of the channels this guard fires for —
        // would print the password into a startup error and the log.
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "HTTP credentials require an https:// origin (host '{}' would receive the credential in cleartext); loopback origins are exempt. A configured http:// content-cache hop still carries credentials in cleartext; use an https:// cache URL when that hop is not trusted.",
                root_url.host_str().unwrap_or(""),
            ),
        ));
    }
    Ok(())
}

/// `root_url` is the physical origin every request is rewritten onto, so a
/// scheme the transport cannot serve makes the connection unusable. Rejecting
/// it at `instantiate` turns a per-read `Unsupported` into one config error.
/// `prefix` is deliberately not checked: it is caller-facing and documented as
/// free to use a different scheme.
fn validate_physical_scheme(root_url: &Url) -> Result<()> {
    if !matches!(root_url.scheme(), "http" | "https") {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "HTTP root_url scheme '{}' is not supported (expected http or https)",
                root_url.scheme()
            ),
        ));
    }
    Ok(())
}

/// Ends `inner` with `Cancelled` on the first poll after `cancel` fires, and
/// drops it then, which closes a stalled transfer even while the caller still
/// holds this stream.
struct CancelableStream<S> {
    inner: Option<S>,
    cancelled: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl<S> CancelableStream<S> {
    fn new(inner: S, cancel: Option<CancellationToken>) -> Self {
        let cancelled = cancel.map(|token| {
            Box::pin(token.cancelled_owned()) as Pin<Box<dyn Future<Output = ()> + Send>>
        });
        Self {
            inner: Some(inner),
            cancelled,
        }
    }
}

impl<S> futures::Stream for CancelableStream<S>
where
    S: futures::Stream<Item = Result<bytes::Bytes>> + Unpin,
{
    type Item = Result<bytes::Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.inner.is_none() {
            return Poll::Ready(None);
        }
        let cancelled_now = match self.cancelled.as_mut() {
            Some(fut) => fut.as_mut().poll(cx).is_ready(),
            None => false,
        };
        if cancelled_now {
            self.inner = None;
            return Poll::Ready(Some(Err(Error::new(
                ErrorCode::Cancelled,
                "cancelled by host",
            ))));
        }
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        match Pin::new(inner).poll_next(cx) {
            Poll::Ready(None) => {
                self.inner = None;
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

/// Resolve the connection's published `prefix` — the address space callers
/// dispatch on — taking an explicit one as written and otherwise deriving it
/// from `root_url` **with the userinfo stripped**.
///
/// **The userinfo is stripped because the prefix is what gets published.**
/// `root_url` keeps its userinfo and `reqwest` keeps lifting it into an
/// `Authorization` header, so the wire is unchanged; what stops is printing the
/// password into `BackendId`, `RootInfo` and every `ObjectInfo.address`. The
/// strip also makes `prefix != root_url`, which sends
/// [`HttpBackend::physical_url`] down its projection arm — and that arm
/// rebuilds the userinfo-bearing physical URL from `root_url`, so nothing
/// downstream loses it.
///
/// **An explicit prefix is taken as written** — except that userinfo in one is
/// refused outright rather than stripped, because silently altering the address
/// space an operator wrote out would route their callers somewhere they did not
/// ask for.
///
/// Neither operand can carry a query or a fragment: `config_url` refuses both
/// on both keys, which is why there is no query handling here at all. The
/// consequence worth naming is that an ordinary root — no userinfo, no query —
/// makes `prefix == root_url`, so `physical_url` takes its identity arm and the
/// address a caller dispatched is the address that goes on the wire.
///
/// A malformed explicit prefix is an error rather than a silent fall back to
/// the root, which is what the previous `unwrap_or_else` did: a typo published
/// the root under a name the operator never wrote.
fn default_prefix(config: &HashMap<String, ConfigValue>, root_url: &Url) -> Result<Url> {
    // Branch on the key's presence, not on whether parsing happened to succeed:
    // a malformed or wrongly-typed `prefix` is the operator's error to see.
    if config.contains_key("prefix") {
        let prefix = config_url(config, "prefix")?;
        if url_carries_userinfo(&prefix) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "HTTP route prefix must not embed userinfo",
            ));
        }
        return Ok(prefix);
    }
    let mut prefix = root_url.clone();
    let _ = prefix.set_username("");
    let _ = prefix.set_password(None);
    Ok(prefix)
}

/// A required URL-valued connection config entry — `root_url` and `prefix`,
/// the plugin's two configuration addresses.
///
/// **Both are refused for carrying a query or a fragment**, on the one rule
/// [`address::refused_config_component`] states for every config address in
/// the workspace: an address names a node, and neither component is part of
/// what names it. The check is on the raw string because that is the only view
/// in which the fragment still exists — `address::parse` strips one, so a
/// post-parse check here would be a guard that cannot execute.
///
/// This is the loader for BOTH keys and it does not read which one it was
/// given, deliberately. The rule has no per-key exception, and a loader that
/// branched on the key would be the place one grew.
///
/// A **request** address is a different question and keeps its query: that is
/// where a caller pins a version. The two paths share `address::parse` and
/// nothing else, which is why the refusal lives here rather than there.
fn config_url(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Url> {
    match config.get(key) {
        Some(ConfigValue::String(value)) => {
            address::ConfigAddress::parse(value).map(address::ConfigAddress::into_url)
        }
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("HTTP connection config '{key}' must be a URL string"),
        )),
        None => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("missing required HTTP connection config '{key}'"),
        )),
    }
}

fn config_string_opt(config: &HashMap<String, ConfigValue>, key: &str) -> Option<String> {
    match config.get(key) {
        Some(ConfigValue::String(value)) => Some(value.clone()),
        _ => None,
    }
}

fn config_string(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<String>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("HTTP connection config '{key}' must be a string"),
        )),
        None => Ok(None),
    }
}

const HTTP_FORBIDDEN: &str = "HTTP request forbidden (HTTP 403)";
const HTTP_METHOD_NOT_ALLOWED: &str = "HTTP method not allowed";

/// Map HTTP status to `Error`. 401 → `AuthRequired` (retryable after re-auth); 403 → `PermissionDenied` (final). 412 carries `Identity` context, with the response etag when available.
fn map_status(status: u16, headers: Option<&HashMap<String, String>>) -> Error {
    match status {
        401 => Error::new(
            ErrorCode::AuthRequired,
            "HTTP request requires authentication (HTTP 401)",
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("http_unauthorized".into()),
            expired_at: None,
        }),
        403 => Error::new(ErrorCode::PermissionDenied, HTTP_FORBIDDEN),
        404 => Error::new(ErrorCode::NotFound, "HTTP object not found"),
        405 => Error::new(ErrorCode::Unsupported, HTTP_METHOD_NOT_ALLOWED),
        408 => Error::new(ErrorCode::Transient, "HTTP request timed out"),
        412 => Error::new(ErrorCode::PreconditionFailed, "HTTP precondition failed").with_context(
            ErrorContext::Identity {
                new_etag: headers
                    .and_then(|headers| headers.get("etag"))
                    .map(|raw| normalize_wire_etag(raw).0),
            },
        ),
        416 => Error::new(
            ErrorCode::InvalidArgument,
            "HTTP range not satisfiable (HTTP 416)",
        ),
        429 => Error::new(
            ErrorCode::ResourceExhausted,
            "HTTP server reported rate limiting",
        ),
        500..=599 => Error::new(
            ErrorCode::Transient,
            format!("HTTP server returned transient status {status}"),
        ),
        status => Error::new(
            ErrorCode::Unsupported,
            format!("unsupported HTTP response status {status}"),
        ),
    }
}

/// Only a 403 or 405 from the origin refusing HEAD permits a ranged GET.
/// Other `PermissionDenied` or `Unsupported` errors apply to the whole request.
/// Stat propagates redirect-policy, instance-metadata, scheme and hop-limit errors unchanged.
fn head_refused(err: &Error) -> bool {
    matches!(
        (err.code(), err.message()),
        (ErrorCode::PermissionDenied, HTTP_FORBIDDEN)
            | (ErrorCode::Unsupported, HTTP_METHOD_NOT_ALLOWED)
    )
}

/// Per-HTTP-response identity fields read from response headers.
/// Flattened onto `ObjectInfo` at construction.
struct HttpIdentity {
    etag: Option<String>,
    etag_strength: EtagStrength,
    size: Option<u64>,
    mtime: Option<SystemTime>,
}

/// The checksums a plain-HTTP response advertises: `Content-MD5`, the one
/// content checksum generic HTTP defines, carrying the base64 of the raw
/// digest. Cloud-specific checksum headers belong to the redirect module's
/// per-provider parsing profiles, not here.
///
/// Surfacing it is what lets a validator-keyed cache above this backend key
/// on content identity. omni.client keys the same object
/// `md5;<Content-MD5>`, and the canonical base64 of the raw bytes surfaced
/// here reproduces the header exactly, so the two clients meet on one
/// cache entry.
///
/// `Content-MD5` describes the entity actually transferred, so on a
/// partial response it digests the slice, not the object — publishing that
/// as the object's checksum would hand every consumer a wrong content
/// identity next to a whole-object size. The digest is therefore surfaced
/// only when the response provably carries the whole object: a 200, or a
/// 206 whose `Content-Range` spans the full total — the same rule
/// `verifier_for_streaming_response` applies to the cloud
/// checksum headers.
fn checksums_from_headers(status: u16, headers: &HashMap<String, String>) -> ChecksumSet {
    let mut checksums = ChecksumSet::default();
    let whole_object = match status {
        200 => true,
        206 => headers
            .get("content-range")
            .and_then(|value| redirect::parse_content_range(value))
            .is_some_and(|range| {
                range.start == 0
                    && range
                        .total
                        .is_some_and(|total| range.end.checked_add(1) == Some(total))
            }),
        _ => false,
    };
    if !whole_object {
        return checksums;
    }
    if let Some(raw) = headers.get("content-md5")
        && let Some(digest) = parse_content_md5(raw)
    {
        checksums.insert(ChecksumAlgorithm::md5(), digest);
    }
    checksums
}

fn identity_from_headers(
    headers: &HashMap<String, String>,
    observed_len: Option<u64>,
    total_size: Option<u64>,
) -> HttpIdentity {
    let mtime = headers
        .get("last-modified")
        .and_then(|raw| httpdate::parse_http_date(raw).ok());
    let size = total_size
        .or_else(|| {
            headers
                .get("content-length")
                .and_then(|value| value.parse().ok())
        })
        .or(observed_len);
    let (etag, etag_strength) =
        normalize_optional_wire_etag(headers.get("etag").map(String::as_str));
    HttpIdentity {
        etag,
        etag_strength,
        size,
        mtime,
    }
}

/// Response headers that must not be republished as object metadata.
///
/// `system_metadata` crosses the broker and REST boundaries to storage
/// callers, who are routinely less privileged than the connection's
/// credential. An origin answering a credentialed request emits session and
/// challenge material that belongs to the connection, not to the object: a
/// `Set-Cookie` handed to a caller is a usable session, and
/// `WWW-Authenticate` / `Authentication-Info` describe the credential rather
/// than the bytes.
const NON_METADATA_RESPONSE_HEADERS: &[&str] = &[
    "authorization",
    "authentication-info",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "set-cookie",
    "set-cookie2",
    "www-authenticate",
];

/// Publish the origin's response headers as object metadata, minus the ones
/// that describe the *connection's* identity rather than the object.
///
/// A denylist rather than an allowlist, deliberately: the value of this map is
/// that an operator's own `x-`, vendor and content headers arrive intact, and
/// an allowlist would have to be extended for every origin.
fn headers_to_metadata(headers: HashMap<String, String>) -> SystemMetadata {
    headers
        .into_iter()
        .filter(|(name, _)| {
            !NON_METADATA_RESPONSE_HEADERS
                .iter()
                .any(|banned| name.eq_ignore_ascii_case(banned))
        })
        .collect()
}

/// The caller skips this check when the response omits `ETag`, and an empty normalized
/// token is accepted, as in the standard `ETag` branch of `redirect::validate_redirect_read_pin`.
/// A present non-UTF-8 ETag cannot match a text pin or be reported in the error.
fn check_etag(pin: &str, wire_etag: &[u8]) -> Result<()> {
    if pin.is_empty() {
        return Ok(());
    }
    let new_etag = std::str::from_utf8(wire_etag)
        .ok()
        .map(|raw| normalize_wire_etag(raw).0);
    if let Some(token) = &new_etag
        && (token.is_empty() || token == pin)
    {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::PreconditionFailed,
        "HTTP object etag precondition failed",
    )
    .with_context(ErrorContext::Identity { new_etag }))
}

fn map_reqwest_error(error: reqwest::Error) -> Error {
    let timed_out = error.is_timeout();
    let connect_failed = error.is_connect();
    let redirect_blocked = error.is_redirect();
    let status = error.status();
    // A name the direct client's resolver refused is a security refusal,
    // not a transient connect failure: retrying it would only resolve the same
    // name to the same metadata address again.
    if let Some(refusal) = fallback::metadata_refusal(&error) {
        return refusal;
    }
    // Drop the URL before it reaches a caller-visible message. `Display`
    // appends `" for url ({url})"`, and the shared `redact_url` pass scrubs
    // only the query keys on its fixed allowlist — a signed URL spelled
    // `?api_key=…` survives it. Same treatment as
    // `redirect::reqwest_transient_error`.
    let detail = describe_reqwest_error(&error.without_url());
    if timed_out {
        return Error::new(
            ErrorCode::Transient,
            format!("HTTP request timed out: {detail}"),
        );
    }
    if connect_failed {
        return Error::new(
            ErrorCode::Transient,
            format!("HTTP connect error: {detail}"),
        );
    }
    if redirect_blocked {
        return Error::new(
            ErrorCode::Unsupported,
            format!("HTTP redirect blocked by configured policy: {detail}"),
        );
    }
    if let Some(status) = status {
        return map_status(status.as_u16(), None);
    }
    Error::new(ErrorCode::Transient, format!("HTTP error: {detail}"))
}

/// Render a reqwest failure with its cause chain.
///
/// `reqwest::Error`'s own `Display` names only the phase ("error sending
/// request"); the reason — a refused TCP connect, a certificate rejected on
/// the content-cache proxy hop — sits further down `source()`, and that is the
/// part an operator can act on. The request URL is the one thing the message
/// may not carry, and it lives solely on the reqwest error itself (removed by
/// the caller's `without_url`): the connector errors beneath it name a phase
/// and an OS or TLS error, never the target, so walking the chain adds the
/// diagnosis without re-admitting the address.
use ovstorage_plugin::content_cache::reqwest::describe_transport_error as describe_reqwest_error;

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates. Holds the
/// static kind descriptor (computed once); each built `HttpBackendLayer` owns
/// its own stateless connection factory, connections, and longest-prefix route
/// table.
pub struct HttpBackendLayerFactory {
    descriptor: StorageBackendKindDescriptor,
}

impl Default for HttpBackendLayerFactory {
    fn default() -> Self {
        Self {
            descriptor: HttpBackendFactory.descriptor(),
        }
    }
}

#[async_trait]
impl BackendFactory for HttpBackendLayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let mut config = config.clone();
        let product_identity =
            ovstorage_plugin::product_identity::ProductIdentity::take(&mut config)?;
        // Separate fallback policy from connection settings before deciding
        // whether the layer declares a static connection.
        let (policy, config) = split_anonymous_fallback_keys(&config);
        let grant = decode_anonymous_fallback(&policy)?;
        let served = schemes_for_kind(&self.descriptor.kind);
        if let Some(scheme) = grant
            .iter()
            .find(|scheme| !served.contains(&scheme.as_str()))
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`{ANONYMOUS_FALLBACK_KEY}` on layer `{name}` (kind {}) names scheme \
                     `{scheme}`, which this kind does not serve; it serves {}",
                    self.descriptor.kind,
                    served.join(", ")
                ),
            ));
        }
        // Tunables are validated whether or not the grant is present, so a bad
        // value fails at startup rather than on the day the grant is added.
        let fallback_policy = fallback::FallbackPolicy::parse(&policy, name)?;
        let part_limits = LayerPartLimits::default();
        let shared_layer_key = |key: &str| {
            ovstorage_plugin::content_cache::is_host_owned_key(key)
                || (!grant.is_empty()
                    && matches!(key, parallel::PART_BYTES_KEY | parallel::MAX_IN_FLIGHT_KEY))
        };
        let fallback = if grant.is_empty() {
            None
        } else {
            // Minted backends share the layer's cache and read settings and
            // the stack's product identity. Connection credentials stay local.
            let mut template: LayerConfig = config
                .iter()
                .filter(|(key, _)| shared_layer_key(key))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            product_identity.apply(&mut template);
            let schemes: Vec<&str> = grant.iter().map(String::as_str).collect();
            Some(Arc::new(fallback::HttpSchemeFallback::new(
                &schemes,
                fallback_policy,
                template,
                &self.descriptor.kind,
                self.descriptor.icon.clone(),
                part_limits.clone(),
            )?))
        };
        let layer = Arc::new(HttpBackendLayer {
            part_limits,
            product_identity,
            name: name.to_string(),
            factory: HttpBackendFactory,
            descriptor: self.descriptor.clone(),
            state: RwLock::new(HttpLayerState {
                instances: Vec::new(),
                routes: build_routes(&[], fallback.as_ref()),
            }),
            fallback,
            #[cfg(test)]
            replace_commit_seam: std::sync::Mutex::new(None),
        });
        // Connection-specific settings seed the static connection for
        // `[ovstorage.root]`. Runtime connections arrive via `add_connection`.
        if config.keys().any(|key| !shared_layer_key(key)) {
            let request = ConnectionRequest {
                backend_kind: self.descriptor.kind.clone(),
                config: config.clone(),
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            };
            let instance = layer
                .instantiate_connection(
                    request,
                    ConnectionSource::Static {
                        layer: ConfigLayer::Programmatic,
                    },
                    cancel,
                )
                .await?;
            layer.install(instance)?;
        }
        Ok(layer)
    }
}

/// Native ABI-v2 `Layer` for the HTTP backend. Owns its connections and routes
/// addresses to the right [`HttpBackend`] instance by longest prefix. The
/// backend is read-only, so only `stat` + `read` are served. The mutating
/// slots and `watch_directory` answer `Unsupported` — the anonymous fallback's
/// read-only refusal for an address it would serve, the `Layer` default's
/// wording otherwise — and every other slot keeps the `Layer` trait default
/// (`Unsupported` / empty). There is no dynamic-root stream (each connection contributes a
/// single fixed prefix) and no interactive auth: connection credentials are
/// static, so `instantiate` installs and probes them and there is no flow to
/// drive. A broker host may additionally attach a per-principal OAuth keyring
/// reference, which this layer consumes before the request reaches
/// [`HttpBackend`].
struct HttpBackendLayer {
    part_limits: LayerPartLimits,
    product_identity: ovstorage_plugin::product_identity::ProductIdentity,
    name: String,
    factory: HttpBackendFactory,
    descriptor: StorageBackendKindDescriptor,
    /// Connections and the longest-prefix route table derived from them, under
    /// a single lock so a mutation and its route-table rebuild are published
    /// atomically — a separate `instances` / `route_table` pair let concurrent
    /// add/remove publish a stale table (a just-added connection resolving
    /// `NoRoute`, or a removed one staying routable).
    state: RwLock<HttpLayerState>,
    /// The anonymous `http://` / `https://` fallback, present only when the
    /// layer's `anonymous_fallback` grant names a scheme. Fixed for the life
    /// of the layer: the grant is layer config, not a connection anyone can
    /// add or remove.
    fallback: Option<Arc<fallback::HttpSchemeFallback>>,
    #[cfg(test)]
    replace_commit_seam: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// The [`HttpBackendLayer`]'s connections plus the route table derived from
/// them; the two always mutate together under [`HttpBackendLayer::state`].
struct HttpLayerState {
    instances: Vec<Arc<HttpInstance>>,
    routes: RouteTable<HttpRoute>,
}

/// What a route-table hit binds to: a configured connection's instance, or the
/// scheme fallback when the address matched nothing and the table's second
/// tier answered.
#[derive(Clone)]
enum HttpRoute {
    Connection(Arc<HttpInstance>),
    Fallback(Arc<fallback::HttpSchemeFallback>),
}

struct HttpInstance {
    backend_id: BackendId,
    backend: Arc<HttpBackend>,
    roots: Vec<RootInfo>,
    connection: Connection,
}

fn root_conflict(
    instances: &[Arc<HttpInstance>],
    candidate: &HttpInstance,
    except: Option<&ConnectionId>,
) -> Option<Url> {
    instances
        .iter()
        .filter(|existing| Some(&existing.connection.id) != except)
        .find_map(|existing| {
            existing
                .roots
                .iter()
                .find(|root| {
                    candidate
                        .roots
                        .iter()
                        .any(|new| address::same_node(&new.root, &root.root))
                })
                .map(|root| root.root.clone())
        })
}

/// Longest-prefix route table over the current instance set, plus the marked
/// placeholder roots when a fallback is granted. The table consults those
/// roots only through its second tier, after every prefix has missed, so
/// appending them here is bookkeeping, not ranking.
///
/// No fallback state is evicted when a connection installs, unlike the cloud
/// layers' per-bucket backends: a connection serves a path prefix, not an
/// origin, so the origin's anonymous backend may still serve the paths
/// outside it. The first tier answers the connection's prefix regardless.
fn build_routes(
    instances: &[Arc<HttpInstance>],
    fallback: Option<&Arc<fallback::HttpSchemeFallback>>,
) -> RouteTable<HttpRoute> {
    let mut items: Vec<(RootInfo, HttpRoute)> = instances
        .iter()
        .flat_map(|instance| {
            instance
                .roots
                .iter()
                .cloned()
                .map(|root| (root, HttpRoute::Connection(instance.clone())))
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(fallback) = fallback {
        items.extend(
            fallback
                .roots()
                .iter()
                .map(|root| (root.clone(), HttpRoute::Fallback(fallback.clone()))),
        );
    }
    RouteTable::build(items)
}

impl HttpBackendLayer {
    async fn instantiate_connection(
        &self,
        mut request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<HttpInstance>> {
        self.product_identity.apply(&mut request.config);
        if request.backend_kind != self.descriptor.kind {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection backend_kind '{}' does not match layer kind '{}'",
                    request.backend_kind, self.descriptor.kind
                ),
            ));
        }
        // Fallback keys belong to the layer table; on a connection they would
        // parse as nothing, and the operator would believe the grant took
        // effect.
        if let Some(key) = request
            .config
            .keys()
            .find(|key| is_anonymous_fallback_key(key))
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`{key}` is a layer key, not connection config; set it on \
                     [ovstorage.layers.{}]",
                    self.name
                ),
            ));
        }
        let instance = self
            .factory
            .instantiate(&request, cancel, &self.part_limits)
            .await?;
        let connection_id = ConnectionId(fresh_id(&self.descriptor.kind));
        // Resolve the connection's display label once and thread it into both
        // the roots and the Connection, so ABI-v2 root introspection keeps the
        // caller-supplied / default label (HTTP leaves `AddressRoot.display_name`
        // unset).
        let display_name = request
            .display_name
            .clone()
            .or_else(|| instance.display_name.clone())
            .unwrap_or_else(|| self.descriptor.display_name.clone());
        let roots: Vec<RootInfo> = instance
            .address_roots
            .iter()
            .cloned()
            .map(|root| {
                self.root_info_from_address_root(root, &connection_id, &source, &display_name)
            })
            .collect();
        let connection = Connection {
            id: connection_id,
            backend_kind: self.descriptor.kind.clone(),
            display_name,
            source,
            capabilities: roots
                .first()
                .map(|root| root.capabilities.clone())
                .unwrap_or_else(Capabilities::empty),
            current_addresses: roots.iter().map(|root| root.root.clone()).collect(),
            auth_state: instance.auth_state,
            last_probed: instance.probed_at,
            user_metadata: UserMetadata::new(),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: None,
            realm: None,
        };
        Ok(Arc::new(HttpInstance {
            backend_id: instance.backend_id,
            backend: instance.backend,
            roots,
            connection,
        }))
    }

    fn root_info_from_address_root(
        &self,
        root: AddressRoot,
        connection_id: &ConnectionId,
        source: &ConnectionSource,
        display_name: &str,
    ) -> RootInfo {
        let route_source = match source {
            ConnectionSource::Static { layer } => RouteSource::Static { layer: *layer },
            _ => RouteSource::ConnectionContributed {
                connection_id: connection_id.clone(),
            },
        };
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: root.address,
            // Fall back to the connection's resolved label, matching the
            // `Connection`'s own resolution (and the services-client Layer).
            display_name: root.display_name.or_else(|| Some(display_name.to_string())),
            layer_kind: self.descriptor.kind.clone(),
            connection_id: Some(connection_id.clone()),
            owning_target: None,
            capabilities: root.capabilities,
            range_read_strategy: RangeReadStrategy::Native,
            source: route_source,
            visible: root.visibility == AddressVisibility::Visible,
            visibility: root.visibility,
            alias_state: None,
            icon: self.descriptor.icon.clone(),
            user_metadata: root.user_metadata,
        }
    }

    /// Push an instance and republish the derived route table atomically.
    ///
    /// A caller-facing prefix another connection already serves is refused
    /// rather than installed. `RouteTable::build` shadows a duplicate root with
    /// only a `warn` and `lookup` returns the first match, so the second
    /// connection would otherwise register successfully, be permanently
    /// unroutable, and leave every read served by the first connection —
    /// including its credential.
    ///
    /// **The comparison is by node, not by spelling, because the router is.**
    /// `assets` and `assets/` are one node to `RouteTable`, which dedups them
    /// and ranks them equal, so a byte comparison here would report both
    /// installations as successful and then hand all their traffic to whichever
    /// arrived first. Refusing the second is only a guarantee if it is refused
    /// under every spelling the router will merge.
    fn install(&self, instance: Arc<HttpInstance>) -> Result<()> {
        let mut state = self.state.write();
        if let Some(clash) = root_conflict(&state.instances, &instance, None) {
            // Name only the origin. The prefix's userinfo, query and path can
            // each carry a secret, and a connection's display name is
            // free-form caller text — under the broker, remote caller text —
            // which the shared redaction pass does not inspect.
            // `RouteConflict`, not `AlreadyExists`: this is specifically "the
            // caller-facing route is already served", which is what nucleus's
            // `reserve_root` already calls it for the identical reason. The
            // distinction is load-bearing — a host tolerating a duplicate
            // route at startup must not also swallow, say, the alias layer's
            // duplicate-*id* refusal, which is `AlreadyExists` and means
            // something else entirely.
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!(
                    "another connection already serves an address prefix on '{}'",
                    ovstorage_plugin::redact::origin_only(&clash)
                ),
            ));
        }
        state.instances.push(instance);
        state.routes = build_routes(&state.instances, self.fallback.as_ref());
        Ok(())
    }

    fn route(&self, url: &Url) -> Result<HttpRoute> {
        self.state
            .read()
            .routes
            .lookup(url)
            .map(|(_, route)| route.clone())
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))
    }

    /// The backend and target an operation on `url` runs on, and the bearer it
    /// carries.
    ///
    /// A fallback-served address is fetched anonymously whatever the request
    /// carries: the broker's per-principal OAuth reference is removed unread,
    /// so no upstream credential can attach to an origin nobody configured.
    /// The fallback's own judgements (userinfo, placeholder host,
    /// instance-metadata origin, mint budget) run before any client is built.
    async fn dispatch(
        &self,
        url: &Url,
        extensions: &mut Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(Arc<HttpBackend>, ResolvedTarget, Option<SecretBytes>)> {
        let instance = match self.route(url) {
            Ok(HttpRoute::Fallback(fallback)) => {
                extensions.remove(ovstorage_plugin::ext::RESOLVED_OAUTH_CREDENTIAL);
                let (backend, target) = fallback.backend_for(url, cancel).await?;
                return Ok((backend, target, None));
            }
            Ok(HttpRoute::Connection(instance)) => Ok(instance),
            Err(error) => Err(error),
        };
        // The bearer is consumed before a miss is reported, so the refusals a
        // request without a route has always met keep their order.
        let bearer = self.request_bearer(extensions)?;
        let instance = instance?;
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: url.clone(),
        };
        Ok((instance.backend.clone(), target, bearer))
    }

    /// The refusal a mutating slot or `watch_directory` answers. The http
    /// backend serves no mutation for any address; an address the fallback
    /// would serve is told so with the fallback's read-only refusal, whose
    /// next action names the origin a connection would be added for, and
    /// every other address keeps the `Layer` default's `Unsupported`. Both
    /// ends of a copy or rename are judged, and the fallback-served end is
    /// the one named. Nothing is resolved, minted or sent.
    fn mutation_refused(&self, slot: &str, urls: &[&Url]) -> Error {
        for url in urls {
            if let Ok(HttpRoute::Fallback(fallback)) = self.route(url) {
                return fallback.mutation_refused(url);
            }
        }
        // The `Layer` default's wording, so a configured connection answers
        // exactly as it did before the fallback existed.
        Error::new(
            ErrorCode::Unsupported,
            format!("layer does not support {slot}"),
        )
    }

    fn lookup_reply(&self, root: &RootInfo) -> RootInfo {
        attributed_root(root, std::slice::from_ref(&self.name), self.name())
    }

    fn current_roots(&self) -> Vec<RootInfo> {
        let mut roots: Vec<RootInfo> = self.state.read().routes.roots().cloned().collect();
        roots.sort_by(|left, right| left.root.as_str().cmp(right.root.as_str()));
        roots
    }

    /// Consume the broker's non-secret credential reference and load the
    /// current principal's access token through the ABI host keyring callback.
    /// The reference cannot select another backend's keyring namespace, and a
    /// referenced credential without a stamped principal fails closed.
    fn request_bearer(&self, extensions: &mut Extensions) -> Result<Option<SecretBytes>> {
        let Some(credential) = ovstorage_plugin::ext::take_resolved_oauth_credential(extensions)?
        else {
            return Ok(None);
        };
        if credential.backend_kind != "http" {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "HTTP OAuth credential reference names a different backend kind",
            ));
        }
        let principal = extensions
            .get(ovstorage_plugin::ext::PRINCIPAL_ID)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::CredentialUnavailable,
                    "HTTP OAuth credential reference has no authenticated principal",
                )
            })?;
        let principal = std::str::from_utf8(principal).map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "authenticated principal is not valid UTF-8",
            )
        })?;
        if principal.is_empty() {
            return Err(Error::new(
                ErrorCode::CredentialUnavailable,
                "HTTP OAuth credential reference has an empty authenticated principal",
            ));
        }
        let host = ovstorage_plugin::marshal::host().ok_or_else(|| {
            Error::new(
                ErrorCode::CredentialUnavailable,
                "HTTP OAuth credential requires host secret-store callbacks",
            )
        })?;
        if !host.is_broker() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "HTTP OAuth credential references are accepted only from a broker host",
            ));
        }
        let bearer = host
            .secret_get(
                "http",
                &ConnectionId(principal.to_string()),
                &credential.keyring_handle,
            )?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::CredentialUnavailable,
                    "HTTP OAuth access token is unavailable from the host secret store",
                )
            })?;
        Ok(Some(bearer))
    }
}

#[async_trait]
impl Layer for HttpBackendLayer {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
        let state = self.state.try_read()?;
        Some(
            state
                .routes
                .lookup_quiet(url)
                .map(|(root, _)| self.lookup_reply(root))
                .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address")),
        )
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        bail_if_cancelled(&cancel)?;
        self.state
            .read()
            .routes
            .lookup(url)
            .map(|(root, _)| self.lookup_reply(root))
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // HTTP roots are fixed at connection time — no dynamic-root stream.
        Ok((
            RootInfoSnapshot {
                roots: self.current_roots(),
                updates: false,
            },
            None,
        ))
    }

    async fn stat(
        &self,
        mut request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let (backend, target, bearer) = self
            .dispatch(
                &request.input.address,
                &mut request.extensions,
                cancel.clone(),
            )
            .await?;
        backend
            .stat_with_bearer(target, request.input.options, bearer, cancel)
            .await
    }

    async fn read(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let (backend, target, bearer) = self
            .dispatch(
                &request.input.address,
                &mut request.extensions,
                cancel.clone(),
            )
            .await?;
        backend
            .read_with_bearer(target, request.input.options, bearer, cancel)
            .await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        Err(self.mutation_refused("write", &[&request.input.address]))
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        Err(self.mutation_refused("write_stream", &[&request.input.address]))
    }

    async fn write_redirect(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        Err(self.mutation_refused("write_redirect", &[&request.input.address]))
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        Err(self.mutation_refused("continue_write", &[&request.input.address]))
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        Err(self.mutation_refused("delete", &[&request.input.address]))
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        Err(self.mutation_refused("copy", &[&request.input.source, &request.input.destination]))
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        Err(self.mutation_refused(
            "rename",
            &[&request.input.source, &request.input.destination],
        ))
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        Err(self.mutation_refused("update_metadata", &[&request.input.address]))
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        Err(self.mutation_refused("watch_directory", &[&request.input.prefix]))
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        Err(self.mutation_refused("create_directory", &[&request.input.address]))
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        Err(self.mutation_refused("delete_directory", &[&request.input.address]))
    }

    async fn probe(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let persist = request.input.connection.persist;
        let instance = self
            .instantiate_connection(
                request.input.connection,
                ConnectionSource::Runtime { persisted: persist },
                cancel,
            )
            .await?;
        // `probe` is the pre-flight verb and its contract is stricter than
        // `add_connection`'s: a rejected credential is `AuthRequired` and an
        // unreachable backend is `Transient`. `add_connection` deliberately
        // records both instead, because it must not be able to stop a host
        // from starting — so the translation lives here rather than in
        // `instantiate`.
        match &instance.connection.auth_state {
            ConnectionAuthState::AuthFailed { error, .. } => return Err(error.clone()),
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            } => {
                return Err(Error::new(
                    ErrorCode::Transient,
                    "HTTP origin was unreachable during probe",
                ));
            }
            _ => {}
        }
        Ok(instance.connection.clone())
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let persist = request.input.connection.persist;
        let instance = self
            .instantiate_connection(
                request.input.connection,
                ConnectionSource::Runtime { persisted: persist },
                cancel,
            )
            .await?;
        let connection = instance.connection.clone();
        self.install(instance)?;
        Ok(connection)
    }

    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        bail_if_cancelled(&cancel)?;
        let incumbent_id = request.input.key.id;
        if !self
            .state
            .read()
            .instances
            .iter()
            .any(|instance| instance.connection.id == incumbent_id)
        {
            return Err(Error::new(ErrorCode::NotFound, "connection not found"));
        }
        let persisted = request.input.connection.persist;
        // Probe the successor while the incumbent continues to serve.
        let successor = self
            .instantiate_connection(
                request.input.connection,
                ConnectionSource::Runtime { persisted },
                cancel.clone(),
            )
            .await?;
        let connection = successor.connection.clone();
        let mut state = self.state.write();
        #[cfg(test)]
        {
            let seam = self.replace_commit_seam.lock().unwrap().clone();
            if let Some(seam) = seam {
                seam();
            }
        }
        bail_if_cancelled(&cancel)?;
        let index = state
            .instances
            .iter()
            .position(|instance| instance.connection.id == incumbent_id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
        if let Some(clash) = root_conflict(&state.instances, &successor, Some(&incumbent_id)) {
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!(
                    "another connection already serves an address prefix on '{}'",
                    ovstorage_plugin::redact::origin_only(&clash)
                ),
            ));
        }
        // `target`, `root_info_for`, `list_address_roots`, `list_connections`,
        // `remove_connection` and the update verbs all take this same lock:
        // every observer sees the instance swap and route rebuild atomically.
        state.instances[index] = successor;
        state.routes = build_routes(&state.instances, self.fallback.as_ref());
        Ok(connection)
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        Ok((
            ConnectionSnapshot {
                connections: self
                    .state
                    .read()
                    .instances
                    .iter()
                    .map(|instance| instance.connection.clone())
                    .collect(),
                updates: false,
            },
            None,
        ))
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if key.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let mut state = self.state.write();
        let index = state
            .instances
            .iter()
            .position(|instance| instance.connection.id == key.input.id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
        state.instances.remove(index);
        state.routes = build_routes(&state.instances, self.fallback.as_ref());
        Ok(())
    }

    /// N10: apply a display-name / user-metadata patch to a stored connection.
    /// `HttpInstance`
    /// is shared behind an `Arc` with an immutable `Connection`, so build a
    /// fresh instance with the patched connection (and refreshed root labels)
    /// and swap it in under the same single write guard add/remove use.
    async fn update_connection_attributes(
        &self,
        request: Request<UpdateConnectionAttributesRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        // Fail closed on patch fields this layer cannot store/enforce yet:
        // silently dropping a requested restriction (`access_mode: read-only`,
        // `visible: false`) while returning Ok would let a caller mistake an
        // ignored restriction for an applied one.
        if request.input.patch.access_mode.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the http backend does not support updating 'access_mode'",
            ));
        }
        if request.input.patch.visible.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the http backend does not support updating 'visible'",
            ));
        }
        let mut state = self.state.write();
        let index = state
            .instances
            .iter()
            .position(|instance| instance.connection.id == request.input.key.id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;

        let old = state.instances[index].clone();
        let mut connection = old.connection.clone();
        let mut roots = old.roots.clone();
        if let Some(display_name) = request.input.patch.display_name.clone() {
            connection.display_name = display_name.clone();
            // Refresh the presented root label so `list_address_roots` /
            // `root_info_for` reflect the rename.
            for root in &mut roots {
                root.display_name = Some(display_name.clone());
            }
        }
        for (key, value) in request.input.patch.user_metadata {
            match value {
                Some(value) => {
                    connection.user_metadata.insert(key, value);
                }
                None => {
                    connection.user_metadata.remove(&key);
                }
            }
        }
        let updated = Arc::new(HttpInstance {
            backend_id: old.backend_id.clone(),
            backend: old.backend.clone(),
            roots,
            connection: connection.clone(),
        });
        state.instances[index] = updated;
        state.routes = build_routes(&state.instances, self.fallback.as_ref());
        Ok(connection)
    }

    /// Replace only the values inside a connection's existing credential
    /// channels. Configuration, channel set, header names, and roots stay
    /// fixed; changing any of those requires remove-and-add.
    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        bail_if_cancelled(&cancel)?;

        let initial = self
            .state
            .read()
            .instances
            .iter()
            .find(|instance| instance.connection.id == request.input.key.id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
        let _rotation = initial.backend.rotation_guard.lock().await;
        bail_if_cancelled(&cancel)?;

        // Re-read after waiting for the per-connection rotation guard so two
        // callers cannot both validate against the same stale auth state.
        let old = self
            .state
            .read()
            .instances
            .iter()
            .find(|instance| instance.connection.id == request.input.key.id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
        let root_url =
            old.backend.root_url.as_ref().ok_or_else(|| {
                Error::new(ErrorCode::Internal, "HTTP connection has no root_url")
            })?;
        let next = resolve_credentials(
            &request.input.credentials,
            old.backend.signed_query_scope,
            root_url,
        )?;
        validate_content_cache_credential_header_names(old.backend.content_cache.as_ref(), &next)?;
        validate_credential_conflict(root_url, &next)?;
        let next_shape = ConnectionCredentialShape {
            bundle: next.shape(),
            root_userinfo: url_carries_userinfo(root_url),
        };
        if next_shape != old.backend.credential_shape {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "HTTP credential rotation may replace values only; its authorization method, signed-query presence, and secret-header names must match the connection's original credential shape; remove and re-add the connection to change that shape",
            ));
        }

        // Preserve main's positive-evidence rule: a rotated credential is
        // reported Authenticated only after the origin answers a probe with
        // 2xx. The old credential remains live throughout this await.
        let (auth_state, probed_at) =
            if next.is_anonymous() && !old.backend.credential_shape.root_userinfo {
                (ConnectionAuthState::Anonymous, None)
            } else {
                probe_credential(
                    &old.backend.direct_client,
                    root_url,
                    &next,
                    &old.backend.origin_headers,
                    old.backend.redirects.as_ref(),
                    cancel,
                )
                .await?
            };

        let mut state = self.state.write();
        let index = state
            .instances
            .iter()
            .position(|instance| instance.connection.id == request.input.key.id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
        *old.backend.credentials.write() = Arc::new(next);
        let mut connection = state.instances[index].connection.clone();
        connection.auth_state = auth_state;
        connection.last_probed = probed_at;
        state.instances[index] = Arc::new(HttpInstance {
            backend_id: old.backend_id.clone(),
            backend: old.backend.clone(),
            roots: old.roots.clone(),
            connection: connection.clone(),
        });
        state.routes = build_routes(&state.instances, self.fallback.as_ref());
        Ok(connection)
    }
}

pub use redirect_follower::{DISCLOSE_CREDENTIALS_KEY, RedirectFollowerWrapperFactory};

pub const REDIRECT_FOLLOWER_KIND: &str = "redirect_follower";

pub(crate) mod layers {
    use ovstorage_plugin::*;

    pub(crate) use crate::REDIRECT_FOLLOWER_KIND;

    pub(crate) fn descriptor(
        kind: impl Into<String>,
        layer_type: LayerType,
        accepts_connections: bool,
    ) -> LayerKindDescriptor {
        let kind = kind.into();
        LayerKindDescriptor {
            display_name: kind.clone(),
            kind,
            layer_type,
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections,
            auth_capable: false,
            // Declining is this helper's fixed answer, and only the
            // `redirect_follower` wrapper is built through it. The `http`
            // backend this crate also registers declares its own answer on its
            // own descriptor.
            supports_user_metadata: false,
        }
    }
}

pub(crate) fn config_u64(value: &ConfigValue, key: &str) -> Result<u64> {
    match value {
        ConfigValue::Int(value) if *value >= 0 => Ok(*value as u64),
        _ => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("layer config `{key}` must be a non-negative integer"),
        )),
    }
}

pub(crate) fn cache_config_field(
    key: &str,
    display_name: &str,
    kind: ConfigFieldKind,
    required: bool,
    help: &str,
) -> ConfigField {
    ConfigField {
        key: key.to_string(),
        display_name: display_name.to_string(),
        kind,
        required,
        default: None,
        help: Some(help.to_string()),
        example: None,
        group: None,
        advanced: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin_test::ScriptedForwardProxy;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    fn spawn_http_fixture<F: FnOnce() + Send + 'static>(f: F) -> thread::JoinHandle<()> {
        thread::Builder::new()
            .name("ovs-test-http".into())
            .spawn(f)
            .expect("failed to spawn thread")
    }

    /// Complete header blocks count as requests; speculative connections that
    /// close without sending one do not consume a scripted response.
    fn incoming_http_requests(
        listener: &TcpListener,
    ) -> impl Iterator<Item = (std::net::TcpStream, Vec<u8>)> + '_ {
        listener.incoming().filter_map(|stream| {
            let mut stream = stream.expect("accept HTTP fixture request");
            stream
                .set_read_timeout(Some(ovstorage_plugin_test::HANG_GUARD))
                .unwrap();
            read_http_headers(&mut stream)
                .expect("read HTTP fixture request")
                .map(|request| (stream, request))
        })
    }

    fn read_http_headers(reader: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let len = match reader.read(&mut buffer) {
                Ok(len) => len,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if len == 0 {
                assert!(
                    request.is_empty(),
                    "incomplete HTTP fixture request headers"
                );
                return Ok(None);
            }
            request.extend_from_slice(&buffer[..len]);
            if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                return Ok(Some(request));
            }
            assert!(
                request.len() < 64 * 1024,
                "HTTP fixture headers exceed 64 KiB"
            );
        }
    }

    #[test]
    fn fixture_reads_fragmented_request_headers() {
        struct OneByte<'a>(&'a [u8]);
        impl Read for OneByte<'_> {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(&mut output[..1])
            }
        }
        let request = b"GET /object HTTP/1.1\r\nRange: bytes=5-9\r\n\r\n";
        assert_eq!(
            read_http_headers(&mut OneByte(request)).unwrap().unwrap(),
            request
        );
        assert!(read_http_headers(&mut &b""[..]).unwrap().is_none());
    }

    #[test]
    fn fixture_empty_connection_does_not_consume_a_response() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let worker = spawn_http_fixture(move || {
            let (_, request) = incoming_http_requests(&listener).next().unwrap();
            assert_eq!(request, b"HEAD / HTTP/1.1\r\n\r\n");
        });
        drop(std::net::TcpStream::connect(address).unwrap());
        let mut client = std::net::TcpStream::connect(address).unwrap();
        client.write_all(b"HEAD / HTTP/1.1\r\n\r\n").unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn unavailable_origin_keeps_its_port_reserved() {
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        TcpListener::bind(address)
            .expect_err("another fixture must not take the down origin's port");
        let mut stream =
            std::net::TcpStream::connect_timeout(&address, ovstorage_plugin_test::HANG_GUARD)
                .expect("the fixture accepts a connection before closing it unanswered");
        stream
            .set_read_timeout(Some(ovstorage_plugin_test::HANG_GUARD))
            .unwrap();
        let result = stream.read(&mut [0_u8; 1]);
        assert!(
            matches!(&result, Ok(0))
                || matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
            "the reserved origin must close without an HTTP response: {result:?}"
        );
    }

    /// Drain a `ReadResult` into its bytes + `ObjectInfo`. HTTP whole-object
    /// and ranged reads return `Stream`.
    async fn buffer_read(result: ReadResult) -> (Vec<u8>, ObjectInfo) {
        use futures::StreamExt;
        match result {
            ReadResult::Bytes { bytes, info } => (bytes, info),
            ReadResult::Stream { mut stream, info } => {
                let mut out = Vec::new();
                while let Some(chunk) = stream.next().await {
                    out.extend_from_slice(&chunk.unwrap());
                }
                (out, info)
            }
            other => panic!("unexpected read result: {other:?}"),
        }
    }

    /// A `ResolvedTarget` at the full fixture URL. `HttpBackend::new()` has no
    /// `root_url`, so `physical_url` passes the dispatch address through
    /// unchanged.
    fn target(addr: Url) -> ResolvedTarget {
        ResolvedTarget {
            backend_id: BackendId("http".into()),
            resolved_address: addr,
        }
    }

    #[tokio::test]
    async fn anonymous_http_read_and_stat() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (mut stream, request) in incoming_http_requests(&listener).take(2) {
                let request = String::from_utf8_lossy(&request);
                let body = if request.starts_with("HEAD ") {
                    Vec::new()
                } else {
                    b"hello-http".to_vec()
                };
                // `Connection: close` so reqwest does not pool the socket: the
                // fixture closes each connection after one reply, and a pooled
                // reuse of the dead HEAD connection makes the follow-up GET
                // fail with a Transient send error.
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"abc\"\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });

        let backend = HttpBackend::new();
        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();

        let stat = backend
            .stat(target(addr.clone()), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(stat.etag.as_deref(), Some("abc"));
        assert_eq!(stat.etag_strength, EtagStrength::Strong);

        let (bytes, info) = buffer_read(
            backend
                .read(target(addr.clone()), ReadOptions::default(), None)
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"hello-http");
        assert_eq!(info.address, addr);
        assert_eq!(info.etag.as_deref(), Some("abc"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
    }

    /// The `Content-MD5` a plain origin sends becomes the surfaced md5
    /// checksum, raw — and the canonical base64 of those raw bytes
    /// reproduces the header exactly, which is the property a
    /// validator-keyed cache above this backend needs to meet omni.client
    /// (it keys such objects `md5;<Content-MD5>`) on one cache entry.
    #[tokio::test]
    async fn stat_surfaces_the_content_md5_digest() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (mut stream, request) in incoming_http_requests(&listener).take(2) {
                let request = String::from_utf8_lossy(&request);
                let content_md5 = if request.contains("/object.txt") {
                    // The md5 of the empty input, as `Content-MD5` spells it.
                    "Content-MD5: 1B2M2Y8AsgTpgAmY7PhCfg==\r\n"
                } else {
                    "Content-MD5: not base64!\r\n"
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"abc\"\r\n{content_md5}Connection: close\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        let backend = HttpBackend::new();

        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();
        let stat = backend
            .stat(target(addr), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(
            stat.checksums.get(&ChecksumAlgorithm::md5()),
            Some(
                &[
                    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec,
                    0xf8, 0x42, 0x7e
                ][..]
            ),
            "the raw digest whose base64 is the header value"
        );

        // A value that is neither base64 nor hex is no digest, and a
        // malformed header never fails the stat itself.
        let addr = address::parse(&format!("http://127.0.0.1:{port}/garbage.txt")).unwrap();
        let stat = backend
            .stat(target(addr), StatOptions::default(), None)
            .await
            .unwrap();
        assert!(stat.checksums.get(&ChecksumAlgorithm::md5()).is_none());
        assert_eq!(stat.etag.as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn http_read_maps_origin_412_without_sending_if_match() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            let request = String::from_utf8_lossy(&request);
            assert!(
                !request
                    .lines()
                    .any(|line| line.to_ascii_lowercase().starts_with("if-match:")),
                "SPI reads must not send a wire If-Match header: {request:?}",
            );
            let response =
                "HTTP/1.1 412 Precondition Failed\r\nETag: W/\"new\"\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(response.as_bytes()).unwrap();
        });

        let backend = HttpBackend::new();
        let err = backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap()),
                ReadOptions {
                    if_match: Some("abc".into()),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("new".into()),
            })
        );
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn http_read_maps_503_to_transient() {
        // Retry orchestration is a host Stack wrapper concern now (covered by
        // ovstorage `tests/wrappers.rs`); the backend's contract is simply to
        // classify a 503 as `Transient` so the wrapper knows to retry.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
        });

        let backend = HttpBackend::new();
        let err = backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/eventual.txt")).unwrap()),
                ReadOptions::default(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
    }

    #[test]
    fn check_etag_compares_normalized_weak_tokens() {
        check_etag("", b"changed").expect("empty precondition accepted");
        check_etag("abc", b"").expect("empty response ETag accepted");
        check_etag("abc", b"\"\"").expect("empty quoted ETag accepted");
        check_etag("weak", br#"W/"weak""#).expect("matching token accepted");
        let err = check_etag("weak", br#"W/"changed""#).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("changed".into()),
            })
        );
    }

    #[test]
    fn parse_default_headers_rejects_credential_headers() {
        let err = parse_default_headers(Some("Authorization=secret")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let err = parse_default_headers(Some("cookie=session=abc")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn range_stat_fallback_defaults_on_and_accepts_an_explicit_opt_out() {
        assert!(HttpBackend::new().allow_range_stat_fallback);
        let descriptor = HttpBackendFactory.descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "allow_range_stat_fallback")
            .expect("range stat fallback setting");
        assert_eq!(field.default, Some(ConfigValue::Bool(true)));

        let mut config = config_of(&[("root_url", "https://example.com/")]);
        let instance = instantiate_backend(config.clone());
        assert!(instance.backend.allow_range_stat_fallback);
        config.insert("allow_range_stat_fallback".into(), ConfigValue::Bool(false));
        let instance = instantiate_backend(config);
        assert!(!instance.backend.allow_range_stat_fallback);
    }

    #[tokio::test]
    async fn range_stat_fallback_rejects_a_string_opt_out() {
        let config = config_of(&[
            ("root_url", "https://example.com/"),
            ("allow_range_stat_fallback", "false"),
        ]);
        let err = instantiate_with_credentials(config, SecretBundle::default())
            .await
            .err()
            .expect("string opt-out must be rejected");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.to_string().contains("allow_range_stat_fallback"));
    }

    #[test]
    fn descriptor_declares_range_stat_fallback_as_an_advanced_bool() {
        let descriptor = HttpBackendFactory.descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "allow_range_stat_fallback")
            .expect("range stat fallback setting");
        assert_eq!(field.kind, ConfigFieldKind::Bool);
        assert!(field.advanced);
    }

    #[test]
    fn descriptor_declares_full_body_range_fallback_as_an_advanced_bool_defaulting_off() {
        let descriptor = HttpBackendFactory.descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "full_body_range_fallback")
            .expect("full-body range fallback setting");
        assert_eq!(field.kind, ConfigFieldKind::Bool);
        assert_eq!(field.default, Some(ConfigValue::Bool(false)));
        assert!(!field.required);
        assert!(field.advanced);
    }

    #[test]
    fn instantiate_reads_full_body_range_fallback() {
        let mut config = config_of(&[("root_url", "https://example.com/")]);
        let instance = instantiate_backend(config.clone());
        assert!(!instance.backend.full_body_range_fallback);
        config.insert("full_body_range_fallback".into(), ConfigValue::Bool(true));
        let instance = instantiate_backend(config);
        assert!(instance.backend.full_body_range_fallback);
    }

    #[test]
    fn descriptor_declares_all_http_credential_channels() {
        let descriptor = HttpBackendFactory.descriptor();

        let schema: Vec<&str> = descriptor
            .credential_schema
            .iter()
            .map(|field| field.key.as_str())
            .collect();
        assert_eq!(
            schema,
            [
                "bearer_token",
                "username",
                "password",
                "signed_query",
                "secret_headers"
            ]
        );
        // No ambient pickup: there is no agreed environment variable for
        // "the token for arbitrary HTTP origin X", and this plugin can be
        // pointed at any host.
        assert!(
            descriptor
                .credential_schema
                .iter()
                .all(|field| field.default.is_none() && !field.advanced)
        );

        let methods: Vec<(&str, Vec<&str>)> = descriptor
            .credential_methods
            .iter()
            .map(|method| {
                (
                    method.key.as_str(),
                    method.fields.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            methods,
            [
                ("bearer", vec!["bearer_token"]),
                ("basic", vec!["username", "password"]),
                ("signed_query", vec!["signed_query"]),
                ("secret_headers", vec!["secret_headers"]),
            ]
        );

        // Every method field must name a schema entry, or the CLI's method
        // picker gathers a key the plugin will then reject as unknown.
        for method in &descriptor.credential_methods {
            for field in &method.fields {
                assert!(
                    schema.contains(&field.as_str()),
                    "method '{}' references undeclared field '{field}'",
                    method.key
                );
            }
        }

        assert_eq!(descriptor.display_name, "HTTP");
        assert_eq!(descriptor.kind, "http");
    }

    #[test]
    fn malformed_default_headers_entry_does_not_echo_a_credential() {
        // A colon instead of `=` is the natural HTTP spelling, so it is the
        // typo an operator actually makes — and it misses the banlist arm,
        // landing in the malformed-entry error instead. `Error::new` scrubs
        // `Bearer …` for us, so the schemes that matter here are Basic and
        // opaque ones.
        //
        // The padded rows are the ones that do reach `split_once('=')`: it
        // splits at the Base64 padding, so the credential arrives as the
        // "name" and any error naming the name publishes it.
        for (entry, secret) in [
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Token abc123", "abc123"),
            ("Authorization: Basic dXNlcjpwYXM=", "dXNlcjpwYXM"),
            ("Authorization: Token abc123==", "abc123"),
            (
                "Authorization: Basic YWRtaW46aHVudGVyMg==",
                "YWRtaW46aHVudGVyMg",
            ),
        ] {
            let err = parse_default_headers(Some(entry)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(
                !err.message().contains(secret),
                "malformed-entry error echoed a credential: {}",
                err.message()
            );
        }
    }

    #[test]
    fn only_the_cross_origin_list_stays_a_client_default() {
        let pinned = parse_default_headers(Some(
            "X-Api-Key=sekret,X-Tenant=corp,User-Agent=legacy,Accept=text/plain,Accept-Encoding=identity",
        ))
        .unwrap();
        let (crossing, origin_bound) = split_default_headers(pinned);
        let names = |map: &reqwest::header::HeaderMap| {
            let mut names: Vec<String> = map.keys().map(|name| name.to_string()).collect();
            names.sort_unstable();
            names
        };
        // The listed names ride every hop as client defaults. An unlisted
        // name may be an API key or a tenant selector, so it is attached only
        // to a request for the origin it started on.
        assert_eq!(
            names(&crossing),
            ["accept", "accept-encoding", "user-agent"]
        );
        assert_eq!(names(&origin_bound), ["x-api-key", "x-tenant"]);
        assert!(origin_bound.get("x-api-key").unwrap().is_sensitive());

        let (crossing, origin_bound) = split_default_headers(reqwest::header::HeaderMap::new());
        assert!(crossing.is_empty() && origin_bound.is_empty());
    }

    #[test]
    fn a_rejected_entry_is_numbered_as_an_operator_would_count_it() {
        // The number is the only identifier a rejected entry gets, so it has
        // to mean the third header they wrote, not the third comma slot.
        let err = parse_default_headers(Some("A=b,,C D=e")).unwrap_err();
        assert!(
            err.message().contains("entry #2"),
            "empty slots must not advance the count: {}",
            err.message()
        );
    }

    #[test]
    fn a_pinned_default_header_is_marked_sensitive() {
        // Nothing stops an operator pinning an `X-Api-Key`, and the redirect
        // loop already treats an unlisted pinned header as a credential.
        let map = parse_default_headers(Some("X-Api-Key=sekret")).unwrap();
        let value = map.get("x-api-key").unwrap();
        assert!(value.is_sensitive());
        assert!(!format!("{value:?}").contains("sekret"));
    }

    #[test]
    fn the_probe_landing_check_compares_addresses_not_strings() {
        let parse = |s: &str| address::parse(s).unwrap();

        // reqwest strips userinfo from the request URL before sending, so the
        // response URL never carries it. Comparing as strings would report
        // every userinfo connection as diverted on a plain 200.
        assert!(probe_landed_on_root(
            &parse("http://h.example/files/"),
            &parse("http://user:pass@h.example/files/")
        ));
        // The normalization the probe follows on purpose.
        assert!(probe_landed_on_root(
            &parse("https://h.example/files/"),
            &parse("https://h.example/files")
        ));
        // A landing URL that gained a query is not the address the probe
        // asked about. `root_url` cannot carry one, so this is the only
        // direction the query clause can fire in.
        assert!(!probe_landed_on_root(
            &parse("https://h.example/files/?tenant=a"),
            &parse("https://h.example/files")
        ));
        // One slash, not any number: these are different paths to HTTP and an
        // origin may answer them differently.
        //
        // The landed URL is built with `Url::parse`, NOT `address::parse`,
        // and that is the whole point of the case. `final_url` is
        // `reqwest::Response::url()` — a wire value the transport built from a
        // `Location` header, which never passes through `address::parse` and so
        // never has its empty segments collapsed. Writing this row through
        // `address::parse` would fold it to `…/protected/` and assert that the
        // check tolerates a redirect it must actually reject.
        assert_eq!(
            parse("https://h.example/protected///").as_str(),
            "https://h.example/protected/",
            "address::parse collapses, which is why it cannot build this row"
        );
        assert!(!probe_landed_on_root(
            &Url::parse("https://h.example/protected///").unwrap(),
            &parse("https://h.example/protected/")
        ));
        // The cases that must stay diverted.
        assert!(!probe_landed_on_root(
            &parse("https://h.example/login/"),
            &parse("https://h.example/files/")
        ));
        assert!(!probe_landed_on_root(
            &parse("http://h.example/files/"),
            &parse("https://h.example/files/")
        ));
    }

    #[test]
    fn wholly_empty_userinfo_is_not_wire_authentication() {
        // `classify` refuses a Basic bundle with both halves empty, and the
        // question is whether userinfo can spell the same thing. It cannot:
        // `Url` drops the empty password, so the connection is simply
        // anonymous and no `Authorization` is ever built. Pinned because the
        // alternative — a guard for a state that cannot be constructed —
        // implies a hazard that does not exist.
        let parse = |s: &str| address::parse(s).unwrap();
        for spelling in ["http://:@h.example/", "http://@h.example/"] {
            let url = parse(spelling);
            assert_eq!(url.username(), "");
            assert_eq!(url.password(), None);
            assert!(
                !url_carries_userinfo(&url),
                "{spelling} must not count as wire authentication"
            );
        }
        // One half in either position is an ordinary credential.
        assert!(url_carries_userinfo(&parse("http://user@h.example/")));
        assert!(url_carries_userinfo(&parse("http://:pass@h.example/")));
    }

    #[test]
    fn a_rendered_credential_header_is_marked_sensitive() {
        // `set_sensitive` is what keeps the credential out of reqwest's
        // `Debug` output and out of HPACK's shared index. Nothing else in the
        // suite fails if that call is deleted.
        for credential in [
            credentials::HttpCredential::Bearer(credentials::SecretText::new("tok".into())),
            credentials::HttpCredential::Basic {
                username: credentials::SecretText::new("u".into()),
                password: credentials::SecretText::new("p".into()),
            },
        ] {
            let value = credential_header(&credential).unwrap();
            assert!(
                value.is_sensitive(),
                "the Authorization value must be marked sensitive"
            );
            assert!(
                !format!("{value:?}").contains("tok") && !format!("{value:?}").contains("dTpw"),
                "a sensitive HeaderValue must not Debug-print its bytes"
            );
        }
    }

    #[test]
    fn response_headers_that_describe_the_credential_are_not_republished() {
        // `system_metadata` crosses to callers who may be less privileged
        // than the connection's credential, so an origin's session and
        // challenge material must not ride out with the object's.
        let metadata = headers_to_metadata(HashMap::from([
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Set-Cookie".to_string(), "session=abc123".to_string()),
            ("set-cookie2".to_string(), "session=abc123".to_string()),
            ("WWW-Authenticate".to_string(), "Basic realm=x".to_string()),
            ("Authentication-Info".to_string(), "nextnonce=1".to_string()),
            ("Proxy-Authenticate".to_string(), "Basic".to_string()),
            ("authorization".to_string(), "Bearer tok".to_string()),
            ("x-vendor-id".to_string(), "keep-me".to_string()),
        ]));
        let mut kept: Vec<&str> = metadata.keys().map(String::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, ["Content-Type", "x-vendor-id"]);
    }

    #[tokio::test]
    async fn reqwest_error_message_carries_no_request_url() {
        // The bound endpoint closes without an HTTP response and keeps its port owned.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();

        let backend = HttpBackend::new();
        let address =
            address::parse(&format!("http://127.0.0.1:{port}/obj.bin?api_key=sekret")).unwrap();
        let err = backend
            .stat(target(address), StatOptions::default(), None)
            .await
            .expect_err("a connection closed before any HTTP response must fail");

        // `api_key` is not in `REDACTED_QUERY_KEYS`, so `redact_url` leaves it
        // alone; the whole URL has to go instead.
        assert!(
            !err.message().contains("sekret") && !err.message().contains("127.0.0.1"),
            "reqwest error message carried the request URL: {}",
            err.message()
        );
    }

    #[test]
    fn parse_default_headers_accepts_safe_headers() {
        let map = parse_default_headers(Some("X-User=alice,X-Tenant=corp")).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map.get("x-user").unwrap().to_str().unwrap(), "alice");
    }

    /// A fragment in `root_url` is an error at load, not a silent strip.
    ///
    /// `address::parse` would drop it — a fragment is client-side and never
    /// reaches a server — and dropping a component the operator wrote is
    /// exactly what has to fail loudly. The refusal is in `config_url`, which
    /// reads the raw string, because after the parse there is nothing left to
    /// see.
    ///
    /// The same `root_url` without the fragment loads, so the refusal is about
    /// the fragment and not about the address.
    #[test]
    fn a_fragment_in_root_url_is_refused_rather_than_stripped() {
        let instantiate = |root: &str| {
            let req = ConnectionRequest {
                backend_kind: "http".into(),
                config: HashMap::from([(
                    "root_url".to_string(),
                    ConfigValue::String(root.to_string()),
                )]),
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            };
            futures::executor::block_on(HttpBackendFactory.instantiate(
                &req,
                None,
                &Default::default(),
            ))
        };

        let Err(err) = instantiate("http://example.com/path#frag") else {
            panic!("a fragment-bearing root_url must be refused");
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("fragment"), "{}", err.message());

        let Ok(backend) = instantiate("http://example.com/path") else {
            panic!("the same root without a fragment must load");
        };
        let root = backend
            .address_roots
            .first()
            .expect("one published root")
            .address
            .clone();
        assert_eq!(root.as_str(), "http://example.com/path");
    }

    fn chain(urls: &[&str]) -> Vec<Url> {
        urls.iter().map(|u| address::parse(u).unwrap()).collect()
    }

    /// The scope decides where a hop may go and nothing else. A hop that
    /// changes scheme, host or port is no special case for any of them: what
    /// it carries is decided by the loop, so no scope refuses a hop to
    /// cleartext to keep a credential off it.
    #[test]
    fn the_follow_scope_alone_decides_where_a_hop_may_go() {
        let any = FollowScope::AnyOrigin;
        let same = FollowScope::SameOrigin;
        let listed = FollowScope::AllowList(vec!["cdn.example".into(), "127.0.0.1".into()]);
        for (from, to, any_follows, same_follows, listed_follows) in [
            (
                "https://h.example/a",
                "https://h.example/b",
                true,
                true,
                false,
            ),
            (
                "https://h.example/a",
                "https://cdn.example/b",
                true,
                false,
                true,
            ),
            (
                "https://h.example/a",
                "http://cdn.example/b",
                true,
                false,
                true,
            ),
            (
                "https://h.example/a",
                "http://h.example/a",
                true,
                false,
                false,
            ),
            (
                "https://h.example/a",
                "https://h.example:8443/a",
                true,
                false,
                false,
            ),
            (
                "https://h.example/a",
                "https://other.example/b",
                true,
                false,
                false,
            ),
            (
                "http://127.0.0.1:8080/a",
                "http://cdn.example/b",
                true,
                false,
                true,
            ),
            (
                "http://127.0.0.1:8080/a",
                "https://cdn.example/b",
                true,
                false,
                true,
            ),
            (
                "http://127.0.0.1:8080/a",
                "http://127.0.0.1:9090/b",
                true,
                false,
                true,
            ),
            (
                "http://127.0.0.1:8080/a",
                "http://127.0.0.1:8080/b",
                true,
                true,
                true,
            ),
        ] {
            let next = address::parse(to).unwrap();
            for (scope, follows) in [
                (&any, any_follows),
                (&same, same_follows),
                (&listed, listed_follows),
            ] {
                assert_eq!(
                    redirect_is_allowed(&chain(&[from]), &next, scope, false),
                    follows,
                    "{from} -> {to} under {}",
                    redirect_policy_name(Some(scope))
                );
            }
        }
    }

    #[test]
    fn a_redirect_chain_is_capped() {
        // The client follows nothing by itself, so without the cap a redirect
        // cycle spins until the request timeout.
        let next = address::parse("https://h.example/").unwrap();
        // Fixed lengths, not `MAX_REDIRECT_HOPS ± 1`: deriving the input from
        // the constant asserts only that the cap equals itself, and setting
        // the constant to 1 — which breaks ordinary multi-hop redirects —
        // would leave that green.
        assert_eq!(MAX_REDIRECT_HOPS, 10, "the documented hop budget");
        let chain_of = |n: usize| -> Vec<Url> { std::iter::repeat_n(next.clone(), n).collect() };
        for scope in [FollowScope::AnyOrigin, FollowScope::SameOrigin] {
            assert!(redirect_is_allowed(&chain_of(1), &next, &scope, false));
            assert!(redirect_is_allowed(&chain_of(10), &next, &scope, false));
            assert!(!redirect_is_allowed(&chain_of(11), &next, &scope, false));
            // An empty chain is not a redirect at all.
            assert!(!redirect_is_allowed(&[], &next, &scope, false));
        }
    }

    #[test]
    fn same_origin_scope_compares_the_preceding_hop() {
        let scope = FollowScope::SameOrigin;
        assert!(redirect_is_allowed(
            &chain(&["https://h.example/a"]),
            &address::parse("https://h.example/b").unwrap(),
            &scope,
            false,
        ));
        assert!(!redirect_is_allowed(
            &chain(&["https://h.example/a"]),
            &address::parse("https://other.example/b").unwrap(),
            &scope,
            false,
        ));
        // Two hops, where the chain's first and last elements disagree: a
        // comparison against `previous.first()` would allow the return hop to
        // the original origin even though the preceding hop is elsewhere.
        assert!(!redirect_is_allowed(
            &chain(&["https://h.example/a", "https://other.example/b"]),
            &address::parse("https://h.example/c").unwrap(),
            &scope,
            false,
        ));
    }

    /// The credential probe stays on the root's origin whatever the scope:
    /// an answer from another origin was given without the credential.
    #[test]
    fn the_probe_follows_no_hop_that_leaves_the_origin() {
        for scope in [
            FollowScope::AnyOrigin,
            FollowScope::AllowList(vec!["cdn.example".into(), "h.example".into()]),
        ] {
            assert!(redirect_is_allowed(
                &chain(&["https://h.example/files"]),
                &address::parse("https://h.example/files/").unwrap(),
                &scope,
                true,
            ));
            for elsewhere in [
                "https://cdn.example/files/",
                "http://h.example/files/",
                "https://h.example:8443/files/",
            ] {
                assert!(
                    !redirect_is_allowed(
                        &chain(&["https://h.example/files"]),
                        &address::parse(elsewhere).unwrap(),
                        &scope,
                        true,
                    ),
                    "{elsewhere}"
                );
            }
        }
    }

    #[test]
    fn a_refused_redirect_names_the_status_and_the_policy() {
        for policy in ["none", "same_origin", "allow_list"] {
            let err = redirect_refused_error(307, RedirectRefusal(policy));
            assert_eq!(err.code(), ErrorCode::Unsupported);
            assert_eq!(
                err.message(),
                format!("HTTP 307 redirect refused by the connection's redirect_policy '{policy}'")
            );
            assert_eq!(
                err.next_action(),
                Some(
                    "to follow it, set redirect_policy to 'any_origin' (the default), or to \
                     'allow_list' with the destination host in redirect_allow_hosts; a \
                     redirect to another origin never carries this connection's credentials"
                )
            );
        }

        assert_eq!(redirect_policy_name(None), "none");
        assert_eq!(
            redirect_policy_name(Some(&FollowScope::AnyOrigin)),
            "any_origin"
        );
        assert_eq!(
            redirect_policy_name(Some(&FollowScope::SameOrigin)),
            "same_origin"
        );
        assert_eq!(
            redirect_policy_name(Some(&FollowScope::AllowList(Vec::new()))),
            "allow_list"
        );
    }

    #[test]
    fn redirect_scope_rejects_unknown() {
        let err = redirect_scope("invalid-mode", None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "unknown HTTP redirect_policy 'invalid-mode' (expected 'any_origin', \
             'same_origin', 'allow_list', 'none')"
        );
    }

    #[test]
    fn redirect_scope_accepts_every_documented_policy() {
        assert!(redirect_scope("none", None).expect("none").is_none());
        for policy in ["any_origin", "same_origin", "allow_list"] {
            let scope = redirect_scope(policy, Some("a.example.com,b.example.com"))
                .unwrap_or_else(|error| panic!("{policy}: {error:?}"));
            assert_eq!(redirect_policy_name(scope.as_ref()), policy);
        }
    }

    #[test]
    fn credentialed_origin_requires_https_or_literal_ipv4_loopback() {
        let bearer = SecretBytes(b"access-token".to_vec());
        assert!(
            validate_credentialed_origin(
                &Url::parse("https://objects.example/item").unwrap(),
                Some(&bearer),
            )
            .is_ok()
        );
        assert!(
            validate_credentialed_origin(
                &Url::parse("http://127.0.0.1:8080/item").unwrap(),
                Some(&bearer),
            )
            .is_ok()
        );
        for address in ["http://objects.example/item", "http://localhost:8080/item"] {
            assert_eq!(
                validate_credentialed_origin(&Url::parse(address).unwrap(), Some(&bearer))
                    .unwrap_err()
                    .code(),
                ErrorCode::PermissionDenied,
            );
        }
        assert!(
            validate_credentialed_origin(
                &Url::parse("http://objects.example/item").unwrap(),
                None,
            )
            .is_ok(),
            "anonymous HTTP retains its existing cleartext behavior"
        );
    }

    #[tokio::test]
    async fn resolved_credential_reference_is_backend_scoped_and_requires_principal() {
        ovstorage::init_auth_substrate(None).unwrap();
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let address = Url::parse("https://objects.example/item").unwrap();

        let mut wrong_backend = Request::new(ReadRequest {
            address: address.clone(),
            options: ReadOptions::default(),
        });
        ovstorage_plugin::ext::insert_resolved_oauth_credential(
            &mut wrong_backend.extensions,
            &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
                backend_kind: "s3".into(),
                keyring_handle: "oauth/provider".into(),
            },
        )
        .unwrap();
        assert_eq!(
            layer.read(wrong_backend, None).await.unwrap_err().code(),
            ErrorCode::InvalidArgument,
        );

        let mut missing_principal = Request::new(ReadRequest {
            address,
            options: ReadOptions::default(),
        });
        ovstorage_plugin::ext::insert_resolved_oauth_credential(
            &mut missing_principal.extensions,
            &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
                backend_kind: "http".into(),
                keyring_handle: "oauth/provider".into(),
            },
        )
        .unwrap();
        assert_eq!(
            layer
                .read(missing_principal, None)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::CredentialUnavailable,
        );

        let mut direct_host_forgery = Request::new(ReadRequest {
            address: Url::parse("https://objects.example/item").unwrap(),
            options: ReadOptions::default(),
        });
        direct_host_forgery
            .extensions
            .insert(ovstorage_plugin::ext::PRINCIPAL_ID, b"victim".to_vec());
        ovstorage_plugin::ext::insert_resolved_oauth_credential(
            &mut direct_host_forgery.extensions,
            &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
                backend_kind: "http".into(),
                keyring_handle: "oauth/provider".into(),
            },
        )
        .unwrap();
        assert_eq!(
            layer
                .read(direct_host_forgery, None)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::PermissionDenied,
            "a direct host cannot forge broker-minted keyring context",
        );
    }

    #[test]
    fn map_status_412_with_headers_carries_identity_context() {
        let mut headers = HashMap::new();
        headers.insert("etag".to_string(), "\"new-etag\"".to_string());
        let err = map_status(412, Some(&headers));
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        match err.context() {
            Some(ErrorContext::Identity { new_etag }) => {
                assert_eq!(new_etag.as_deref(), Some("new-etag"));
            }
            other => panic!("expected Identity context, got {other:?}"),
        }
    }

    #[test]
    fn identity_from_headers_normalizes_etag_and_preserves_strength() {
        let mut headers = HashMap::new();
        headers.insert("etag".into(), "W/\"weak\"".into());
        let identity = identity_from_headers(&headers, None, None);
        assert_eq!(identity.etag.as_deref(), Some("weak"));
        assert_eq!(identity.etag_strength, EtagStrength::Weak);

        headers.insert("etag".into(), "  \"strong\"  ".into());
        let identity = identity_from_headers(&headers, None, None);
        assert_eq!(identity.etag.as_deref(), Some("strong"));
        assert_eq!(identity.etag_strength, EtagStrength::Strong);

        headers.insert("etag".into(), "bare".into());
        let identity = identity_from_headers(&headers, None, None);
        assert_eq!(identity.etag.as_deref(), Some("bare"));
        assert_eq!(identity.etag_strength, EtagStrength::Unspecified);

        headers.remove("etag");
        let identity = identity_from_headers(&headers, None, None);
        assert_eq!(identity.etag, None);
        assert_eq!(identity.etag_strength, EtagStrength::Unspecified);
    }

    #[tokio::test]
    async fn stat_etag_round_trips_through_if_match() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let fixture_requests = requests.clone();
        let fixture = spawn_http_fixture(move || {
            for (index, (mut stream, request)) in
                incoming_http_requests(&listener).take(3).enumerate()
            {
                let raw = std::str::from_utf8(&request).unwrap();
                fixture_requests.lock().unwrap().push(raw.to_owned());
                let response = if index < 2 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"abc\"\r\nConnection: close\r\n\r\nhello"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"café\"\r\nConnection: close\r\n\r\nnewer"
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let backend = HttpBackend::new();
        let stat = backend
            .stat(
                target(address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap()),
                StatOptions::default(),
                None,
            )
            .await
            .unwrap();
        let etag = stat.etag.clone().expect("etag");
        assert_eq!(etag, "abc", "SPI etag is the unquoted opaque token");
        assert_eq!(stat.etag_strength, EtagStrength::Strong);
        let (bytes, info) = buffer_read(
            backend
                .read(
                    target(address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap()),
                    ReadOptions {
                        if_match: Some(etag.clone()),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(&bytes[..], b"hello");
        assert_eq!(info.etag.as_deref(), Some("abc"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);

        let err = backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap()),
                ReadOptions {
                    if_match: Some(etag),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("café".into()),
            })
        );
        fixture.join().unwrap();
        assert!(requests.lock().unwrap().iter().all(|request| {
            !request
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("if-match:"))
        }));
    }

    #[tokio::test]
    async fn pinned_read_rejects_a_non_utf8_response_etag() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            assert!(request.starts_with(b"GET "));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nETag: \"caf\xe9\"\r\nContent-Length: 5\r\n\
                      Connection: close\r\n\r\nhello",
                )
                .unwrap();
        });

        let url = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();
        let err = HttpBackend::new()
            .read(
                target(url),
                ReadOptions {
                    if_match: Some("abc".into()),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity { new_etag: None })
        );
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn pinned_read_accepts_a_get_response_without_an_etag() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = spawn_http_fixture(move || {
            for (index, (mut stream, request)) in
                incoming_http_requests(&listener).take(2).enumerate()
            {
                let headers = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\
                               Last-Modified: Tue, 15 Nov 1994 12:45:26 GMT\r\nConnection: close\r\n";
                let response = if index == 0 {
                    assert!(request.starts_with(b"HEAD "));
                    format!("{headers}ETag: \"abc\"\r\n\r\n")
                } else {
                    assert!(request.starts_with(b"GET "));
                    format!("{headers}\r\nhello")
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let backend = HttpBackend::new();
        let url = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();
        let stat = backend
            .stat(target(url.clone()), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(stat.etag.as_deref(), Some("abc"));
        let (bytes, info) = buffer_read(
            backend
                .read(
                    target(url),
                    ReadOptions {
                        if_match: Some("abc".into()),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(&bytes[..], b"hello");
        assert!(info.etag.is_none());
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
        assert_eq!(info.size, Some(5));
        assert!(info.mtime.is_some());
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn weak_origin_etag_round_trips_through_if_match() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let fixture_requests = requests.clone();
        let fixture = spawn_http_fixture(move || {
            for (index, (mut stream, request)) in
                incoming_http_requests(&listener).take(3).enumerate()
            {
                let raw = std::str::from_utf8(&request).unwrap();
                fixture_requests.lock().unwrap().push(raw.to_owned());
                let response = if index < 2 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: W/\"abc\"\r\nConnection: close\r\n\r\nhello"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: W/\"changed\"\r\nConnection: close\r\n\r\nnewer"
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let backend = HttpBackend::new();
        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();
        let stat = backend
            .stat(target(addr.clone()), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(stat.etag.as_deref(), Some("abc"));
        assert_eq!(stat.etag_strength, EtagStrength::Weak);

        let (bytes, info) = buffer_read(
            backend
                .read(
                    target(addr.clone()),
                    ReadOptions {
                        if_match: stat.etag.clone(),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"hello");
        assert_eq!(info.etag.as_deref(), Some("abc"));
        assert_eq!(info.etag_strength, EtagStrength::Weak);

        let err = backend
            .read(
                target(addr),
                ReadOptions {
                    if_match: stat.etag,
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("changed".into()),
            })
        );
        fixture.join().unwrap();
        assert!(requests.lock().unwrap().iter().all(|request| {
            !request
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("if-match:"))
        }));
    }

    #[test]
    fn map_status_412_without_etag_carries_identity_context() {
        let empty_headers = HashMap::new();
        for headers in [None, Some(&empty_headers)] {
            let err = map_status(412, headers);
            assert_eq!(err.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                err.context(),
                Some(&ErrorContext::Identity { new_etag: None })
            );
        }
    }

    #[test]
    fn map_status_401_is_auth_required_with_context() {
        let err = map_status(401, None);
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth {
                reason, expired_at, ..
            }) => {
                assert_eq!(reason.as_deref(), Some("http_unauthorized"));
                assert!(expired_at.is_none());
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    #[test]
    fn map_status_429_is_retryable_resource_exhausted() {
        let err = map_status(429, None);
        assert_eq!(err.code(), ErrorCode::ResourceExhausted);
        assert!(err.code().retryable());
    }

    #[test]
    fn head_refused_requires_the_matching_status_code_and_message() {
        assert!(head_refused(&map_status(403, None)));
        assert!(head_refused(&map_status(405, None)));
        assert!(!head_refused(&map_status(501, None)));
        assert!(!head_refused(&Error::new(
            ErrorCode::Unsupported,
            HTTP_FORBIDDEN
        )));
        assert!(!head_refused(&Error::new(
            ErrorCode::PermissionDenied,
            HTTP_METHOD_NOT_ALLOWED
        )));
    }

    #[test]
    fn map_status_403_is_permission_denied_no_context() {
        let err = map_status(403, None);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.context().is_none());
    }

    #[test]
    fn check_identity_mismatch_reports_precondition_failed_with_identity_context() {
        let err = check_etag("old", br#""new""#).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        match err.context() {
            Some(ErrorContext::Identity { new_etag }) => {
                assert_eq!(new_etag.as_deref(), Some("new"));
            }
            other => panic!("expected Identity context, got {other:?}"),
        }
    }

    fn instantiate_backend(config: HashMap<String, ConfigValue>) -> InstantiatedBackend {
        let factory = HttpBackendFactory;
        let req = ConnectionRequest {
            backend_kind: "http".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        };
        futures::executor::block_on(factory.instantiate(&req, None, &Default::default())).unwrap()
    }

    fn config_of(pairs: &[(&str, &str)]) -> HashMap<String, ConfigValue> {
        pairs
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_string(),
                    ConfigValue::String((*value).to_string()),
                )
            })
            .collect()
    }

    fn credential_bundle(pairs: &[(&str, &str)]) -> SecretBundle {
        let mut bundle = SecretBundle::default();
        for (key, value) in pairs {
            bundle.fields.insert(
                (*key).to_string(),
                SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
            );
        }
        bundle
    }

    /// A credentialed `instantiate` probes the origin, so — unlike
    /// [`instantiate_backend`] — this must be awaited inside the test's tokio
    /// runtime rather than driven by `futures::executor::block_on`, which
    /// provides no reactor for the probe's HTTP client.
    async fn instantiate_with_credentials(
        config: HashMap<String, ConfigValue>,
        credentials: SecretBundle,
    ) -> Result<InstantiatedBackend> {
        HttpBackendFactory
            .instantiate(
                &ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
                None,
                &Default::default(),
            )
            .await
    }

    /// `InstantiatedBackend` has no `Debug`, so `expect_err` is unavailable.
    async fn instantiate_rejected(
        config: HashMap<String, ConfigValue>,
        credentials: SecretBundle,
        why: &str,
    ) -> Error {
        match instantiate_with_credentials(config, credentials).await {
            Ok(_) => panic!("{why}"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn instantiate_rejects_a_malformed_credential_bundle() {
        for pairs in [
            // An unknown key: the caller named a field this build does not
            // know, and silently authenticating with less is worse than a
            // refusal.
            vec![("aws_access_key_id", "AKIA")],
            // Half a pair. An empty *value* is a different matter — RFC 7617
            // allows one empty half — but an absent key is not a credential.
            vec![("username", "u")],
            // Both halves empty authenticates as nobody.
            vec![("username", ""), ("password", "")],
            // Two shapes at once: there is no rule for which would win.
            vec![("bearer_token", "tok"), ("username", "u")],
        ] {
            let err = instantiate_with_credentials(
                config_of(&[("root_url", "https://origin.example/")]),
                credential_bundle(&pairs),
            )
            .await
            .err()
            .expect("a malformed credential bundle must fail the connection");
            assert_eq!(
                err.code(),
                ErrorCode::InvalidArgument,
                "bundle {pairs:?} was not rejected"
            );
        }
    }

    #[tokio::test]
    async fn a_credential_reaches_both_request_builders_and_the_probe() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        for (pairs, expected) in [
            (vec![("bearer_token", "tok")], "Bearer tok"),
            (vec![("username", "u"), ("password", "p")], "Basic dTpw"),
            // An API key as the user-id with no password: `base64("key:")`.
            (
                vec![("username", "key"), ("password", "")],
                "Basic a2V5Og==",
            ),
        ] {
            let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "hello"));
            let instance = instantiate_with_credentials(
                config_of(&[("root_url", server.endpoint())]),
                credential_bundle(&pairs),
            )
            .await
            .expect("a credentialed loopback connection is accepted");

            let object = address::parse(&format!("{}/obj.bin", server.endpoint())).unwrap();
            let resolved = ResolvedTarget {
                backend_id: instance.backend_id.clone(),
                resolved_address: object,
            };
            // Whole-object read and `stat` go through two *different* request
            // builders; a single-path assertion would pass while the default
            // read path sent nothing.
            let read = instance
                .backend
                .read(resolved.clone(), ReadOptions::default(), None)
                .await
                .unwrap();
            let (bytes, _) = buffer_read(read).await;
            assert_eq!(bytes, b"hello");
            instance
                .backend
                .stat(resolved, StatOptions::default(), None)
                .await
                .unwrap();

            let requests = server.requests();
            assert_eq!(
                requests.len(),
                3,
                "expected probe + read + stat, got {requests:?}"
            );
            // Request 1 is the probe on the root, so the read and stat
            // assertions below cannot be satisfied by the probe's header.
            assert!(
                requests[0].starts_with("HEAD / "),
                "first request must be the root probe: {:?}",
                requests[0]
            );
            assert!(requests[1].starts_with("GET /obj.bin "));
            assert!(requests[2].starts_with("HEAD /obj.bin "));
            for (index, raw) in requests.iter().enumerate() {
                assert!(
                    request_has_header(raw, "authorization", expected),
                    "request {index} carried no '{expected}': {raw:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_probe_records_what_it_learned() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        // An anonymous connection is not probed at all, and must not claim one.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "hi"));
        let anonymous = instantiate_with_credentials(
            config_of(&[("root_url", server.endpoint())]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            anonymous.auth_state,
            ConnectionAuthState::Anonymous
        ));
        assert!(anonymous.probed_at.is_none());
        assert_eq!(server.hits(), 0, "an anonymous add must not reach the wire");

        // The origin answered and did not refuse the credential.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "hi"));
        let ok = instantiate_with_credentials(
            config_of(&[("root_url", server.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(matches!(
            ok.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        assert!(ok.probed_at.is_some());

        // 403 registers, but claims nothing. A bad token and a
        // correctly-scoped one that cannot read the root are indistinguishable
        // from the status alone, and a HEAD carries no body to discriminate
        // with.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("403 Forbidden", ""));
        let scoped = instantiate_with_credentials(
            config_of(&[("root_url", server.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .expect("403 must not fail the connection");
        // The note names the status: it is the operator's only handle on
        // which of `403`, `404`, `405`, `429` or `503` they are looking at,
        // and `print_success` shows this string verbatim.
        match &scoped.auth_state {
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::Unknown { details },
                ..
            } => assert!(
                details.contains("403"),
                "the unproven note dropped the observed status: {details}"
            ),
            other => panic!("403 is not evidence either way, got {other:?}"),
        }

        // 401 is a refusal. The connection still registers — the probe records
        // what it learned, it does not decide whether the host may boot — but
        // it says so.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
        let refused = instantiate_with_credentials(
            config_of(&[("root_url", server.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .expect("a refused credential must not fail the add");
        match &refused.auth_state {
            ConnectionAuthState::AuthFailed { error, attempts } => {
                assert_eq!(error.code(), ErrorCode::AuthRequired);
                assert_eq!(*attempts, 1);
            }
            other => panic!("expected AuthFailed, got {other:?}"),
        }
        assert!(refused.probed_at.is_some(), "the probe did reach the wire");

        // No HTTP response at all: nothing was learned, so nothing is claimed.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        let unreachable = instantiate_with_credentials(
            config_of(&[("root_url", &format!("http://127.0.0.1:{port}/"))]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .expect("an unreachable origin must not fail the add");
        assert!(matches!(
            unreachable.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ));
        assert!(
            unreachable.probed_at.is_none(),
            "last_probed must not claim a probe that never reached an origin"
        );
    }

    /// The assertions above are on the private carrier. This one is on the
    /// public `Connection.last_probed` that callers actually see, so
    /// re-wiring it back to an unconditional `Some(now)` cannot pass.
    #[tokio::test]
    async fn last_probed_is_published_only_when_a_probe_reached_an_origin() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let _ = ovstorage::init_auth_substrate(None);
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();

        let add = async |root_url: String, credentials: SecretBundle| {
            layer
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "http".into(),
                        connection: ConnectionRequest {
                            backend_kind: "http".into(),
                            config: HashMap::from([(
                                "root_url".into(),
                                ConfigValue::String(root_url),
                            )]),
                            credentials,
                            persist: false,
                            display_name: None,
                        },
                    }),
                    None,
                )
                .await
        };

        // Anonymous: no probe is made at all.
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let anonymous = add(origin.endpoint().to_string(), SecretBundle::default())
            .await
            .unwrap();
        assert!(
            anonymous.last_probed.is_none(),
            "an unprobed connection must publish no probe time"
        );

        // Credentialed against a live origin: a probe landed.
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let probed = add(
            origin.endpoint().to_string(),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(
            probed.last_probed.is_some(),
            "a probe that reached an origin must publish its time"
        );

        // A connection closed without an HTTP response yields no probe time.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        let unreachable = add(
            format!("http://127.0.0.1:{port}/"),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(
            unreachable.last_probed.is_none(),
            "a probe that never reached an origin must publish no time"
        );
    }

    #[tokio::test]
    async fn the_probe_claims_authentication_only_on_positive_evidence() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        // A same-origin hop is followed, because the transport keeps
        // `Authorization` across it — so the chain stays attributable and a
        // 401 behind `301 /files -> /files/` is a real refusal.
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(
                CannedHttpResponse::new("301 Moved Permanently", "")
                    .with_header("Location", "/files/"),
            ),
            Some(CannedHttpResponse::new("401 Unauthorized", "")),
        ]);
        let followed = instantiate_with_credentials(
            config_of(&[("root_url", origin.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(
            matches!(followed.auth_state, ConnectionAuthState::AuthFailed { .. }),
            "a same-origin hop stays attributable, got {:?}",
            followed.auth_state
        );
        assert_eq!(origin.hits(), 2, "the same-origin hop is followed");

        // The mirror image, and the reason a 2xx alone is not evidence: an
        // origin that bounces an unaccepted credential to its sign-in page
        // answers 200 from a different address. The hop is same-origin, so
        // the transport carries `Authorization` across it and nothing but the
        // landing address separates this from an honoured credential.
        let login = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("302 Found", "").with_header("Location", "/login/")),
            Some(CannedHttpResponse::new("200 OK", "sign in")),
        ]);
        let diverted = instantiate_with_credentials(
            config_of(&[("root_url", login.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert_eq!(login.hits(), 2, "the same-origin hop is followed");
        assert!(
            matches!(
                diverted.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "a 2xx from somewhere other than root_url is not evidence, got {:?}",
            diverted.auth_state
        );

        // And the trailing-slash normalization the probe follows on purpose
        // still lands on root_url, so it stays positive evidence.
        let normalized = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("301 Moved Permanently", "").with_header("Location", "/")),
            Some(CannedHttpResponse::new("200 OK", "")),
        ]);
        let slash = instantiate_with_credentials(
            config_of(&[("root_url", normalized.endpoint().trim_end_matches('/'))]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(
            matches!(slash.auth_state, ConnectionAuthState::Authenticated { .. }),
            "a trailing-slash hop lands on the same resource, got {:?}",
            slash.auth_state
        );
        // The premise the whole design rests on: the credential survives that
        // hop. Without this the 401 above would be unattributable and the
        // `AuthFailed` verdict wrong.
        let seen = origin.requests();
        assert!(
            request_has_header(&seen[1], "authorization", "Bearer tok"),
            "the credential must survive a same-origin hop: {}",
            seen[1]
        );

        // Anything that is neither an acceptance nor a refusal claims nothing.
        // `Authenticated` requires positive evidence; it is not the fallthrough.
        for status in [
            "302 Found",
            "403 Forbidden",
            "404 Not Found",
            "503 Service Unavailable",
        ] {
            let server = ScriptedHttpServer::spawn(
                CannedHttpResponse::new(status, "")
                    .with_header("Location", "https://elsewhere.invalid/"),
            );
            let instance = instantiate_with_credentials(
                config_of(&[("root_url", server.endpoint())]),
                credential_bundle(&[("bearer_token", "tok")]),
            )
            .await
            .unwrap();
            assert!(
                matches!(
                    instance.auth_state,
                    ConnectionAuthState::AwaitingAuth {
                        reason: AuthReason::Unknown { .. },
                        ..
                    }
                ),
                "{status} establishes nothing, got {:?}",
                instance.auth_state
            );
        }

        // A `2xx` is the only class that shows the credential being honoured.
        let served = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "ok"));
        let instance = instantiate_with_credentials(
            config_of(&[("root_url", served.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert!(matches!(
            instance.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
    }

    #[tokio::test]
    async fn the_probe_never_follows_a_hop_the_data_path_would_refuse() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        // With `redirect_policy = "none"` an ordinary read surfaces the 3xx as
        // `Unsupported`, so a probe that followed it would report a working,
        // authenticated connection whose every read fails. The probe's follow
        // set is the configured policy intersected with same-origin, so it
        // stops here too and claims nothing.
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "").with_header("Location", "/moved/"),
        );
        let instance = instantiate_with_credentials(
            config_of(&[("root_url", origin.endpoint()), ("redirect_policy", "none")]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        assert_eq!(origin.hits(), 1, "the probe must not follow the hop");
        assert!(
            matches!(
                instance.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "a hop the data path refuses proves nothing, got {:?}",
            instance.auth_state
        );

        // And the data path does refuse it, which is what makes the probe's
        // verdict consistent with what reads will do.
        let err = instance
            .backend
            .stat(
                ResolvedTarget {
                    backend_id: instance.backend_id.clone(),
                    resolved_address: address::parse(&format!("{}/obj.bin", origin.endpoint()))
                        .unwrap(),
                },
                StatOptions::default(),
                None,
            )
            .await
            .expect_err("redirect_policy = none surfaces the 3xx");
        assert_eq!(err.code(), ErrorCode::Unsupported);
        assert_eq!(
            err.message(),
            "HTTP 302 redirect refused by the connection's redirect_policy 'none'"
        );
    }

    #[tokio::test]
    async fn the_probe_does_not_cross_an_origin_the_data_path_is_allowed_to() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        // The default policy and `allow_list` both let the DATA path leave
        // the origin. The credential stays behind, so a verdict from the far
        // end would be an answer given without it, about a different origin
        // than the configured root. The probe's follow set is intersected
        // with same-origin for exactly this, and nothing else in the suite
        // reaches that intersection: the other probe tests use `same_origin`
        // (where the scope already stops the hop) or `none` (which
        // short-circuits before the scope is consulted).
        for policy in [
            vec![],
            vec![
                ("redirect_policy", "allow_list"),
                ("redirect_allow_hosts", "127.0.0.1"),
            ],
        ] {
            let destination =
                ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
            let origin = ScriptedHttpServer::spawn(
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", format!("{}/moved.bin", destination.endpoint())),
            );
            let mut config = vec![("root_url", origin.endpoint())];
            config.extend(policy.iter().copied());
            let instance = instantiate_with_credentials(
                config_of(&config),
                credential_bundle(&[("bearer_token", "tok")]),
            )
            .await
            .unwrap();

            assert_eq!(
                destination.hits(),
                0,
                "{policy:?}: the probe must not leave the origin: {:?}",
                destination.requests()
            );
            assert!(
                matches!(
                    instance.auth_state,
                    ConnectionAuthState::AwaitingAuth { .. }
                ),
                "{policy:?}: a cross-origin answer proves nothing about the configured root, \
                 got {:?}",
                instance.auth_state
            );

            // The data path is still allowed to follow it — the intersection
            // narrows the probe, not the connection.
            instance
                .backend
                .stat(
                    ResolvedTarget {
                        backend_id: instance.backend_id.clone(),
                        resolved_address: address::parse(&format!("{}/obj.bin", origin.endpoint()))
                            .unwrap(),
                    },
                    StatOptions::default(),
                    None,
                )
                .await
                .unwrap_or_else(|error| panic!("{policy:?}: the data path follows: {error:?}"));
            assert_eq!(
                destination.hits(),
                1,
                "{policy:?}: the data path did follow it"
            );
            // The origin received the connection's bearer and the other
            // origin did not: a followed hop is not a credential recipient,
            // allow-listed or not.
            assert!(
                origin.requests().iter().all(|raw| {
                    ovstorage_plugin_test::request_has_header(raw, "authorization", "Bearer tok")
                }),
                "{policy:?}: {:?}",
                origin.requests()
            );
            assert!(
                destination.requests().iter().all(|raw| {
                    !raw.to_ascii_lowercase().contains("authorization") && !raw.contains("tok")
                }),
                "{policy:?}: another origin must not receive the connection's bearer: {:?}",
                destination.requests()
            );
        }
    }

    /// A configured connection built on `resolver`, through the same path
    /// `instantiate` takes: the root's own host is exempted, nothing else.
    async fn instantiate_configured_resolving(
        config: HashMap<String, ConfigValue>,
        credentials: SecretBundle,
        resolver: crate::fallback::MetadataRefusingResolver,
    ) -> Result<InstantiatedBackend> {
        HttpBackendFactory
            .instantiate_configured(
                &ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
                None,
                resolver,
                &Default::default(),
            )
            .await
    }

    /// A connection follows redirects to other origins by default, so the
    /// host it dials is a server's choice. The literal check judges a
    /// `Location` as written; a name that resolves to an instance-metadata
    /// address is refused by the direct client's resolver, before any
    /// connection, on a connection that leaves `redirect_policy` at its
    /// default.
    ///
    /// The connection is credentialed and its root is loopback, so its
    /// client takes no ambient proxy: a proxied hop would be resolved by the
    /// proxy and never reach the resolver under test.
    #[tokio::test]
    async fn a_default_connection_refuses_a_redirect_to_a_name_that_resolves_to_instance_metadata()
    {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let redirect = || {
            Some(CannedHttpResponse::new("302 Found", "").with_header(
                "Location",
                "http://metadata.attacker.test/latest/meta-data/iam/security-credentials/",
            ))
        };
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            // The bring-up credential probe.
            Some(CannedHttpResponse::new("200 OK", "")),
            redirect(),
            redirect(),
        ]);
        let resolver = crate::fallback::MetadataRefusingResolver::from_table(vec![(
            "metadata.attacker.test",
            "169.254.169.254:80".parse().unwrap(),
        )]);
        let instance = instantiate_configured_resolving(
            config_of(&[("root_url", origin.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
            resolver,
        )
        .await
        .unwrap();
        let target = || ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("{}/obj.bin", origin.endpoint())).unwrap(),
        };
        let stat = instance
            .backend
            .stat(target(), StatOptions::default(), None)
            .await
            .expect_err("the hop must be refused");
        let read = match instance
            .backend
            .read(target(), ReadOptions::default(), None)
            .await
        {
            Ok(_) => panic!("the hop must be refused on a read"),
            Err(error) => error,
        };
        for (op, error) in [("stat", stat), ("read", read)] {
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "{op}: {error:?}");
            assert!(
                error.message().contains("metadata.attacker.test")
                    && !error.message().contains("security-credentials"),
                "{op}: the refusal names the host only: {}",
                error.message()
            );
        }
        assert_eq!(
            origin.hits(),
            3,
            "the probe and one request per operation, none retried"
        );
    }

    /// The operator's own `root_url` is not a server's choice. Its host
    /// resolves wherever it points, an instance-metadata address included,
    /// as a root written as such an address is honoured: the first request
    /// goes out. The exemption is for that origin alone. A redirect from it
    /// is a server's choice and is refused when its name resolves to such an
    /// address, whether it names another host or the root's own host on
    /// another port or scheme.
    ///
    /// The connection is credentialed and its root is `localhost` in
    /// cleartext, so its clients take no ambient proxy: a proxied request
    /// would be resolved by the proxy and never reach the resolver under
    /// test.
    #[tokio::test]
    async fn a_configured_root_resolves_as_the_operator_wrote_it_and_its_redirects_do_not() {
        use futures::StreamExt as _;
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        // Another port on the root's host. It would answer a hop that
        // inherited the root's exemption.
        let sibling = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "sibling"));
        let sibling_port = fixture_port(sibling.endpoint());
        // Each hop a server could choose: another name, the root's host on
        // another port, and the root's host and port on another scheme. The
        // last differs from the root in its scheme alone, so a client
        // picked by host and port would wrongly take it for the root's.
        let hops = |port: u16| {
            [
                (
                    "another name",
                    "http://metadata.attacker.test/latest/meta-data/iam/security-credentials/"
                        .to_string(),
                    "metadata.attacker.test",
                ),
                (
                    "the root's host on another port",
                    format!("http://localhost:{sibling_port}/latest/meta-data/"),
                    "localhost",
                ),
                (
                    "the root's host and port on another scheme",
                    format!("https://localhost:{port}/latest/meta-data/"),
                    "localhost",
                ),
            ]
        };
        let origin = ScriptedHttpServer::spawn_sequence_for(|endpoint| {
            let mut script = vec![
                // The bring-up credential probe.
                Some(CannedHttpResponse::new("200 OK", "")),
                Some(CannedHttpResponse::new("200 OK", "direct")),
            ];
            for (_, location, _) in hops(fixture_port(endpoint)) {
                script.push(Some(
                    CannedHttpResponse::new("302 Found", "").with_header("Location", location),
                ));
            }
            script
        });
        let port = fixture_port(origin.endpoint());
        let hops = hops(port);
        // The root's name resolves to the fixture and to an
        // instance-metadata address; without the exemption the second
        // address refuses the whole name.
        let resolver = crate::fallback::MetadataRefusingResolver::from_table(vec![
            ("localhost", "127.0.0.1:0".parse().unwrap()),
            ("localhost", "169.254.169.254:0".parse().unwrap()),
            (
                "metadata.attacker.test",
                "169.254.169.254:0".parse().unwrap(),
            ),
        ]);
        let root = format!("http://localhost:{port}");
        let instance = instantiate_configured_resolving(
            config_of(&[("root_url", root.as_str())]),
            credential_bundle(&[("bearer_token", "tok")]),
            resolver,
        )
        .await
        .unwrap();
        let target = || ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("{root}/obj.bin")).unwrap(),
        };

        let ReadResult::Stream { mut stream, .. } = instance
            .backend
            .read(target(), ReadOptions::default(), None)
            .await
            .expect("the configured root is reached, whatever its name resolves to")
        else {
            panic!("an http read streams");
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"direct");

        for (hop, _, host) in &hops {
            let refused = match instance
                .backend
                .read(target(), ReadOptions::default(), None)
                .await
            {
                Ok(_) => panic!("a redirect to {hop} with that address must be refused"),
                Err(error) => error,
            };
            assert_eq!(
                refused.code(),
                ErrorCode::PermissionDenied,
                "{hop}: {refused:?}"
            );
            assert!(
                refused.message().contains(host),
                "{hop}: {}",
                refused.message()
            );
        }
        assert_eq!(
            origin.hits(),
            5,
            "the probe, the read and one per hop: the https hop to the root's own port \
             is refused before it is dialed"
        );
        assert_eq!(
            sibling.hits(),
            0,
            "the root's host on another port is not the configured origin"
        );
    }

    /// Set in the child process the proxied configured-root test re-runs
    /// itself in, so `HTTP_PROXY` is never set in a process other tests
    /// share.
    const PROXIED_ROOT_CHILD: &str = "OVSTORAGE_HTTP_PROXIED_ROOT_CHILD";

    /// The proxied counterpart of the test above. A connection whose root is
    /// not loopback honours an ambient `HTTP_PROXY`, for its own origin and
    /// for a hop to another: the proxy resolves the names it is handed, so
    /// the resolver in this process never sees them, and a hop to a name is
    /// followed through the proxy whatever that name resolves to there. The
    /// check that does not depend on resolution still holds: a `Location`
    /// written as an instance-metadata address is refused before the proxy
    /// is sent anything. The child asserts the answers; the parent asserts
    /// what the proxy received.
    #[test]
    fn a_proxied_configured_root_sends_a_named_hop_through_the_proxy() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        const ROOT: &str = "http://configured-root.test";
        const NAMED_HOP: &str = "http://metadata.attacker.test/latest/meta-data/";
        if std::env::var_os(PROXIED_ROOT_CHILD).is_some() {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    // The names resolve nowhere locally: through a proxy, the
                    // proxy resolves them.
                    let instance = instantiate_configured_resolving(
                        config_of(&[("root_url", ROOT)]),
                        SecretBundle::default(),
                        crate::fallback::MetadataRefusingResolver::from_table(Vec::new()),
                    )
                    .await
                    .unwrap();
                    let target = || ResolvedTarget {
                        backend_id: instance.backend_id.clone(),
                        resolved_address: address::parse(&format!("{ROOT}/obj.bin")).unwrap(),
                    };
                    instance
                        .backend
                        .stat(target(), StatOptions::default(), None)
                        .await
                        .expect("a hop to a name is followed through the proxy");
                    let refused = instance
                        .backend
                        .stat(target(), StatOptions::default(), None)
                        .await
                        .expect_err("a literal metadata address is refused before the proxy");
                    assert_eq!(refused.code(), ErrorCode::PermissionDenied, "{refused:?}");
                });
            return;
        }

        let answer = || CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"e\"");
        let proxy = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("302 Found", "").with_header("Location", NAMED_HOP)),
            Some(answer()),
            Some(
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", "http://169.254.169.254/latest/meta-data/"),
            ),
            Some(answer()),
        ]);
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "tests::a_proxied_configured_root_sends_a_named_hop_through_the_proxy",
                "--exact",
                "--nocapture",
            ])
            .env(PROXIED_ROOT_CHILD, "1")
            .env("HTTP_PROXY", proxy.endpoint())
            .env("http_proxy", proxy.endpoint());
        // `REQUEST_METHOD` makes hyper-util disable proxying (the httpoxy
        // mitigation), and a `NO_PROXY` could exempt the test names; either
        // would make the child go direct.
        for key in [
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
            "REQUEST_METHOD",
        ] {
            command.env_remove(key);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let requests = proxy.requests();
        let targets: Vec<_> = requests
            .iter()
            .map(|raw| raw.lines().next().unwrap_or_default().to_string())
            .collect();
        assert_eq!(targets.len(), 3, "{targets:?}");
        assert!(
            targets[0].starts_with(&format!("HEAD {ROOT}/obj.bin ")),
            "{targets:?}"
        );
        assert!(
            targets[1].starts_with(&format!("HEAD {NAMED_HOP} ")),
            "the hop to a name went to the proxy: {targets:?}"
        );
        assert!(
            targets[2].starts_with(&format!("HEAD {ROOT}/obj.bin ")),
            "nothing follows the redirect to a literal metadata address: {targets:?}"
        );
    }

    /// The destination is judged before the follow policy, so the refusal is
    /// the same typed error whether the policy would have declined the hop
    /// (`none`, `same_origin`) or followed it (`allow_list` naming the host).
    /// The origin answers exactly once and nothing dials the metadata host.
    #[tokio::test]
    async fn a_redirect_to_an_instance_metadata_host_is_refused_under_every_redirect_policy() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        for (destination, host) in [
            ("http://169.254.169.254/latest/meta-data", "169.254.169.254"),
            (
                "https://metadata.google.internal/computeMetadata/v1/",
                "metadata.google.internal",
            ),
            ("http://[fd00:ec2::254]/", "[fd00:ec2::254]"),
        ] {
            for policy in ["none", "same_origin", "allow_list", "any_origin"] {
                let origin = ScriptedHttpServer::spawn(
                    CannedHttpResponse::new("302 Found", "").with_header("Location", destination),
                );
                let instance = instantiate_with_credentials(
                    config_of(&[
                        ("root_url", origin.endpoint()),
                        ("redirect_policy", policy),
                        ("redirect_allow_hosts", host),
                    ]),
                    SecretBundle::default(),
                )
                .await
                .unwrap();

                let err = instance
                    .backend
                    .stat(
                        ResolvedTarget {
                            backend_id: instance.backend_id.clone(),
                            resolved_address: address::parse(&format!(
                                "{}/obj.bin",
                                origin.endpoint()
                            ))
                            .unwrap(),
                        },
                        StatOptions::default(),
                        None,
                    )
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("{policy}: a redirect to {destination} must be refused")
                    });

                assert_eq!(
                    err.code(),
                    ErrorCode::PermissionDenied,
                    "{policy}: {destination}"
                );
                let text = err.to_string();
                assert!(
                    text.contains("instance-metadata")
                        && !text.contains("meta-data")
                        && !text.contains("computeMetadata"),
                    "{policy}: the refusal names the origin only: {text}"
                );
                assert_eq!(
                    origin.hits(),
                    1,
                    "{policy}: {destination}: the origin answers once and nothing else is dialed"
                );
            }
        }

        // Control: the same `allow_list` follows an ordinary listed host, so
        // the refusal is specific to the destination, not a policy that has
        // stopped following anything. Loopback stands in for a CDN so the
        // test never leaves the machine.
        let destination = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{}/moved.bin", destination.endpoint())),
        );
        let instance = instantiate_with_credentials(
            config_of(&[
                ("root_url", origin.endpoint()),
                ("redirect_policy", "allow_list"),
                ("redirect_allow_hosts", "127.0.0.1"),
            ]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        instance
            .backend
            .stat(
                ResolvedTarget {
                    backend_id: instance.backend_id.clone(),
                    resolved_address: address::parse(&format!("{}/obj.bin", origin.endpoint()))
                        .unwrap(),
                },
                StatOptions::default(),
                None,
            )
            .await
            .expect("allow_list follows a listed host that is not an instance-metadata endpoint");
        assert_eq!(destination.hits(), 1, "the data path did follow it");
    }

    /// A configured root at an instance-metadata endpoint is the operator's
    /// own choice, so it is kept and named in exactly one WARN. The warning is
    /// the whole operator-facing signal, so it is asserted on directly.
    #[tokio::test]
    async fn a_configured_root_url_at_an_instance_metadata_host_only_warns() {
        use ovstorage_test_log::ThreadLogs;

        for (root, origin) in [
            ("http://169.254.169.254/latest/", "http://169.254.169.254"),
            (
                "https://metadata.google.internal/computeMetadata/v1/",
                "https://metadata.google.internal",
            ),
            ("http://[fd00:ec2::254]/", "http://[fd00:ec2::254]"),
        ] {
            let logs = ThreadLogs::start();
            let instance = instantiate_with_credentials(
                config_of(&[("root_url", root)]),
                SecretBundle::default(),
            )
            .await
            .unwrap_or_else(|err| panic!("{root}: a configured root is advisory, got {err}"));
            assert_eq!(instance.address_roots.len(), 1, "{root}");

            let warnings = logs.warnings();
            assert_eq!(
                warnings.len(),
                1,
                "{root}: exactly one warning, got {warnings:?}"
            );
            assert!(
                warnings[0].contains("instance-metadata") && warnings[0].contains(origin),
                "{root}: the warning names the origin: {}",
                warnings[0]
            );
            assert!(
                !warnings[0].contains("latest") && !warnings[0].contains("computeMetadata"),
                "{root}: the warning carries the origin only: {}",
                warnings[0]
            );
        }

        // An ordinary root says nothing.
        let logs = ThreadLogs::start();
        instantiate_with_credentials(
            config_of(&[("root_url", "https://storage.example/")]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        assert!(logs.warnings().is_empty());
    }

    #[test]
    fn loopback_covers_the_spellings_of_the_local_interface() {
        for host in [
            "127.0.0.1",
            "127.0.0.53",
            "localhost",
            "[::1]",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(
                is_loopback_host(&address::parse(&format!("http://{host}/")).unwrap()),
                "{host} is the local interface"
            );
        }
        for host in [
            // The trailing-root-dot spelling. glibc forwards it to DNS rather
            // than answering `127.0.0.1`, so it is not the local interface
            // here and must not waive the cleartext guard.
            "localhost.",
            "localhost.evil.test",
            "example.test",
            "[::ffff:8.8.8.8]",
            "8.8.8.8",
        ] {
            assert!(
                !is_loopback_host(&address::parse(&format!("http://{host}/")).unwrap()),
                "{host} is not the local interface"
            );
        }
    }

    #[tokio::test]
    async fn userinfo_over_cleartext_is_refused_like_any_other_credential() {
        // Userinfo authenticates on the wire, so it is subject to the same
        // transport rule as a declared credential. A guard that saw only the
        // declared fields would let the older channel send Basic credentials
        // in clear to a public host.
        let err = instantiate_rejected(
            config_of(&[("root_url", "http://alice:hunter2@cdn.example.test/")]),
            SecretBundle::default(),
            "cleartext userinfo to a public host must be refused",
        )
        .await;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("cleartext"));
        assert!(!err.message().contains("hunter2"));

        // Loopback keeps working, which is what the in-crate fixtures use.
        instantiate_with_credentials(
            config_of(&[("root_url", "http://alice:hunter2@127.0.0.1:9/")]),
            SecretBundle::default(),
        )
        .await
        .expect("loopback userinfo stays exempt");

        // HTTPS is unaffected. Checked through the guard directly rather than
        // a full instantiate, which would probe a name over the network.
        validate_credential_transport(
            &address::parse("https://alice:hunter2@cdn.example.test/").unwrap(),
        )
        .expect("userinfo over TLS is fine");
    }

    /// A **configuration** address may not carry a query or a fragment, and
    /// neither of this plugin's two config addresses is exempt.
    ///
    /// The refusal replaces a mechanism rather than tightening one.
    /// `root_url`'s query used to be spliced onto every projected request, so
    /// the connection held a signature the caller never had and could not see;
    /// a signed root now belongs in an explicit credential field routed
    /// through the credential system.
    ///
    /// **The honest config is asserted beside every refusal, and end to end.**
    /// A refusal and a silent drop are indistinguishable to a test that only
    /// checks the good config did not error, so the last block loads a plain
    /// root, dispatches through the published prefix, and reads the request
    /// line the origin actually saw.
    ///
    /// Load-bearing line: the `address::refused_config_component` block in
    /// `config_url`. Deleting it turns all four refusal rows red — each on its
    /// own `expect_err` — and leaves the routing block green.
    #[tokio::test]
    async fn a_config_address_may_not_carry_a_query_or_a_fragment() {
        for (config, component, what) in [
            (
                config_of(&[("root_url", "https://cdn.example.test/c/?sig=SECRET")]),
                "query",
                "a query on root_url",
            ),
            (
                config_of(&[("root_url", "https://cdn.example.test/c/#SECRET")]),
                "fragment",
                "a fragment on root_url",
            ),
            (
                config_of(&[
                    ("root_url", "https://cdn.example.test/c/"),
                    ("prefix", "https://public.example/?v=SECRET"),
                ]),
                "query",
                "a query on prefix",
            ),
            (
                config_of(&[
                    ("root_url", "https://cdn.example.test/c/"),
                    ("prefix", "https://public.example/#SECRET"),
                ]),
                "fragment",
                "a fragment on prefix",
            ),
        ] {
            let err = instantiate_rejected(config, SecretBundle::default(), what).await;
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}");
            assert!(
                err.message().contains(component),
                "{what}: the refusal must name what it refused, got: {}",
                err.message()
            );
            // The value is not echoed: a query is exactly where a signature
            // lives, and this message reaches a startup log.
            assert!(
                !err.message().contains("SECRET"),
                "{what}: the refusal echoed the value: {}",
                err.message()
            );
        }

        // The good input, end to end. A plain `root_url` and a plain explicit
        // `prefix` load, publish an address space, and route a read onto the
        // origin's own path.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = captured.clone();
        spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&request).to_string();
            let body = b"ok";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"x\"\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            stream.write_all(body).unwrap();
        });
        let instance = instantiate_backend(config_of(&[
            ("root_url", &format!("http://127.0.0.1:{port}/origin/")),
            ("prefix", "https://datasets.example/"),
        ]));
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse("https://datasets.example/file.bin").unwrap(),
        };
        instance
            .backend
            .read(target, ReadOptions::default(), None)
            .await
            .expect("a query-free config must still route");
        let line = captured.lock().unwrap().clone();
        assert!(
            line.starts_with("GET /origin/file.bin "),
            "the honest config must reach the origin's own path, got: {line:?}"
        );
    }

    #[tokio::test]
    async fn a_root_url_scheme_the_transport_cannot_serve_is_refused() {
        // `root_url` is the physical origin every request is rewritten onto,
        // so an unusable scheme is a config error, not a per-read failure.
        let err = instantiate_rejected(
            config_of(&[
                ("root_url", "ftp://files.example/"),
                ("prefix", "https://public.example/"),
            ]),
            SecretBundle::default(),
            "an unsupported root_url scheme must be refused",
        )
        .await;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("ftp"));

        // `prefix` is caller-facing and documented as free to differ.
        instantiate_with_credentials(
            config_of(&[
                ("root_url", "https://origin.example/"),
                ("prefix", "ov://public.example/"),
            ]),
            SecretBundle::default(),
        )
        .await
        .expect("a caller-facing prefix may use another scheme");
    }

    #[tokio::test]
    async fn a_query_bearing_root_is_refused_before_the_duplicate_check() {
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let add = |root: &str| {
            let layer = layer.clone();
            let config = config_of(&[("root_url", root)]);
            async move {
                layer
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "http".into(),
                            connection: ConnectionRequest {
                                backend_kind: "http".into(),
                                config,
                                credentials: SecretBundle::default(),
                                persist: false,
                                display_name: None,
                            },
                        }),
                        None,
                    )
                    .await
            }
        };

        // The spelling that used to carry a secret here is refused before it
        // can reach the duplicate check at all: a config address may not carry
        // a query.
        let err = add("https://cdn.example/assets/?api_key=sekret")
            .await
            .expect_err("a query-bearing root_url is refused at load");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(
            !err.message().contains("sekret"),
            "the load refusal leaked the query: {}",
            err.message()
        );

        // And the duplicate check itself still fires on the query-free
        // spelling, or the row above would prove nothing about it.
        add("https://cdn.example/assets/").await.unwrap();
        let err = add("https://cdn.example/assets/")
            .await
            .expect_err("a duplicate prefix is refused");
        assert_eq!(err.code(), ErrorCode::RouteConflict);
    }

    #[tokio::test]
    async fn the_configured_redirect_policy_is_actually_installed() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        // Drive a real client so the test fails if `redirect_is_allowed` stops
        // being wired into the policy, not merely if its logic regresses.
        let destination = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
        // The query stands in for a presigned destination: the refusal must
        // never quote it.
        let origin =
            ScriptedHttpServer::spawn(CannedHttpResponse::new("302 Found", "").with_header(
                "Location",
                format!(
                    "{}/moved.bin?X-Amz-Signature=sig-secret",
                    destination.endpoint()
                ),
            ));
        let destination_host = "127.0.0.1";

        // `same_origin` must refuse the cross-port hop...
        let refused = instantiate_with_credentials(
            config_of(&[
                ("root_url", origin.endpoint()),
                ("redirect_policy", "same_origin"),
            ]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        let target_url = address::parse(&format!("{}/obj.bin", origin.endpoint())).unwrap();
        let resolved = |backend_id: &BackendId| ResolvedTarget {
            backend_id: backend_id.clone(),
            resolved_address: target_url.clone(),
        };
        let stat_err = refused
            .backend
            .stat(resolved(&refused.backend_id), StatOptions::default(), None)
            .await
            .expect_err("same_origin must not follow a cross-port redirect");
        // The streaming read maps its response on a path of its own, so it is
        // asserted separately: a regression there to the plain status mapping
        // would otherwise pass.
        let read_err = match refused
            .backend
            .read(resolved(&refused.backend_id), ReadOptions::default(), None)
            .await
        {
            Ok(_) => panic!("same_origin must not follow a cross-port redirect on read"),
            Err(err) => err,
        };
        for (op, err) in [("stat", &stat_err), ("read", &read_err)] {
            assert_eq!(err.code(), ErrorCode::Unsupported, "{op}");
            assert_eq!(
                err.message(),
                "HTTP 302 redirect refused by the connection's redirect_policy 'same_origin'",
                "{op}"
            );
            for leaked in [
                "sig-secret",
                "X-Amz-Signature",
                "moved.bin",
                destination.endpoint(),
            ] {
                assert!(
                    !err.message().contains(leaked)
                        && !err.next_action().unwrap_or("").contains(leaked),
                    "{op}: the refusal must not quote the Location ({leaked}): {:?}",
                    err
                );
            }
            assert!(
                err.next_action()
                    .is_some_and(|action| action.contains("redirect_allow_hosts")),
                "{op}: the refusal names the setting that would follow it: {:?}",
                err.next_action()
            );
        }
        assert_eq!(destination.hits(), 0, "the refused hop is never dialed");

        // A per-principal bearer changes nothing about where a request may go:
        // the same hop is the policy's to refuse, and the report is the same.
        let bearer = || Some(SecretBytes(b"principal-token".to_vec()));
        let bearer_err = match refused
            .backend
            .read_with_bearer(
                resolved(&refused.backend_id),
                ReadOptions::default(),
                bearer(),
                None,
            )
            .await
        {
            Ok(_) => panic!("same_origin must not follow a cross-port redirect"),
            Err(err) => err,
        };
        assert_eq!(bearer_err.code(), ErrorCode::Unsupported);
        assert_eq!(
            bearer_err.message(),
            "HTTP 302 redirect refused by the connection's redirect_policy 'same_origin'"
        );
        assert_eq!(destination.hits(), 0, "the refused hop is never dialed");

        // ...`allow_list` must follow it, and so must the default.
        let mut followed = 0;
        for policy in [
            vec![
                ("redirect_policy", "allow_list"),
                ("redirect_allow_hosts", destination_host),
            ],
            vec![("redirect_policy", "any_origin")],
            vec![],
        ] {
            let mut config = vec![("root_url", origin.endpoint())];
            config.extend(policy.iter().copied());
            let allowed = instantiate_with_credentials(config_of(&config), SecretBundle::default())
                .await
                .unwrap();
            let info = allowed
                .backend
                .stat(resolved(&allowed.backend_id), StatOptions::default(), None)
                .await
                .unwrap_or_else(|error| panic!("{policy:?} follows the hop: {error:?}"));
            assert_eq!(info.size, Some(8), "{policy:?}");
            followed += 1;
            assert_eq!(destination.hits(), followed, "{policy:?}");

            // A per-principal bearer is followed too. It stays on its origin:
            // the destination is reached without it.
            let read = allowed
                .backend
                .read_with_bearer(
                    resolved(&allowed.backend_id),
                    ReadOptions::default(),
                    bearer(),
                    None,
                )
                .await;
            assert!(
                read.is_ok(),
                "{policy:?}: a bearer request follows the hop: {:?}",
                read.err()
            );
            followed += 1;
            assert_eq!(destination.hits(), followed, "{policy:?}");
        }
        assert!(
            origin.requests().iter().any(|raw| {
                ovstorage_plugin_test::request_has_header(
                    raw,
                    "authorization",
                    "Bearer principal-token",
                )
            }),
            "the origin receives the bearer: {:?}",
            origin.requests()
        );
        for raw in destination.requests() {
            assert!(
                !raw.to_ascii_lowercase().contains("authorization")
                    && !raw.contains("principal-token"),
                "the bearer never reaches another origin: {raw}"
            );
            // The redirect URL's own query is the server's and goes with it.
            assert!(
                raw.starts_with("HEAD /moved.bin?X-Amz-Signature=sig-secret ")
                    || raw.starts_with("GET /moved.bin?X-Amz-Signature=sig-secret "),
                "{raw}"
            );
        }

        // `none` follows nothing, with or without a bearer.
        let followless = instantiate_with_credentials(
            config_of(&[("root_url", origin.endpoint()), ("redirect_policy", "none")]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        for bearer in [bearer(), None] {
            let none_err = match followless
                .backend
                .read_with_bearer(
                    resolved(&followless.backend_id),
                    ReadOptions::default(),
                    bearer,
                    None,
                )
                .await
            {
                Ok(_) => panic!("redirect_policy = none follows no hop"),
                Err(err) => err,
            };
            assert_eq!(
                none_err.message(),
                "HTTP 302 redirect refused by the connection's redirect_policy 'none'"
            );
        }
        assert_eq!(
            destination.hits(),
            followed,
            "none dials nothing past the origin"
        );
    }

    /// The port of a loopback fixture's `http://127.0.0.1:<port>` endpoint.
    fn fixture_port(endpoint: &str) -> u16 {
        endpoint
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse().ok())
            .expect("fixture endpoint has a port")
    }

    /// `instantiate` with names resolved through `resolver`, so a host name
    /// can stand in for a remote origin while it is served by a loopback
    /// fixture.
    async fn instantiate_resolving(
        config: HashMap<String, ConfigValue>,
        credentials: SecretBundle,
        resolver: crate::fallback::MetadataRefusingResolver,
    ) -> Result<InstantiatedBackend> {
        let resolver = Arc::new(resolver);
        HttpBackendFactory
            .instantiate_with_resolver(
                &ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
                None,
                &resolver,
                &resolver,
                &Default::default(),
            )
            .await
    }

    /// A loopback `http://` root is admitted with credentials by the loopback
    /// exemption. A plain-`http` redirect onto a remote host is another
    /// origin, so it is followed wherever the policy admits it and reached
    /// without anything the connection adds: no `Authorization`, no pinned
    /// `default_headers` entry. No policy has to refuse the hop to keep a
    /// credential off cleartext, and a policy that does refuse it reports
    /// itself, credentialed or not.
    #[tokio::test]
    async fn a_credentialed_loopback_root_follows_cleartext_to_a_remote_host_without_credentials() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        const REMOTE: &str = "files.example.test";
        /// A credential bundle's fields, or extra connection config.
        type Pairs = &'static [(&'static str, &'static str)];
        let cases: [(&str, Pairs, Pairs); 4] = [
            ("bearer_token", &[("bearer_token", "tok")], &[]),
            (
                "basic credentials",
                &[("username", "u"), ("password", "p")],
                &[],
            ),
            (
                "pinned default_headers",
                &[],
                &[("default_headers", "X-Api-Key=sekret")],
            ),
            ("an anonymous connection", &[], &[]),
        ];
        for policy in ["any_origin", "allow_list", "same_origin", "none"] {
            for (label, secrets, extra_config) in cases {
                let destination =
                    ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
                let redirect = CannedHttpResponse::new("302 Found", "").with_header(
                    "Location",
                    format!(
                        "http://{REMOTE}:{}/moved.bin",
                        fixture_port(destination.endpoint())
                    ),
                );
                // A declared credential is probed on the root at bring-up, so
                // the first answer serves that probe; the stat then meets the
                // redirect. Without one there is no probe.
                let mut script = vec![Some(redirect)];
                if !secrets.is_empty() {
                    script.insert(0, Some(CannedHttpResponse::new("200 OK", "")));
                }
                let origin = ScriptedHttpServer::spawn_sequence(script);
                let mut config = vec![
                    ("root_url", origin.endpoint()),
                    ("redirect_policy", policy),
                    ("redirect_allow_hosts", REMOTE),
                ];
                config.extend_from_slice(extra_config);
                // The name stands in for a remote host; the fixture serves it.
                let resolver = crate::fallback::MetadataRefusingResolver::from_table(vec![(
                    REMOTE,
                    "127.0.0.1:0".parse().unwrap(),
                )]);
                let instance =
                    instantiate_resolving(config_of(&config), credential_bundle(secrets), resolver)
                        .await
                        .unwrap_or_else(|err| {
                            panic!("{policy}, {label}: instantiate: {}", err.message())
                        });
                let outcome = instance
                    .backend
                    .stat(
                        ResolvedTarget {
                            backend_id: instance.backend_id.clone(),
                            resolved_address: address::parse(&format!(
                                "{}/obj.bin",
                                origin.endpoint()
                            ))
                            .unwrap(),
                        },
                        StatOptions::default(),
                        None,
                    )
                    .await;
                if matches!(policy, "any_origin" | "allow_list") {
                    let info = outcome.unwrap_or_else(|err| {
                        panic!("{policy}, {label}: the hop is followed: {}", err.message())
                    });
                    assert_eq!(info.size, Some(8), "{policy}, {label}");
                    let requests = destination.requests();
                    assert_eq!(requests.len(), 1, "{policy}, {label}: contacted once");
                    let lowered = requests[0].to_ascii_lowercase();
                    for withheld in ["authorization", "x-api-key", "tok", "sekret"] {
                        assert!(
                            !lowered.contains(withheld),
                            "{policy}, {label}: the remote host received {withheld:?}: {}",
                            requests[0]
                        );
                    }
                    continue;
                }
                let err = outcome.expect_err(label);
                assert_eq!(err.code(), ErrorCode::Unsupported, "{policy}, {label}");
                assert_eq!(
                    destination.hits(),
                    0,
                    "{policy}, {label}: a refused destination must never be contacted"
                );
                // The policy alone declined it, whatever the request carries.
                assert_eq!(
                    err.message(),
                    format!(
                        "HTTP 302 redirect refused by the connection's redirect_policy '{policy}'"
                    ),
                    "{policy}, {label}"
                );
                for secret in ["tok", "sekret", REMOTE] {
                    assert!(
                        !err.message().contains(secret)
                            && !err.next_action().unwrap_or("").contains(secret),
                        "{policy}, {label}: the refusal leaked {secret:?}: {err:?}"
                    );
                }
            }
        }
    }

    /// Another port on loopback is another origin like any other: the hop is
    /// followed and the connection's bearer stays behind.
    #[tokio::test]
    async fn a_credentialed_loopback_root_follows_another_loopback_port_without_credentials() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let destination = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("200 OK", "")),
            Some(
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", format!("{}/moved.bin", destination.endpoint())),
            ),
        ]);
        let instance = instantiate_with_credentials(
            config_of(&[("root_url", origin.endpoint())]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .unwrap();
        let info = instance
            .backend
            .stat(
                ResolvedTarget {
                    backend_id: instance.backend_id.clone(),
                    resolved_address: address::parse(&format!("{}/obj.bin", origin.endpoint()))
                        .unwrap(),
                },
                StatOptions::default(),
                None,
            )
            .await
            .expect("a loopback-to-loopback cleartext hop is followed");
        assert_eq!(info.size, Some(8));
        assert!(
            origin.requests().iter().all(|raw| request_has_header(
                raw,
                "authorization",
                "Bearer tok"
            )),
            "{:?}",
            origin.requests()
        );
        let requests = destination.requests();
        assert_eq!(requests.len(), 1);
        assert!(
            !requests[0].to_ascii_lowercase().contains("authorization"),
            "{}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn a_cdn_root_serves_the_origin_prefixs_stat_and_read() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_target};

        let cdn = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "from the cdn").with_header("ETag", "\"cdn-etag\""),
        );
        let origin = "https://origin.example/assets/";
        let instance = instantiate_with_credentials(
            config_of(&[
                ("root_url", &format!("{}/edge/", cdn.endpoint())),
                ("prefix", origin),
            ]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        assert_eq!(instance.address_roots[0].address.as_str(), origin);

        let object = address::parse(&format!("{origin}models/robot.usd")).unwrap();
        let target = || ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: object.clone(),
        };
        let info = instance
            .backend
            .stat(target(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(info.etag.as_deref(), Some("cdn-etag"));
        assert_eq!(
            info.address, object,
            "the object keeps the origin's address"
        );
        let (bytes, _) = buffer_read(
            instance
                .backend
                .read(target(), ReadOptions::default(), None)
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(&bytes[..], b"from the cdn");

        let requests = cdn.requests();
        for method in ["HEAD", "GET"] {
            assert!(
                requests
                    .iter()
                    .any(|raw| raw.starts_with(&format!("{method} "))
                        && request_target(raw) == Some("/edge/models/robot.usd")),
                "{method} for the origin address must reach the CDN root: {requests:?}"
            );
        }
    }

    /// The credential rule follows the host that receives the request: the
    /// `root_url`, not the `prefix` callers address.
    #[tokio::test]
    async fn a_cdn_roots_transport_decides_whether_a_credential_is_accepted() {
        let err = instantiate_with_credentials(
            config_of(&[
                ("root_url", "http://cdn.example.test/edge/"),
                ("prefix", "https://origin.example/assets/"),
            ]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .err()
        .expect("a credential for a cleartext CDN root must be refused, whatever the prefix");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("cleartext"), "{}", err.message());
        assert!(
            err.message().contains("cdn.example.test"),
            "the refusal names the CDN host: {}",
            err.message()
        );

        let instance = instantiate_with_credentials(
            config_of(&[
                ("root_url", "https://cdn.example.test/edge/"),
                ("prefix", "http://origin.example/assets/"),
            ]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .expect("an https CDN root takes a credential under a cleartext prefix");
        assert_eq!(
            instance.address_roots[0].address.as_str(),
            "http://origin.example/assets/"
        );
    }

    #[tokio::test]
    async fn userinfo_is_stripped_from_the_caller_facing_route() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "body"));
        // The endpoint is loopback cleartext, which is what lets the userinfo
        // reach the wire in a test at all.
        let root = server
            .endpoint()
            .replacen("http://", "http://alice:s3cret@", 1);
        let instance = instantiate_with_credentials(
            config_of(&[("root_url", &root)]),
            SecretBundle::default(),
        )
        .await
        .unwrap();

        // Nothing the caller can see may carry the password.
        let published = format!(
            "{:?} {} {}",
            instance.backend_id,
            instance.address_roots[0].address,
            instance.address_roots[0].address.as_str()
        );
        assert!(
            !published.contains("s3cret") && !published.contains("alice"),
            "the route identity still publishes userinfo: {published}"
        );

        // ...and the caller-facing address is the clean one.
        let object = address::parse(&format!("{}/obj.bin", server.endpoint())).unwrap();
        let info = instance
            .backend
            .stat(
                ResolvedTarget {
                    backend_id: instance.backend_id.clone(),
                    resolved_address: object,
                },
                StatOptions::default(),
                None,
            )
            .await
            .unwrap();
        assert!(!info.address.as_str().contains("s3cret"));

        // The wire behaviour is untouched: reqwest still turns the userinfo
        // on `root_url` into the same Basic header.
        let requests = server.requests();
        assert!(
            request_has_header(
                &requests[requests.len() - 1],
                "authorization",
                "Basic YWxpY2U6czNjcmV0"
            ),
            "userinfo must still authenticate: {requests:?}"
        );
    }

    #[tokio::test]
    async fn an_explicit_prefix_must_be_usable_and_credential_free() {
        // A prefix that fails to parse is the operator's error to see:
        // falling back to `root_url` routes their connection at an address
        // they never asked for.
        let err = instantiate_rejected(
            config_of(&[
                ("root_url", "https://origin.example/"),
                ("prefix", "not a url"),
            ]),
            SecretBundle::default(),
            "a malformed prefix must be reported",
        )
        .await;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);

        // D2 has no explicit-prefix exception: the prefix *is* the published
        // identity, so userinfo in it is the same leak by another route.
        let err = instantiate_rejected(
            config_of(&[
                ("root_url", "https://origin.example/"),
                ("prefix", "https://bob:hunter2@public.example/"),
            ]),
            SecretBundle::default(),
            "userinfo in an explicit prefix must be rejected",
        )
        .await;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(!err.message().contains("hunter2"));
    }

    #[tokio::test]
    async fn a_duplicate_caller_facing_prefix_is_refused() {
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let add = |root: &str| {
            let layer = layer.clone();
            let config = config_of(&[("root_url", root)]);
            async move {
                layer
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "http".into(),
                            connection: ConnectionRequest {
                                backend_kind: "http".into(),
                                config,
                                credentials: SecretBundle::default(),
                                persist: false,
                                display_name: None,
                            },
                        }),
                        None,
                    )
                    .await
            }
        };

        // The reserved loopback endpoint closes without an HTTP response.
        // The add probes before its prefix is checked, and a probe must
        // neither resolve a name nor reach a real host from a unit test.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        let anonymous = format!("http://127.0.0.1:{port}/assets/");
        let credentialed = format!("http://bob:hunter2@127.0.0.1:{port}/assets/");

        let first = add(&anonymous).await.unwrap();
        // Stripping userinfo makes these two collide where they did not
        // before. The route table shadows a duplicate root with only a `warn`,
        // so without an explicit refusal the second connection registers
        // successfully, is permanently unroutable, and every read silently
        // uses the first connection's credential.
        let err = add(&credentialed)
            .await
            .expect_err("a duplicate caller-facing prefix must be refused");
        assert_eq!(err.code(), ErrorCode::RouteConflict);
        assert!(!err.message().contains("hunter2"));

        // Removing a connection must free its prefix for a subsequent add.
        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "http".into(),
                    id: first.id.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        add(&anonymous)
            .await
            .expect("removing a connection frees its caller-facing prefix");
    }

    fn replacement_connection(root: &str, prefix: &str, label: &str) -> ConnectionRequest {
        ConnectionRequest {
            backend_kind: "http".into(),
            config: config_of(&[("root_url", root), ("prefix", prefix)]),
            // Exercise the origin probe before publication.
            credentials: credential_bundle(&[("bearer_token", "test-token")]),
            persist: false,
            display_name: Some(label.into()),
        }
    }

    async fn add_http_connection(layer: &LayerHandle, connection: ConnectionRequest) -> Connection {
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "http".into(),
                    connection,
                }),
                None,
            )
            .await
            .unwrap()
    }

    fn replacement_request(
        id: &ConnectionId,
        connection: ConnectionRequest,
    ) -> Request<ReplaceConnectionRequest> {
        Request::new(ReplaceConnectionRequest {
            key: ConnectionKey {
                target: "http".into(),
                id: id.clone(),
            },
            connection,
        })
    }

    async fn assert_http_route(layer: &LayerHandle, prefix: &str, id: &ConnectionId, body: &[u8]) {
        let root = address::parse(prefix).unwrap();
        let info = layer
            .root_info_for(&root, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(info.connection_id.as_ref(), Some(id));
        let result = layer
            .read(
                Request::new(ReadRequest {
                    address: root.join("object.bin").unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(buffer_read(result).await.0, body);
    }

    #[tokio::test]
    async fn replace_connection_hands_the_prefix_to_the_successor() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let first = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let second = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "second"));
        let prefix = "https://public.example/assets/";
        let layer = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(first.endpoint(), prefix, "A"),
        )
        .await;
        assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
        let first_hits = first.hits();
        let mut next = replacement_connection(second.endpoint(), prefix, "B");
        next.persist = true;
        let successor = layer
            .replace_connection(replacement_request(&incumbent.id, next), None)
            .await
            .unwrap();

        assert_ne!(successor.id, incumbent.id);
        assert_eq!(successor.display_name, "B");
        assert_eq!(successor.owning_target.as_deref(), Some("http"));
        assert_eq!(
            successor.source,
            ConnectionSource::Runtime { persisted: true }
        );
        let (snapshot, stream) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections, vec![successor.clone()]);
        assert!(!snapshot.updates);
        assert!(stream.is_none());
        assert_http_route(&layer, prefix, &successor.id, b"second").await;
        assert_eq!(first.hits(), first_hits);
        assert!(
            second
                .requests()
                .iter()
                .any(|request| request.starts_with("GET "))
        );
        let err = layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "http".into(),
                    id: incumbent.id,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replace_connection_never_exposes_a_route_gap() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let first = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let prefix = "https://public.example/assets/";
        let layer = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(first.endpoint(), prefix, "A"),
        )
        .await;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let reader_layer = layer.clone();
        let incumbent_id = incumbent.id.clone();
        let reader = tokio::spawn(async move {
            let root = address::parse(prefix).unwrap();
            let mut ready = Some(ready_tx);
            loop {
                let info = reader_layer
                    .root_info_for(&root, &Extensions::new(), None)
                    .await
                    .expect("replacement must never expose NoRoute");
                if let Some(ready) = ready.take() {
                    assert_eq!(info.connection_id.as_ref(), Some(&incumbent_id));
                    ready.send(()).unwrap();
                }
                if info.connection_id.as_ref() != Some(&incumbent_id) {
                    return info.connection_id.unwrap();
                }
                tokio::task::yield_now().await;
            }
        });
        ready_rx.await.unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (probing_tx, probing_rx) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let second = tokio::spawn(async move {
            tokio::time::timeout(ovstorage_plugin_test::HANG_GUARD, async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut request = Vec::new();
                    while stream.read_until(b'\n', &mut request).await.unwrap() != 0 {
                        if request.ends_with(b"\r\n\r\n") {
                            break;
                        }
                        assert!(request.len() < 64 * 1024);
                    }
                    if request.is_empty() {
                        continue;
                    }
                    assert!(request.starts_with(b"HEAD "));
                    assert!(request.ends_with(b"\r\n\r\n"));
                    probing_tx.send(()).unwrap();
                    if wait.await.is_err() {
                        return;
                    }
                    stream.get_mut().write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond",
                    ).await.unwrap();
                    return;
                }
            })
            .await
            .expect("successor probe fixture must finish");
        });
        let request = replacement_request(
            &incumbent.id,
            replacement_connection(&endpoint, prefix, "B"),
        );
        let replacement = layer.replace_connection(request, None);
        tokio::pin!(replacement);
        tokio::select! {
            biased;
            result = &mut replacement => {
                panic!("replacement completed before releasing the successor probe: {result:?}");
            }
            arrived = tokio::time::timeout(ovstorage_plugin_test::HANG_GUARD, probing_rx) => {
                arrived.expect("replacement must reach the successor probe").unwrap();
            }
        }
        assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
        release.send(()).unwrap();
        let successor = replacement.await.unwrap();
        second.await.unwrap();
        let observed = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("reader must observe the successor")
            .unwrap();
        assert_eq!(observed, successor.id);
    }

    #[tokio::test]
    async fn root_info_for_cached_matches_configured_and_anonymous_roots() {
        let mut config = config_of(&[("root_url", "https://assets.example/models/")]);
        config.insert(
            ANONYMOUS_FALLBACK_KEY.into(),
            ConfigValue::Toml(r#"anonymous_fallback = ["http", "https"]"#.into()),
        );
        let layer = HttpBackendLayerFactory::default()
            .create_backend("public_assets", &config, None)
            .await
            .unwrap();
        let cx = Extensions::new();
        let url = address::parse("https://assets.example/models/scene.usd").unwrap();
        let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
        assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
        assert_eq!(root.root.as_str(), "https://assets.example/models/");
        assert!(root.connection_id.is_some());
        assert_eq!(root.owning_target.as_deref(), Some(layer.name()));

        for scheme in ["http", "https"] {
            let url = address::parse(&format!("{scheme}://other.example/scene.usd")).unwrap();
            let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
            assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
            assert!(ovstorage_plugin::fallback::is_scheme_fallback_root(&root));
            assert_eq!(root.root.scheme(), scheme);
            assert!(root.connection_id.is_none());
            assert!(root.owning_target.is_none());
        }

        let (snapshot, _) = layer.list_address_roots(&cx, None).await.unwrap();
        assert!(
            snapshot
                .roots
                .iter()
                .all(|root| root.owning_target.is_none())
        );
    }

    #[test]
    fn root_info_for_cached_reports_a_miss_and_declines_under_contention() {
        let layer = HttpBackendLayer {
            part_limits: Default::default(),
            product_identity: Default::default(),
            name: "http".into(),
            factory: HttpBackendFactory,
            descriptor: HttpBackendFactory.descriptor(),
            state: RwLock::new(HttpLayerState {
                instances: Vec::new(),
                routes: RouteTable::empty(),
            }),
            fallback: None,
            replace_commit_seam: std::sync::Mutex::new(None),
        };
        let url = address::parse("https://other.example/scene.usd").unwrap();
        let cx = Extensions::new();
        let err = layer.root_info_for_cached(&url, &cx).unwrap().unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute);
        assert_eq!(err.message(), "no route matches address");

        let _writer = layer.state.write();
        assert!(layer.root_info_for_cached(&url, &cx).is_none());
    }

    /// A fallback-served dispatch removes the broker's per-principal OAuth
    /// reference from the request, unread, and carries no bearer, so no layer
    /// or seam that sees the request afterwards can attach the credential.
    #[tokio::test]
    async fn a_fallback_dispatch_removes_the_upstream_oauth_reference_unread() {
        let policy = fallback::FallbackPolicy::parse(&LayerConfig::new(), "http").unwrap();
        let fallback = Arc::new(
            fallback::HttpSchemeFallback::new(
                &["http"],
                policy,
                LayerConfig::new(),
                "http",
                None,
                Default::default(),
            )
            .unwrap(),
        );
        let layer = HttpBackendLayer {
            part_limits: Default::default(),
            product_identity: Default::default(),
            name: "http".into(),
            factory: HttpBackendFactory,
            descriptor: HttpBackendFactory.descriptor(),
            state: RwLock::new(HttpLayerState {
                instances: Vec::new(),
                routes: build_routes(&[], Some(&fallback)),
            }),
            fallback: Some(fallback),
            replace_commit_seam: std::sync::Mutex::new(None),
        };
        let mut extensions = Extensions::new();
        ovstorage_plugin::ext::insert_resolved_oauth_credential(
            &mut extensions,
            &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
                backend_kind: "http".into(),
                keyring_handle: "access_token".into(),
            },
        )
        .unwrap();
        // An IP-literal origin: minting resolves no name and sends nothing.
        let url = address::parse("http://127.0.0.1:1/a.usd").unwrap();
        let (_, target, bearer) = layer.dispatch(&url, &mut extensions, None).await.unwrap();
        assert_eq!(target.backend_id.0, "http-fallback:http://127.0.0.1:1");
        assert!(bearer.is_none(), "a fallback fetch carries no bearer");
        assert!(
            extensions
                .get(ovstorage_plugin::ext::RESOLVED_OAUTH_CREDENTIAL)
                .is_none(),
            "the reference is removed from the request"
        );
    }

    #[test]
    fn root_info_for_cached_declines_if_routes_are_write_locked() {
        let layer = HttpBackendLayer {
            part_limits: Default::default(),
            product_identity: Default::default(),
            name: "http".into(),
            factory: HttpBackendFactory,
            descriptor: HttpBackendFactory.descriptor(),
            state: RwLock::new(HttpLayerState {
                instances: Vec::new(),
                routes: RouteTable::empty(),
            }),
            fallback: None,
            replace_commit_seam: std::sync::Mutex::new(None),
        };
        let url = Url::parse("https://example.com/object").unwrap();
        let during_write = thread::scope(|scope| {
            let write = layer.state.write();
            let layer = &layer;
            let url = &url;
            let (tx, rx) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let _ = tx.send(layer.root_info_for_cached(url, &Extensions::new()));
            });
            let result = rx.recv_timeout(ovstorage_plugin_test::HANG_GUARD);
            // Even if the lookup blocks, release it before the scope joins the worker.
            drop(write);
            result
        });
        assert!(
            during_write
                .expect("sync lookup must not wait for routes")
                .is_none()
        );
        assert_eq!(
            layer
                .root_info_for_cached(&url, &Extensions::new())
                .expect("uncontended lookup answers synchronously")
                .unwrap_err()
                .code(),
            ErrorCode::NoRoute
        );
    }

    #[tokio::test]
    async fn replace_connection_cancelled_after_probe_preserves_the_incumbent() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let first = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let second = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "second"));
        let prefix = "https://public.example/assets/";
        let cancel = CancellationToken::new();
        let commit_cancel = cancel.clone();
        let layer: LayerHandle = Arc::new(HttpBackendLayer {
            part_limits: Default::default(),
            product_identity: Default::default(),
            name: "http".into(),
            factory: HttpBackendFactory,
            descriptor: HttpBackendFactory.descriptor(),
            state: RwLock::new(HttpLayerState {
                instances: Vec::new(),
                routes: RouteTable::empty(),
            }),
            fallback: None,
            replace_commit_seam: std::sync::Mutex::new(Some(Arc::new(move || {
                commit_cancel.cancel();
            }))),
        });
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(first.endpoint(), prefix, "A"),
        )
        .await;
        let err = layer
            .replace_connection(
                replacement_request(
                    &incumbent.id,
                    replacement_connection(second.endpoint(), prefix, "B"),
                ),
                Some(cancel),
            )
            .await
            .unwrap_err();

        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(second.hits() > 0, "the successor must finish probing");
        let (snapshot, stream) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections, vec![incumbent.clone()]);
        assert!(!snapshot.updates);
        assert!(stream.is_none());
        assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
    }

    #[tokio::test]
    async fn replace_connection_rejects_unknown_incumbents_before_probing() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let prefix = "https://public.example/assets/";
        let layer = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(server.endpoint(), prefix, "A"),
        )
        .await;
        for key in [
            ConnectionKey {
                target: "http".into(),
                id: ConnectionId("missing".into()),
            },
            ConnectionKey {
                target: "other".into(),
                id: incumbent.id.clone(),
            },
        ] {
            let hits = server.hits();
            let err = layer
                .replace_connection(
                    Request::new(ReplaceConnectionRequest {
                        key,
                        connection: replacement_connection(server.endpoint(), prefix, "B"),
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::NotFound);
            assert_eq!(server.hits(), hits);
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(snapshot.connections, vec![incumbent.clone()]);
            assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
        }
    }

    #[tokio::test]
    async fn replace_connection_conflict_preserves_the_incumbent_and_redacts_the_prefix() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let first = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let second = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "second"));
        let third = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "third"));
        let prefix = "https://public.example/assets/";
        let occupied = "https://public.example/SECRET-path/";
        let layer = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(first.endpoint(), prefix, "A"),
        )
        .await;
        let other = add_http_connection(
            &layer,
            replacement_connection(third.endpoint(), occupied, "SECRET-label"),
        )
        .await;
        // Same-node conflicts include both spellings of the trailing slash.
        for candidate in [occupied, occupied.trim_end_matches('/')] {
            let err = layer
                .replace_connection(
                    replacement_request(
                        &incumbent.id,
                        replacement_connection(second.endpoint(), candidate, "SECRET-successor"),
                    ),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::RouteConflict);
            // Error construction redacts URLs and serializes the origin with `/`.
            assert_eq!(
                err.message(),
                "another connection already serves an address prefix on 'https://public.example/'"
            );
            assert!(!err.message().contains("SECRET"));
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(snapshot.connections, vec![incumbent.clone(), other.clone()]);
            assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
            assert_http_route(&layer, occupied, &other.id, b"third").await;
        }
    }

    #[tokio::test]
    async fn replace_connection_invalid_config_preserves_the_incumbent() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "first"));
        let prefix = "https://public.example/assets/";
        let layer = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let incumbent = add_http_connection(
            &layer,
            replacement_connection(server.endpoint(), prefix, "A"),
        )
        .await;
        let hits = server.hits();
        let err = layer
            .replace_connection(
                replacement_request(
                    &incumbent.id,
                    replacement_connection(server.endpoint(), "not a url", "B"),
                ),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(server.hits(), hits);
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections, vec![incumbent.clone()]);
        assert_http_route(&layer, prefix, &incumbent.id, b"first").await;
    }

    /// Two connections cannot publish one address space, and the trailing
    /// slash does not make a second one.
    ///
    /// The router merges `assets` and `assets/` onto one node and ranks them
    /// equal, so a refusal that keyed on bytes would report the second
    /// installation as successful and then serve its traffic over the first
    /// connection's origin, with nothing naming the substitution. A deployment
    /// that needs two origins under one path gives each an explicit `prefix`.
    ///
    /// The load-bearing line is the root comparison in `install`: it is what
    /// turns the second `add_connection` into an error instead of a silent
    /// second entry in the route table.
    #[tokio::test]
    async fn two_roots_on_one_path_cannot_both_publish_it() {
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let add = |root: &str, prefix: Option<&str>| {
            let layer = layer.clone();
            let config = match prefix {
                Some(prefix) => config_of(&[("root_url", root), ("prefix", prefix)]),
                None => config_of(&[("root_url", root)]),
            };
            async move {
                layer
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "http".into(),
                            connection: ConnectionRequest {
                                backend_kind: "http".into(),
                                config,
                                credentials: SecretBundle::default(),
                                persist: false,
                                display_name: None,
                            },
                        }),
                        None,
                    )
                    .await
            }
        };

        add("https://cdn.example.invalid/assets/", None)
            .await
            .expect("the first root publishes the prefix");
        let err = add(
            "https://other.invalid/assets/",
            Some("https://cdn.example.invalid/assets/"),
        )
        .await
        .expect_err("a second connection must not silently take the route");
        assert_eq!(err.code(), ErrorCode::RouteConflict);

        // The trailing slash is a spelling, not a second address space.
        let err = add(
            "https://other.invalid/assets/",
            Some("https://cdn.example.invalid/assets"),
        )
        .await
        .expect_err("a slash-differing spelling of a held prefix must be refused too");
        assert_eq!(err.code(), ErrorCode::RouteConflict);

        // The documented remedy has to actually work, or the refusal above is a
        // dead end rather than a redirection: a distinct explicit prefix
        // installs alongside.
        add(
            "https://other.invalid/assets/",
            Some("https://tenant-b.invalid/assets/"),
        )
        .await
        .expect("an explicit prefix gives the second connection its own space");
    }

    #[tokio::test]
    async fn a_cancelled_probe_fails_the_connection() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = match HttpBackendFactory
            .instantiate(
                &ConnectionRequest {
                    backend_kind: "http".into(),
                    config: config_of(&[("root_url", server.endpoint())]),
                    credentials: credential_bundle(&[("bearer_token", "tok")]),
                    persist: false,
                    display_name: None,
                },
                Some(cancel),
                &Default::default(),
            )
            .await
        {
            // A cancelled probe registers nothing: the host asked for the work
            // to stop, so inventing a connection state would be worse than
            // failing.
            Ok(_) => panic!("a cancelled probe must fail the connection"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn probe_reports_credential_and_reachability_failures_as_errors() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        async fn probe_root(root_url: &str) -> Result<Connection> {
            let layer: LayerHandle = HttpBackendLayerFactory::default()
                .create_backend("http", &LayerConfig::new(), None)
                .await
                .unwrap();
            layer
                .probe(
                    Request::new(LayerConnectionRequest {
                        target: "http".into(),
                        connection: ConnectionRequest {
                            backend_kind: "http".into(),
                            config: config_of(&[("root_url", root_url)]),
                            credentials: credential_bundle(&[("bearer_token", "tok")]),
                            persist: false,
                            display_name: None,
                        },
                    }),
                    None,
                )
                .await
        }

        // `probe` is the pre-flight verb, so unlike `add_connection` it must
        // surface a refusal rather than record it.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("401 Unauthorized", ""));
        let err = probe_root(server.endpoint())
            .await
            .expect_err("probe must surface a refused credential");
        assert_eq!(err.code(), ErrorCode::AuthRequired);

        // The contract names Transient for an unreachable backend.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        let err = probe_root(&format!("http://127.0.0.1:{port}/"))
            .await
            .expect_err("probe must surface an unreachable origin");
        assert_eq!(err.code(), ErrorCode::Transient);

        // A working origin still probes clean.
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let connection = probe_root(server.endpoint()).await.unwrap();
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
    }

    #[tokio::test]
    async fn credentials_are_refused_over_cleartext_except_on_loopback() {
        let err = instantiate_with_credentials(
            config_of(&[("root_url", "http://cdn.example.test/")]),
            credential_bundle(&[("bearer_token", "tok")]),
        )
        .await
        .err()
        .expect("a cleartext credential must be refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("cleartext"));

        // The message names the host, never the URL: `root_url` may carry
        // userinfo, which is one of the two channels this guard fires for.
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            validate_credential_transport(
                &address::parse(&format!("http://{host}:8080/assets/")).unwrap(),
            )
            .unwrap_or_else(|err| panic!("loopback host {host} must be exempt: {}", err.message()));
        }
        // A public name that merely ends in `localhost` is not loopback.
        assert!(
            validate_credential_transport(&address::parse("http://localhost.evil.test/").unwrap(),)
                .is_err()
        );
        // HTTPS is always fine.
        validate_credential_transport(&address::parse("https://cdn.example.test/").unwrap())
            .unwrap();
    }

    #[tokio::test]
    async fn userinfo_in_root_url_conflicts_with_every_authorization_writer() {
        // reqwest lifts userinfo into its own `Authorization` header and
        // `header()` appends, so allowing both would put two on the wire.
        for credentials in [
            credential_bundle(&[("bearer_token", "tok")]),
            credential_bundle(&[("username", "other"), ("password", "secret")]),
            credential_bundle(&[("secret_headers", "Authorization: Token opaque")]),
        ] {
            let err = instantiate_with_credentials(
                config_of(&[("root_url", "https://u:p@cdn.example.test/")]),
                credentials,
            )
            .await
            .err()
            .expect("userinfo plus another Authorization writer must be refused");
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(err.message().contains("userinfo"));
        }

        // Userinfo without a credential bundle is supported.
        // The reserved loopback endpoint closes without a response.
        // This path probes, and a probe against a resolvable name would put a
        // real credential on a real network from a unit test.
        let down = ScriptedForwardProxy::spawn_refusing();
        let port = url::Url::parse(down.endpoint()).unwrap().port().unwrap();
        instantiate_with_credentials(
            config_of(&[("root_url", &format!("http://u:p@127.0.0.1:{port}/"))]),
            SecretBundle::default(),
        )
        .await
        .expect("userinfo without a bundle is still supported");
    }

    #[tokio::test]
    async fn userinfo_coexists_with_non_authorization_secrets_and_guards_rotation() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "ok"));
        let root = server
            .endpoint()
            .replacen("http://", "http://alice:s3cret@", 1);
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let connection = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "http".into(),
                    connection: ConnectionRequest {
                        backend_kind: "http".into(),
                        config: config_of(&[("root_url", &root)]),
                        credentials: credential_bundle(&[("secret_headers", "X-Api-Key: first")]),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .expect("userinfo and a non-Authorization secret header are distinct channels");

        let first = server.requests();
        assert!(request_has_header(
            &first[0],
            "authorization",
            "Basic YWxpY2U6czNjcmV0"
        ));
        assert!(request_has_header(&first[0], "x-api-key", "first"));

        let err = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "http".into(),
                        id: connection.id.clone(),
                    },
                    credentials: credential_bundle(&[(
                        "secret_headers",
                        "Authorization: Token second",
                    )]),
                }),
                None,
            )
            .await
            .expect_err("rotation must not introduce a second Authorization writer");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);

        let rotated = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "http".into(),
                        id: connection.id,
                    },
                    credentials: credential_bundle(&[("secret_headers", "X-Api-Key: second")]),
                }),
                None,
            )
            .await
            .expect("rotation may replace a value without changing its channel shape");
        assert!(matches!(
            rotated.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        let requests = server.requests();
        let last = requests.last().unwrap();
        assert!(request_has_header(
            last,
            "authorization",
            "Basic YWxpY2U6czNjcmV0"
        ));
        assert!(request_has_header(last, "x-api-key", "second"));
    }

    #[tokio::test]
    async fn instantiated_backend_uses_root_url_for_requests() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = captured.clone();
        spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            let req = String::from_utf8_lossy(&request).to_string();
            *captured_clone.lock().unwrap() = req;
            let body = b"physical-bytes";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"x\"\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });

        let mut config = HashMap::new();
        config.insert(
            "root_url".into(),
            ConfigValue::String(format!("http://127.0.0.1:{port}/origin/")),
        );
        config.insert(
            "prefix".into(),
            ConfigValue::String("https://datasets.example/".into()),
        );
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse("https://datasets.example/file.bin").unwrap(),
        };
        let result = instance
            .backend
            .read(target, ReadOptions::default(), None)
            .await
            .unwrap();
        match result {
            ReadResult::Stream { mut stream, .. } => {
                use futures::StreamExt;
                let mut got = Vec::new();
                while let Some(chunk) = stream.next().await {
                    got.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(got, b"physical-bytes");
            }
            other => panic!("expected Stream, got {other:?}"),
        }
        let line = captured.lock().unwrap().clone();
        assert!(
            line.starts_with("GET /origin/file.bin "),
            "expected request line under root_url path, got: {line:?}"
        );
    }

    #[tokio::test]
    async fn ranged_read_uses_content_range_total_for_size() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (idx, (mut stream, _)) in incoming_http_requests(&listener).take(2).enumerate() {
                if idx == 0 {
                    // `Connection: close` so the ranged GET opens conn #1 instead
                    // of reusing this socket, which the fixture closes here.
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nETag: \"abc\"\r\nConnection: close\r\n\r\n";
                    stream.write_all(response.as_bytes()).unwrap();
                } else {
                    let body = b"0123456789";
                    let response = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes 0-9/1000\r\nETag: \"abc\"\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                }
            }
        });

        let backend = HttpBackend::new();
        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.bin")).unwrap();
        let stat = backend
            .stat(target(addr.clone()), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(stat.size, Some(1000));
        let (bytes, info) = buffer_read(
            backend
                .read(
                    target(addr.clone()),
                    ReadOptions {
                        range: Some(ByteRange {
                            start: 0,
                            end_inclusive: Some(9),
                        }),
                        if_match: stat.etag.clone(),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"0123456789");
        assert_eq!(info.size, Some(1000));
    }

    #[tokio::test]
    async fn streaming_read_without_content_length_leaves_size_unknown() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let response =
                "HTTP/1.1 200 OK\r\nETag: \"chunky\"\r\nTransfer-Encoding: chunked\r\n\r\n";
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(b"5\r\nhello\r\n0\r\n\r\n").unwrap();
        });

        let backend = HttpBackend::new();
        let (mut stream, info) = match backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/chunked.txt")).unwrap()),
                ReadOptions::default(),
                None,
            )
            .await
            .unwrap()
        {
            ReadResult::Stream { stream, info } => (stream, info),
            other => panic!("expected Stream, got {other:?}"),
        };
        assert_eq!(info.size, None);
        use futures::StreamExt;
        let mut got = Vec::new();
        while let Some(chunk) = stream.next().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, b"hello");
    }

    mod refused_head_stat {
        use super::*;
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};

        const LAST_MODIFIED: &str = "Wed, 21 Oct 2015 07:28:00 GMT";

        fn refusing_origin(head_status: u16) -> Responder {
            let head = ScriptedResponse {
                status: head_status,
                headers: vec![],
                body: vec![],
            };
            let partial = ScriptedResponse {
                status: 206,
                headers: vec![
                    ("Content-Range".into(), "bytes 0-0/5".into()),
                    ("ETag".into(), "\"abc\"".into()),
                    ("Last-Modified".into(), LAST_MODIFIED.into()),
                ],
                body: vec![b'a'],
            };
            Responder::start(vec![
                Route::new("HEAD", "/object.bin", head),
                Route::new("GET", "/object.bin", partial).requiring_header("range", "bytes=0-0"),
            ])
            .unwrap()
        }

        async fn stat_at(
            instance: &InstantiatedBackend,
            origin: &Responder,
            path: &str,
        ) -> Result<ObjectInfo> {
            let target = ResolvedTarget {
                backend_id: instance.backend_id.clone(),
                resolved_address: address::parse(&format!("http://{}{path}", origin.addr()))?,
            };
            instance
                .backend
                .stat(target, StatOptions::default(), None)
                .await
        }

        fn assert_partial_metadata(info: &ObjectInfo, head_status: u16) {
            assert_eq!(info.size, Some(5), "HEAD {head_status}");
            assert_eq!(info.etag.as_deref(), Some("abc"), "HEAD {head_status}");
            assert_eq!(
                info.etag_strength,
                EtagStrength::Strong,
                "HEAD {head_status}"
            );
            assert_eq!(
                info.mtime,
                Some(httpdate::parse_http_date(LAST_MODIFIED).unwrap()),
                "HEAD {head_status}"
            );
        }

        fn assert_head_then_ranged_get(origin: &Responder, path: &str, head_status: u16) {
            let requests = origin.captures();
            assert_eq!(requests.len(), 2, "HEAD {head_status}: {requests:?}");
            assert_eq!(requests[0].method, "HEAD", "HEAD {head_status}");
            assert_eq!(requests[0].path, path, "HEAD {head_status}");
            assert_eq!(requests[1].method, "GET", "HEAD {head_status}");
            assert_eq!(requests[1].path, path, "HEAD {head_status}");
            assert_eq!(
                requests[1].header("range"),
                Some("bytes=0-0"),
                "HEAD {head_status}"
            );
        }

        #[tokio::test]
        async fn ranged_get_stats_the_same_presigned_url() {
            let path = "/object.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef";
            for status in [403, 405] {
                let origin = refusing_origin(status);
                let instance = instantiate_backend(config_of(&[("root_url", &origin.base_url())]));
                let info = stat_at(&instance, &origin, path)
                    .await
                    .unwrap_or_else(|err| panic!("HEAD {status}: {err}"));
                assert_partial_metadata(&info, status);
                assert_head_then_ranged_get(&origin, path, status);
            }
        }

        #[tokio::test]
        async fn ranged_get_requires_a_usable_content_range_total() {
            for content_range in [None, Some("bytes 0-0/*"), Some("malformed/5")] {
                let head = ScriptedResponse {
                    status: 403,
                    headers: vec![],
                    body: vec![],
                };
                let partial = ScriptedResponse {
                    status: 206,
                    headers: content_range
                        .into_iter()
                        .map(|value| ("Content-Range".into(), value.into()))
                        .collect(),
                    body: vec![b'a'],
                };
                let origin = Responder::start(vec![
                    Route::new("HEAD", "/object.bin", head),
                    Route::new("GET", "/object.bin", partial)
                        .requiring_header("range", "bytes=0-0"),
                ])
                .unwrap();
                let instance = instantiate_backend(config_of(&[("root_url", &origin.base_url())]));
                let err = stat_at(&instance, &origin, "/object.bin")
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), ErrorCode::Internal, "{content_range:?}");
            }
        }

        #[tokio::test]
        async fn ranged_get_follows_the_redirect_to_the_presigned_url() {
            let destination = refusing_origin(403);
            let path = "/object.bin?X-Amz-Signature=sig";
            let redirect = ScriptedResponse {
                status: 302,
                headers: vec![(
                    "Location".into(),
                    format!("http://{}{path}", destination.addr()),
                )],
                body: vec![],
            };
            let origin = Responder::start(vec![
                Route::new("HEAD", "/", redirect.clone()),
                Route::new("GET", "/", redirect),
            ])
            .unwrap();
            let instance = instantiate_backend(config_of(&[("root_url", &origin.base_url())]));
            let info = stat_at(&instance, &origin, "/obj.bin").await.unwrap();
            assert_partial_metadata(&info, 403);
            assert_head_then_ranged_get(&origin, "/obj.bin", 403);
            assert_head_then_ranged_get(&destination, path, 403);
        }

        #[tokio::test]
        async fn forbidden_head_and_get_return_permission_denied() {
            let forbidden = ScriptedResponse {
                status: 403,
                headers: vec![],
                body: vec![],
            };
            let origin = Responder::start(vec![
                Route::new("HEAD", "/", forbidden.clone()),
                Route::new("GET", "/", forbidden),
            ])
            .unwrap();
            let instance = instantiate_backend(config_of(&[("root_url", &origin.base_url())]));
            let err = stat_at(&instance, &origin, "/object.bin")
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::PermissionDenied);
            assert_head_then_ranged_get(&origin, "/object.bin", 403);
        }

        #[tokio::test]
        async fn opting_out_returns_the_head_error_without_a_get() {
            for (status, expected) in [
                (403, ErrorCode::PermissionDenied),
                (405, ErrorCode::Unsupported),
            ] {
                let origin = refusing_origin(status);
                let mut config = config_of(&[("root_url", &origin.base_url())]);
                config.insert("allow_range_stat_fallback".into(), ConfigValue::Bool(false));
                let instance = instantiate_backend(config);
                let err = stat_at(&instance, &origin, "/object.bin")
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), expected, "HEAD {status}");
                let requests = origin.captures();
                assert_eq!(requests.len(), 1, "HEAD {status}: {requests:?}");
                assert_eq!(requests[0].method, "HEAD", "HEAD {status}");
                assert_eq!(requests[0].path, "/object.bin", "HEAD {status}");
            }
        }
    }

    #[tokio::test]
    async fn stat_fallback_rejects_200_when_range_is_ignored() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (idx, (mut stream, _)) in incoming_http_requests(&listener).take(2).enumerate() {
                if idx == 0 {
                    // `Connection: close` so reqwest does not pool this socket: the
                    // fixture closes conn #0 right after this reply, and without the
                    // close hint reqwest may reuse the dead connection for the
                    // fallback ranged GET, surfacing a Transient connect error
                    // instead of the Unsupported we assert. Force a fresh conn #1.
                    stream
                        .write_all(
                            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                } else {
                    let body = vec![b'A'; 4096];
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"big\"\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                }
            }
        });

        let mut config = HashMap::new();
        config.insert(
            "root_url".into(),
            ConfigValue::String(format!("http://127.0.0.1:{port}/")),
        );
        config.insert("allow_range_stat_fallback".into(), ConfigValue::Bool(true));
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.bin"))
                .unwrap(),
        };
        let err = instance
            .backend
            .stat(target, StatOptions::default(), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    #[tokio::test]
    async fn stat_distinguishes_lengthless_head_from_zero_length_and_range_total() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (idx, (mut stream, _)) in incoming_http_requests(&listener).take(6).enumerate() {
                let response = match idx {
                    0 => {
                        "HTTP/1.1 200 OK\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n"
                    }
                    1 => {
                        "HTTP/1.1 200 OK\r\nContent-Range: bytes 0-9/0\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n"
                    }
                    2 => {
                        "HTTP/1.1 200 OK\r\nContent-Range: malformed/5\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n"
                    }
                    3 => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n"
                    }
                    4 => {
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    5 => {
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/17\r\nContent-Length: 1\r\nConnection: close\r\n\r\nX"
                    }
                    _ => unreachable!(),
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let mut config = HashMap::new();
        config.insert(
            "root_url".into(),
            ConfigValue::String(format!("http://127.0.0.1:{port}/")),
        );
        config.insert("allow_range_stat_fallback".into(), ConfigValue::Bool(true));
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.bin"))
                .unwrap(),
        };

        let lengthless = instance
            .backend
            .stat(target.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(lengthless.size, None);

        let impossible_range = instance
            .backend
            .stat(target.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(impossible_range.size, None);

        let malformed_range = instance
            .backend
            .stat(target.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(malformed_range.size, None);

        let explicit_empty = instance
            .backend
            .stat(target.clone(), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(explicit_empty.size, Some(0));

        let range_total = instance
            .backend
            .stat(target, StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(range_total.size, Some(17));
    }

    /// The stack-wide product identity the host forwards under
    /// `ovstorage_product_name` / `ovstorage_product_version` reaches the wire
    /// as the leading `User-Agent` product token — the string an origin's
    /// logs and access policies key on — ahead of a configured agent.
    #[tokio::test]
    async fn configured_product_identity_becomes_the_user_agent() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_fixture = Arc::clone(&captured);
        spawn_http_fixture(move || {
            for (mut stream, request) in incoming_http_requests(&listener).take(1) {
                *captured_fixture.lock().unwrap() = String::from_utf8_lossy(&request).into_owned();
                let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"abc\"\r\nConnection: close\r\n\r\n";
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let instance = instantiate_backend(config_of(&[
            ("root_url", &format!("http://127.0.0.1:{port}/")),
            ("ovstorage_product_name", "AcmeApp"),
            ("ovstorage_product_version", "4.2"),
            ("default_headers", "User-Agent=legacy"),
        ]));
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.txt"))
                .unwrap(),
        };
        instance
            .backend
            .stat(target, StatOptions::default(), None)
            .await
            .unwrap();

        let request = captured.lock().unwrap().clone();
        let user_agents: Vec<&str> = request
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
            .map(|line| line.split_once(':').unwrap().1.trim())
            .collect();
        assert_eq!(
            user_agents,
            vec!["AcmeApp/4.2 legacy"],
            "expected exactly one User-Agent led by the product token and keeping the configured agent; request was:\n{request}"
        );
    }

    /// Without a configured agent the token is the whole `User-Agent`, and a
    /// configured agent that already leads with the token is not doubled.
    #[test]
    fn product_token_leads_a_configured_user_agent_once() {
        use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
        let agent = |headers: HeaderMap| {
            headers
                .get(USER_AGENT)
                .map(|value| value.to_str().unwrap().to_string())
        };
        assert_eq!(
            agent(lead_user_agent(HeaderMap::new(), None).unwrap()),
            None
        );
        assert_eq!(
            agent(lead_user_agent(HeaderMap::new(), Some("Kit/107.1")).unwrap()).as_deref(),
            Some("Kit/107.1")
        );
        let mut configured = HeaderMap::new();
        configured.insert(USER_AGENT, HeaderValue::from_static("corp-agent/2"));
        assert_eq!(
            agent(lead_user_agent(configured.clone(), None).unwrap()).as_deref(),
            Some("corp-agent/2")
        );
        assert_eq!(
            agent(lead_user_agent(configured, Some("Kit/107.1")).unwrap()).as_deref(),
            Some("Kit/107.1 corp-agent/2")
        );
        let mut led = HeaderMap::new();
        led.insert(
            USER_AGENT,
            HeaderValue::from_static("Kit/107.1 corp-agent/2"),
        );
        assert_eq!(
            agent(lead_user_agent(led, Some("Kit/107.1")).unwrap()).as_deref(),
            Some("Kit/107.1 corp-agent/2")
        );
    }

    /// `Content-MD5` describes the transferred entity, so the fallback's
    /// one-byte 206 carries the digest of a slice; surfacing it would hand
    /// consumers a one-byte digest next to the whole-object size. Only a
    /// provably whole response contributes the checksum.
    #[tokio::test]
    async fn a_partial_responses_content_md5_is_not_the_objects_checksum() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (idx, (mut stream, _)) in incoming_http_requests(&listener).take(2).enumerate() {
                if idx == 0 {
                    stream
                        .write_all(
                            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 206 Partial Content\r\nContent-Length: 1\r\n\
                              Content-Range: bytes 0-0/15\r\nETag: \"abc\"\r\n\
                              Content-MD5: 1B2M2Y8AsgTpgAmY7PhCfg==\r\nConnection: close\r\n\r\nT",
                        )
                        .unwrap();
                }
            }
        });

        let mut config = HashMap::new();
        config.insert(
            "root_url".into(),
            ConfigValue::String(format!("http://127.0.0.1:{port}/")),
        );
        config.insert("allow_range_stat_fallback".into(), ConfigValue::Bool(true));
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.bin"))
                .unwrap(),
        };
        let stat = instance
            .backend
            .stat(target, StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(stat.size, Some(15));
        assert_eq!(stat.etag.as_deref(), Some("abc"));
        assert!(
            stat.checksums.get(&ChecksumAlgorithm::md5()).is_none(),
            "a slice digest is not the object's checksum"
        );
    }

    /// The whole-object gate, over every response shape it discriminates.
    #[test]
    fn content_md5_is_surfaced_only_for_provably_whole_responses() {
        let mut headers = HashMap::new();
        headers.insert(
            "content-md5".to_string(),
            "1B2M2Y8AsgTpgAmY7PhCfg==".to_string(),
        );
        let md5 = ChecksumAlgorithm::md5();
        assert!(checksums_from_headers(200, &headers).get(&md5).is_some());
        // A 206 whose range provably spans the whole object still counts.
        headers.insert("content-range".to_string(), "bytes 0-14/15".to_string());
        assert!(checksums_from_headers(206, &headers).get(&md5).is_some());
        // A slice does not.
        headers.insert("content-range".to_string(), "bytes 0-0/15".to_string());
        assert!(checksums_from_headers(206, &headers).get(&md5).is_none());
        // Nor does a range against an unknown total.
        headers.insert("content-range".to_string(), "bytes 0-14/*".to_string());
        assert!(checksums_from_headers(206, &headers).get(&md5).is_none());
        // Nor a 206 that carries no range at all.
        headers.remove("content-range");
        assert!(checksums_from_headers(206, &headers).get(&md5).is_none());
        // A value that is not the base64 of a 16-byte digest is no digest:
        // 16 ASCII characters must not be mistaken for the raw bytes.
        headers.insert("content-md5".to_string(), "abcdefghijklmnop".to_string());
        assert!(checksums_from_headers(200, &headers).get(&md5).is_none());
        // Hex spellings belong to cloud headers, not Content-MD5.
        headers.insert(
            "content-md5".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        );
        assert!(checksums_from_headers(200, &headers).get(&md5).is_none());
    }

    #[tokio::test]
    async fn stat_does_not_fallback_after_a_blocked_redirect() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let server = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "").with_header("Location", "/moved"),
        );
        let instance = instantiate_with_credentials(
            config_of(&[("root_url", server.endpoint()), ("redirect_policy", "none")]),
            SecretBundle::default(),
        )
        .await
        .unwrap();
        let err = instance
            .backend
            .stat(
                ResolvedTarget {
                    backend_id: instance.backend_id.clone(),
                    resolved_address: address::parse(&format!("{}/object.bin", server.endpoint()))
                        .unwrap(),
                },
                StatOptions::default(),
                None,
            )
            .await
            .expect_err("a disabled redirect policy is not a HEAD limitation");
        assert_eq!(err.code(), ErrorCode::Unsupported);
        assert_eq!(
            server.hits(),
            1,
            "the redirect failure must not trigger a ranged GET fallback"
        );
    }

    /// The redirect chain's deadline is shared across hops, not granted to each
    /// hop anew. Hop one answers after a pause well inside the budget; hop two
    /// answers after a delay that lies between the two possible deadlines: a
    /// deadline shared across the chain has only the budget less hop one's
    /// pause left and fires first, so the call fails, whereas one granted to
    /// hop two alone would still have the whole budget and let the answer
    /// through, so the call succeeds. The outcome tells the two apart, decided
    /// in the runtime between the timer and the answer rather than by anything
    /// the test measures after waking up. Each side has half of hop one's
    /// pause as its margin, and a slow host stretches hop one and hop two's
    /// delay alike, which moves the shared case further from the line. The
    /// fixture waits for hop two for a bounded time and reads it under a
    /// bounded timeout, so a hop one that overran the budget fails the test
    /// with a named reason instead of hanging it on a connection that never
    /// comes, and every path through the fixture terminates.
    #[tokio::test]
    async fn redirect_hops_share_one_total_timeout() {
        const FIRST_HOP_PAUSE: Duration = Duration::from_millis(800);
        const BUDGET: Duration = Duration::from_millis(2000);
        /// Hop two's answer lands after the shared deadline (budget less hop
        /// one's pause) and before a per-hop one (the whole budget).
        const SECOND_HOP_DELAY: Duration = Duration::from_millis(1600);
        /// How long the fixture waits for the client to request hop two, and
        /// then for its request bytes.
        const SECOND_HOP_WAIT: Duration = Duration::from_secs(10);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (second_hop_tx, second_hop_rx) = std::sync::mpsc::channel::<()>();
        let fixture = spawn_http_fixture(move || {
            let (mut first, _) = incoming_http_requests(&listener).next().unwrap();
            thread::sleep(FIRST_HOP_PAUSE);
            let _ = first.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /second\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            drop(first);
            let listener = ovstorage_plugin_test::PollingListener::from_listener(listener).unwrap();
            let give_up = std::time::Instant::now() + SECOND_HOP_WAIT;
            let Ok(Some((mut second, _))) =
                listener.accept_while(|| std::time::Instant::now() < give_up)
            else {
                return;
            };
            let _ = second_hop_tx.send(());
            // The read below blocks, but not for good: a deadline that fell
            // between this accept and the client's request leaves the
            // connection idle in the client's pool.
            let _ = second.set_read_timeout(Some(SECOND_HOP_WAIT));
            let _ = read_http_headers(&mut second);
            thread::sleep(SECOND_HOP_DELAY);
            let _ = second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });

        let client = build_client(
            true,
            reqwest::header::HeaderMap::new(),
            None,
            &Arc::new(fallback::MetadataRefusingResolver::system()),
        )
        .unwrap();
        let credentials = HttpCredentials::default();
        let scope = FollowScope::SameOrigin;
        let origin_headers = reqwest::header::HeaderMap::new();
        let hop_client = HopClient::ready(client.clone());
        let context = HttpRequestContext {
            client: &client,
            hop_client: &hop_client,
            cache: None,
            fallback_query_client: None,
            credentials: &credentials,
            redirects: Some(&scope),
            origin_headers: &origin_headers,
            sends_default_headers: false,
            sends_crossing_default_headers: false,
            full_body_range_fallback: false,
        };
        let result = send_following_redirects_with_timeout(
            &context,
            reqwest::Method::GET,
            &address::parse(&format!("{endpoint}/first")).unwrap(),
            RedirectMode::Configured,
            &RequestHeaders::default(),
            RequestClass::Data,
            BUDGET,
        )
        .await;
        // Let go of the client before joining the fixture, so a connection it
        // kept idle is closed and cannot hold the fixture's read.
        drop(client);
        second_hop_rx.try_recv().expect(
            "hop one answered well inside the budget, so hop two must have been requested; \
             it was not, so the deadline fired with only one hop to share",
        );
        let err = result.expect_err(
            "hop two answered inside a budget of its own, so a deadline granted to the hop \
             let the answer through; a deadline shared with hop one's pause fires before \
             that answer",
        );
        assert_eq!(err.code(), ErrorCode::Transient);
        fixture.join().unwrap();
    }

    /// The idle budget the body-timeout tests give their client. Short enough
    /// to keep the tests fast, and many times the paced fixture's chunk gap.
    const TEST_IDLE: Duration = Duration::from_secs(1);
    /// Gap between two paced body chunks: well inside [`TEST_IDLE`].
    const PACED_GAP: Duration = Duration::from_millis(200);
    /// Paced chunks sent; with [`PACED_GAP`] the body lasts about four times
    /// [`TEST_IDLE`], so a total deadline of that length could not let it
    /// through.
    const PACED_CHUNKS: usize = 20;
    /// The silence a stalling fixture keeps before it finishes a valid
    /// response: three idle budgets. Only an enforced idle budget can fail a
    /// read against it, and only one enforced at about [`TEST_IDLE`] fails it
    /// before the silence ends.
    const STALL: Duration = Duration::from_secs(3);

    /// What a timeout fixture does after accepting one request.
    #[derive(Clone, Copy)]
    enum BodyPacing {
        /// Send headers, then [`PACED_CHUNKS`] chunks [`PACED_GAP`] apart.
        Paced,
        /// Send headers and one chunk, go silent for [`STALL`], then send the
        /// rest of the body and end it cleanly.
        StallAfterFirstChunk,
        /// Send nothing for [`STALL`], then the whole response.
        WithholdHeaders,
    }

    /// The bytes a [`BodyPacing::Paced`] fixture sends, in order.
    fn paced_body() -> Vec<u8> {
        (0..PACED_CHUNKS)
            .flat_map(|index| format!("chunk-{index:02};").into_bytes())
            .collect()
    }

    /// What a paced read's request context borrows.
    struct PacedClient {
        client: reqwest::Client,
        /// These reads follow no hop to another origin, so the hop client
        /// is the client itself.
        hop_client: HopClient,
        credentials: HttpCredentials,
        origin_headers: reqwest::header::HeaderMap,
    }

    /// One-request fixture that times its response by `pacing`, and a client
    /// whose idle budget is [`TEST_IDLE`], for [`paced_context`] to borrow.
    fn spawn_paced_origin(pacing: BodyPacing) -> (Url, PacedClient) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = address::parse(&format!(
            "http://{}/paced.bin",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        spawn_http_fixture(move || {
            let Some((mut stream, _)) = incoming_http_requests(&listener).next() else {
                return;
            };
            // A stalling fixture finishes a valid response after its silence
            // rather than closing the socket, so a client that does not
            // enforce the idle budget reads the whole body and the test fails.
            if matches!(pacing, BodyPacing::WithholdHeaders) {
                thread::sleep(STALL);
            }
            let head = "HTTP/1.1 200 OK\r\nETag: \"paced\"\r\nTransfer-Encoding: chunked\r\n\r\n";
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }
            for index in 0..PACED_CHUNKS {
                let chunk = format!("chunk-{index:02};");
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    return;
                }
                match pacing {
                    BodyPacing::Paced => thread::sleep(PACED_GAP),
                    BodyPacing::StallAfterFirstChunk if index == 0 => thread::sleep(STALL),
                    BodyPacing::StallAfterFirstChunk | BodyPacing::WithholdHeaders => {}
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        });
        let client = build_client_with_idle(
            true,
            reqwest::header::HeaderMap::new(),
            None,
            &Arc::new(fallback::MetadataRefusingResolver::system()),
            TEST_IDLE,
        )
        .unwrap();
        let paced = PacedClient {
            hop_client: HopClient::ready(client.clone()),
            client,
            credentials: HttpCredentials::default(),
            origin_headers: reqwest::header::HeaderMap::new(),
        };
        (url, paced)
    }

    fn paced_context(paced: &PacedClient) -> HttpRequestContext<'_> {
        HttpRequestContext {
            client: &paced.client,
            hop_client: &paced.hop_client,
            cache: None,
            fallback_query_client: None,
            credentials: &paced.credentials,
            redirects: Some(&FollowScope::SameOrigin),
            origin_headers: &paced.origin_headers,
            sends_default_headers: false,
            sends_crossing_default_headers: false,
            full_body_range_fallback: false,
        }
    }

    /// A streamed read of the paced origin, with the default split limits,
    /// through the owned snapshot a streamed read keeps.
    async fn stream_paced(
        url: &Url,
        paced: PacedClient,
    ) -> Result<(ObjectInfo, ovstorage_plugin::ReadStream)> {
        let context = OwnedHttpRequestContext {
            client: Arc::new(paced.client),
            hop_client: Arc::new(paced.hop_client),
            cache: None,
            fallback_query_client: None,
            credentials: Arc::new(paced.credentials),
            redirects: Some(FollowScope::SameOrigin),
            origin_headers: paced.origin_headers,
            sends_default_headers: false,
            sends_crossing_default_headers: false,
            full_body_range_fallback: false,
        };
        request_streaming(
            context,
            url.clone(),
            url.clone(),
            RequestHeaders::default(),
            &PartLimiter::new(ParallelReadConfig::default()),
            None,
        )
        .await
    }

    /// Drain a read stream, returning its bytes or its first error.
    async fn drain(mut stream: ovstorage_plugin::ReadStream) -> Result<Vec<u8>> {
        use futures::StreamExt;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk?);
        }
        Ok(bytes)
    }

    /// A buffered read whose body lasts several idle budgets, with no
    /// gap as long as one, returns the whole body. A total deadline on the
    /// request would cut it off.
    #[tokio::test]
    async fn buffered_read_outlasting_the_idle_budget_completes_while_bytes_flow() {
        let (url, paced) = spawn_paced_origin(BodyPacing::Paced);
        let context = paced_context(&paced);
        let response = request(
            &context,
            "GET",
            &url,
            RequestHeaders::default(),
            RequestClass::Data,
            None,
        )
        .await
        .expect("a body that never pauses for the idle budget must complete");
        assert_eq!(response.body, paced_body());
    }

    /// The streamed read path gets the same idle-only treatment.
    #[tokio::test]
    async fn streamed_read_outlasting_the_idle_budget_completes_while_bytes_flow() {
        let (url, paced) = spawn_paced_origin(BodyPacing::Paced);
        let (_, stream) = stream_paced(&url, paced)
            .await
            .expect("response headers arrive at once");
        let body = drain(stream)
            .await
            .expect("a body that never pauses for the idle budget must complete");
        assert_eq!(body, paced_body());
    }

    /// A body that goes silent for longer than the idle budget fails
    /// as `Transient`, on both read paths, rather than waiting for the caller
    /// to cancel.
    #[tokio::test]
    async fn a_body_silent_past_the_idle_budget_fails_transient() {
        let (url, paced) = spawn_paced_origin(BodyPacing::StallAfterFirstChunk);
        let context = paced_context(&paced);
        let started = std::time::Instant::now();
        let err = request(
            &context,
            "GET",
            &url,
            RequestHeaders::default(),
            RequestClass::Data,
            None,
        )
        .await
        .map(|_| ())
        .expect_err("a stalled buffered read must fail");
        assert_eq!(err.code(), ErrorCode::Transient, "{err}");
        assert!(
            started.elapsed() < STALL,
            "the idle budget, not the end of the fixture's silence, must end the read"
        );

        let (url, paced) = spawn_paced_origin(BodyPacing::StallAfterFirstChunk);
        let started = std::time::Instant::now();
        let (_, stream) = stream_paced(&url, paced)
            .await
            .expect("response headers arrive at once");
        let err = drain(stream)
            .await
            .expect_err("a stalled streamed read must fail");
        assert_eq!(err.code(), ErrorCode::Transient, "{err}");
        assert!(
            started.elapsed() < STALL,
            "the idle budget, not the end of the fixture's silence, must end the read"
        );
    }

    /// The header phase is unchanged: an origin that withholds its
    /// response headers past the idle budget still fails the read as
    /// `Transient`.
    #[tokio::test]
    async fn withheld_response_headers_still_fail_at_the_idle_budget() {
        let (url, paced) = spawn_paced_origin(BodyPacing::WithholdHeaders);
        let context = paced_context(&paced);
        let started = std::time::Instant::now();
        let err = request(
            &context,
            "GET",
            &url,
            RequestHeaders::default(),
            RequestClass::Data,
            None,
        )
        .await
        .map(|_| ())
        .expect_err("withheld headers must fail the read");
        assert_eq!(err.code(), ErrorCode::Transient, "{err}");
        assert!(
            started.elapsed() < STALL,
            "the client's idle budget, not the end of the fixture's silence, must end the wait"
        );
    }

    #[tokio::test]
    async fn streaming_read_cancels_mid_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let response =
                "HTTP/1.1 200 OK\r\nETag: \"slow\"\r\nTransfer-Encoding: chunked\r\n\r\n";
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(b"5\r\nfirst\r\n").unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_secs(2));
            let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
        });

        let backend = HttpBackend::new();
        let target = ResolvedTarget {
            backend_id: BackendId("http".into()),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/x.bin")).unwrap(),
        };
        let token = CancellationToken::new();
        let result = backend
            .read(target, ReadOptions::default(), Some(token.clone()))
            .await
            .unwrap();
        let mut stream = match result {
            ReadResult::Stream { stream, .. } => stream,
            other => panic!("expected Stream, got {other:?}"),
        };
        use futures::StreamExt;
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"first");
        token.cancel();
        let next = stream.next().await.unwrap();
        let err = next.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn the_default_backend_follows_a_cross_origin_redirect() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let destination = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{}/redirected", destination.endpoint())),
        );

        let backend = HttpBackend::new();
        let read = backend
            .read(
                target(address::parse(&format!("{}/x.txt", origin.endpoint())).unwrap()),
                ReadOptions::default(),
                None,
            )
            .await
            .expect("the default policy follows a hop to another origin");
        let ReadResult::Stream { mut stream, .. } = read else {
            panic!("expected Stream");
        };
        use futures::StreamExt;
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body, b"followed");
        assert_eq!((origin.hits(), destination.hits()), (1, 1));
    }

    #[tokio::test]
    async fn a_per_principal_bearer_is_followed_across_origins_and_stays_on_its_own() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let destination = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "followed"));
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", format!("{}/elsewhere", destination.endpoint())),
        );

        let backend = HttpBackend::new();
        backend
            .read_with_bearer(
                target(address::parse(&format!("{}/object", origin.endpoint())).unwrap()),
                ReadOptions::default(),
                Some(SecretBytes(b"access-token".to_vec())),
                None,
            )
            .await
            .expect("a bearer request follows a hop to another origin");
        let sent = origin.requests();
        assert_eq!(sent.len(), 1);
        assert!(
            request_has_header(&sent[0], "authorization", "Bearer access-token"),
            "{}",
            sent[0]
        );
        let received = destination.requests();
        assert_eq!(received.len(), 1);
        assert!(
            !received[0].to_ascii_lowercase().contains("authorization")
                && !received[0].contains("access-token"),
            "the bearer never reaches another origin: {}",
            received[0]
        );
    }

    #[test]
    fn parse_content_range_total_handles_well_formed_header() {
        let header = "bytes 0-9/1000".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), Some(1000));
        let header = "bytes 0-0/1".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), Some(1));
    }

    #[test]
    fn parse_content_range_total_returns_none_for_unknown_total() {
        let header = "bytes 0-9/*".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), None);
        let header = "bytes 0-9/0".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), None);
        let header = "malformed/5".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), None);
        let header = "garbage".to_string();
        assert_eq!(parse_content_range_total(Some(&header)), None);
        assert_eq!(parse_content_range_total(None), None);
    }

    fn spawn_closed_range_origin(
        content_range: Option<&'static str>,
        body: &'static [u8],
        etag: &'static str,
    ) -> (ResolvedTarget, thread::JoinHandle<()>) {
        spawn_closed_range_origin_with_length(content_range, body, etag, Some(body.len()))
    }

    fn spawn_closed_range_origin_with_length(
        content_range: Option<&'static str>,
        body: &'static [u8],
        etag: &'static str,
        content_length: Option<usize>,
    ) -> (ResolvedTarget, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            assert!(
                String::from_utf8_lossy(&request)
                    .to_ascii_lowercase()
                    .contains("range: bytes=5-9")
            );
            let content_range = content_range
                .map(|value| format!("Content-Range: {value}\r\n"))
                .unwrap_or_default();
            let content_length = content_length
                .map(|value| format!("Content-Length: {value}\r\n"))
                .unwrap_or_default();
            let mut response = format!(
                "HTTP/1.1 206 Partial Content\r\n{content_length}{content_range}ETag: \"{etag}\"\r\nConnection: close\r\n\r\n",
            ).into_bytes();
            response.extend_from_slice(body);
            let _ = stream.write_all(&response);
        });
        (
            target(address::parse(&format!("http://127.0.0.1:{port}/obj.bin")).unwrap()),
            fixture,
        )
    }

    fn closed_range_options() -> ReadOptions {
        ReadOptions {
            range: Some(ByteRange {
                start: 5,
                end_inclusive: Some(9),
            }),
            ..ReadOptions::default()
        }
    }

    #[tokio::test]
    async fn closed_range_read_returns_a_stream() {
        let (target, fixture) = spawn_closed_range_origin(Some("bytes 5-9/100"), b"56789", "abc");
        let result = HttpBackend::new()
            .read(target, closed_range_options(), None)
            .await
            .unwrap();
        assert!(matches!(result, ReadResult::Stream { .. }));
        let (bytes, info) = buffer_read(result).await;
        assert_eq!(bytes, b"56789");
        assert_eq!(info.size, Some(100));
        assert_eq!(info.etag.as_deref(), Some("abc"));
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn closed_range_stream_refuses_a_content_range_mismatch() {
        for served in [
            "bytes 0-4/100",
            "bytes 4-8/100",
            "bytes 6-9/100",
            "bytes 5-10/100",
            "bytes 5-7/100",
            "bytes 5-7/*",
            "bytes 5-7/9",
            "bytes 5-7/10",
        ] {
            let (target, fixture) = spawn_closed_range_origin(Some(served), b"56789", "abc");
            let err = HttpBackend::new()
                .read(target, closed_range_options(), None)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal, "{served}");
            assert!(err.to_string().contains(served.split('/').next().unwrap()));
            assert!(err.to_string().contains("requested bytes 5-9"));
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_refuses_missing_or_unparsable_content_range() {
        for header in [
            None,
            Some("garbage"),
            Some("items 5-9/100"),
            Some("bytes 9-5/100"),
            Some("bytes 5-9/9"),
        ] {
            let (target, fixture) = spawn_closed_range_origin(header, b"56789", "abc");
            let err = HttpBackend::new()
                .read(target, closed_range_options(), None)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal, "{header:?}");
            assert!(
                err.to_string()
                    .contains("missing or malformed Content-Range")
            );
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_refuses_a_zero_content_range_total() {
        let (target, fixture) = spawn_closed_range_origin(Some("bytes 5-9/0"), b"56789", "abc");
        let err = HttpBackend::new()
            .read(target, closed_range_options(), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn closed_range_caps_the_body_with_a_known_or_unknown_total() {
        for header in [Some("bytes 5-9/100"), Some("bytes 5-9/*")] {
            let (target, fixture) = spawn_closed_range_origin(header, b"56789abcdef", "abc");
            let result = HttpBackend::new()
                .read(target, closed_range_options(), None)
                .await
                .unwrap();
            assert!(matches!(result, ReadResult::Stream { .. }));
            let (bytes, _) = buffer_read(result).await;
            assert_eq!(bytes, b"56789", "{header:?}");
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_stream_stops_at_the_range_length() {
        let (target, fixture) =
            spawn_closed_range_origin(Some("bytes 5-9/100"), &[b'x'; 4096], "abc");
        let result = HttpBackend::new()
            .read(target, closed_range_options(), None)
            .await
            .unwrap();
        assert!(matches!(result, ReadResult::Stream { .. }));
        let (bytes, _) = buffer_read(result).await;
        assert_eq!(bytes, b"xxxxx");
        assert_eq!(bytes.len(), 5);
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn closed_range_accepts_a_shorter_content_range() {
        for (header, body, total) in [
            ("bytes 5-7/8", b"567".as_slice(), 8),
            ("bytes 5-8/9", b"5678".as_slice(), 9),
        ] {
            let (target, fixture) = spawn_closed_range_origin(Some(header), body, "abc");
            let result = HttpBackend::new()
                .read(target, closed_range_options(), None)
                .await
                .unwrap();
            assert!(matches!(result, ReadResult::Stream { .. }));
            let (bytes, info) = buffer_read(result).await;
            assert_eq!(bytes, body);
            assert_eq!(info.size, Some(total));
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_serves_a_clean_short_body_as_received() {
        for content_length in [Some(3), None] {
            let (target, fixture) = spawn_closed_range_origin_with_length(
                Some("bytes 5-9/100"),
                b"567",
                "abc",
                content_length,
            );
            let result = HttpBackend::new()
                .read(target, closed_range_options(), None)
                .await
                .unwrap();
            assert!(matches!(result, ReadResult::Stream { .. }));
            let (bytes, info) = buffer_read(result).await;
            assert_eq!(bytes, b"567");
            assert_eq!(info.size, Some(100));
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_stream_propagates_an_incomplete_content_length() {
        use futures::TryStreamExt;

        let (target, fixture) =
            spawn_closed_range_origin_with_length(Some("bytes 5-9/100"), b"567", "abc", Some(5));
        let result = HttpBackend::new()
            .read(target, closed_range_options(), None)
            .await
            .unwrap();
        let ReadResult::Stream { stream, .. } = result else {
            panic!("closed range must stream");
        };
        let err = stream.try_collect::<Vec<_>>().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn closed_range_stream_refuses_an_etag_mismatch() {
        for served_etag in ["abc", "other"] {
            let (target, fixture) =
                spawn_closed_range_origin(Some("bytes 5-9/100"), b"56789", served_etag);
            let result = HttpBackend::new()
                .read(
                    target,
                    ReadOptions {
                        if_match: Some("abc".into()),
                        ..closed_range_options()
                    },
                    None,
                )
                .await;
            if served_etag == "abc" {
                let result = result.unwrap();
                assert!(matches!(result, ReadResult::Stream { .. }));
                assert_eq!(buffer_read(result).await.0, b"56789");
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::PreconditionFailed);
            }
            fixture.join().unwrap();
        }
    }

    #[tokio::test]
    async fn closed_range_returns_before_body_and_cancels_the_stream() {
        use futures::StreamExt;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release, wait) = std::sync::mpsc::channel();
        let fixture = spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            stream.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\nContent-Range: bytes 5-9/100\r\nConnection: close\r\n\r\n").unwrap();
            // Keep the body pending until the client finishes checking cancellation.
            let _ = wait.recv_timeout(Duration::from_secs(5));
        });
        let cancel = CancellationToken::new();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            HttpBackend::new().read(
                target(address::parse(&format!("http://127.0.0.1:{port}/obj.bin")).unwrap()),
                closed_range_options(),
                Some(cancel.clone()),
            ),
        )
        .await
        .expect("closed-range read must return after headers")
        .unwrap();
        let ReadResult::Stream { mut stream, .. } = result else {
            panic!("closed range must stream");
        };
        cancel.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("cancellation must end a stalled body")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none());
        release.send(()).unwrap();
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn ranged_read_rejects_200_full_body() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let body = vec![b'x'; 4096];
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"big\"\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
        });

        let backend = HttpBackend::new();
        let err = backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/obj.bin")).unwrap()),
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: Some(9),
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    #[tokio::test]
    async fn open_ended_range_rejects_200_before_buffering_body() {
        // Open-ended `bytes=N-` budget is u64::MAX; rejecting 200-OK after draining would OOM.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let bytes_after_headers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bytes_after_headers_inner = bytes_after_headers.clone();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let body_len: usize = 16 * 1024 * 1024;
            let response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nETag: \"open\"\r\n\r\n");
            stream.write_all(response.as_bytes()).unwrap();
            // Throttled body so the client can abort before the full payload arrives.
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..(body_len / chunk.len()) {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
                bytes_after_headers_inner
                    .fetch_add(chunk.len(), std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        let backend = HttpBackend::new();
        let err = backend
            .read(
                target(address::parse(&format!("http://127.0.0.1:{port}/open.bin")).unwrap()),
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: None,
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
        // Post-buffer rejection would force ~16 MiB written; pre-buffer keeps it well under that.
        let observed = bytes_after_headers.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            observed < 4 * 1024 * 1024,
            "rejection should fire before the full body is drained; \
             server wrote {observed} bytes after headers",
        );
    }

    /// Serve `connections` requests from an origin that ignores `Range` and
    /// answers each with `200 OK` and the whole of `body`.
    fn spawn_full_body_origin(body: &'static [u8], connections: usize) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (mut stream, _) in incoming_http_requests(&listener).take(connections) {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"big\"\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(body);
            }
        });
        port
    }

    fn full_body_fallback_backend(
        port: u16,
        enabled: bool,
    ) -> (InstantiatedBackend, ResolvedTarget) {
        let mut config = HashMap::new();
        config.insert(
            "root_url".into(),
            ConfigValue::String(format!("http://127.0.0.1:{port}/")),
        );
        if enabled {
            config.insert("full_body_range_fallback".into(), ConfigValue::Bool(true));
        }
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.bin"))
                .unwrap(),
        };
        (instance, target)
    }

    #[tokio::test]
    async fn full_body_fallback_applies_max_bytes_to_the_window_not_the_object() {
        use futures::StreamExt;
        use ovstorage::ext::LayerExt;

        ovstorage::init_auth_substrate(None).unwrap();
        let port = spawn_full_body_origin(&[b'x'; 4096], 3);
        let stack = ovstorage::Stack::builder("http")
            .backend_factory(Arc::new(HttpBackendLayerFactory::default()))
            .layer(ovstorage::LayerSpec::backend("http", "http"))
            .connection(ovstorage::LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config: HashMap::from([
                        (
                            "root_url".into(),
                            ConfigValue::String(format!("http://127.0.0.1:{port}/")),
                        ),
                        ("full_body_range_fallback".into(), ConfigValue::Bool(true)),
                    ]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            })
            .build()
            .await
            .unwrap();
        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.bin")).unwrap();
        let options = ReadOptions {
            range: Some(ByteRange {
                start: 5,
                end_inclusive: Some(9),
            }),
            max_bytes: Some(5),
            ..ReadOptions::default()
        };
        let (bytes, info) = LayerExt::read_bytes(&stack, addr.clone(), options.clone(), None)
            .await
            .unwrap();
        assert_eq!(bytes, b"xxxxx");
        assert_eq!(info.size, Some(4096));
        let err = LayerExt::read_bytes(
            &stack,
            addr.clone(),
            ReadOptions {
                max_bytes: Some(4),
                ..options
            },
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ReadCapExceeded);

        let (mut stream, info) = LayerExt::read_stream(
            &stack,
            addr,
            ReadOptions {
                range: Some(ByteRange {
                    start: 5,
                    end_inclusive: None,
                }),
                max_bytes: Some(4091),
                ..ReadOptions::default()
            },
            None,
        )
        .await
        .unwrap();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, vec![b'x'; 4091]);
        assert_eq!(info.size, Some(4096));
    }

    #[tokio::test]
    async fn full_body_fallback_honours_if_match_as_on_a_206() {
        let port = spawn_full_body_origin(b"0123456789abcdef", 3);
        let (instance, target) = full_body_fallback_backend(port, true);
        for end_inclusive in [Some(9), None] {
            let err = instance
                .backend
                .read(
                    target.clone(),
                    ReadOptions {
                        range: Some(ByteRange {
                            start: 5,
                            end_inclusive,
                        }),
                        if_match: Some("other".into()),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        }
        let result = instance
            .backend
            .read(
                target,
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: Some(9),
                    }),
                    if_match: Some("big".into()),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        let (bytes, info) = buffer_read(result).await;
        assert_eq!(bytes, b"56789");
        assert_eq!(info.etag.as_deref(), Some("big"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_body_fallback_stops_the_transfer_after_the_window() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let bytes_written = Arc::new(AtomicUsize::new(0));
        let server_bytes_written = bytes_written.clone();
        let fixture = spawn_http_fixture(move || {
            let (mut stream, request) = incoming_http_requests(&listener).next().unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            assert!(
                String::from_utf8_lossy(&request)
                    .to_ascii_lowercase()
                    .contains("range: bytes=5-9")
            );
            let body_len = 16 * 1024 * 1024;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nETag: \"big\"\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..(body_len / chunk.len()) {
                if let Err(err) = stream.write_all(&chunk) {
                    assert!(
                        matches!(
                            err.kind(),
                            std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ),
                        "transfer must end with a closed connection, got {err:?}"
                    );
                    break;
                }
                server_bytes_written.fetch_add(chunk.len(), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(2));
            }
        });
        let (instance, target) = full_body_fallback_backend(port, true);
        let result = instance
            .backend
            .read(
                target,
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: Some(9),
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(matches!(result, ReadResult::Stream { .. }));
        let (bytes, _) = buffer_read(result).await;
        assert_eq!(bytes, b"xxxxx");
        fixture.join().unwrap();
        let observed = bytes_written.load(Ordering::Relaxed);
        assert!(
            observed < 4 * 1024 * 1024,
            "transfer must stop after the window; server wrote {observed} bytes"
        );
    }

    #[tokio::test]
    async fn full_body_fallback_publishes_the_200s_content_md5_as_the_object_checksum() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = spawn_http_fixture(move || {
            for (mut stream, request) in incoming_http_requests(&listener).take(2) {
                assert!(String::from_utf8_lossy(&request).starts_with("GET "));
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nETag: \"big\"\r\nContent-MD5: 1B2M2Y8AsgTpgAmY7PhCfg==\r\nConnection: close\r\n\r\n0123456789abcdef");
            }
        });
        let (instance, target) = full_body_fallback_backend(port, true);
        for end_inclusive in [Some(9), None] {
            let result = instance
                .backend
                .read(
                    target.clone(),
                    ReadOptions {
                        range: Some(ByteRange {
                            start: 5,
                            end_inclusive,
                        }),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap();
            let (bytes, info) = buffer_read(result).await;
            assert_eq!(
                bytes,
                if end_inclusive.is_some() {
                    &b"56789"[..]
                } else {
                    &b"56789abcdef"[..]
                }
            );
            assert_eq!(info.size, Some(16));
            assert_eq!(
                info.checksums.get(&ChecksumAlgorithm::md5()),
                Some(
                    &[
                        0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98,
                        0xec, 0xf8, 0x42, 0x7e,
                    ][..]
                )
            );
        }
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn stat_fallback_still_refuses_a_200_with_full_body_range_fallback_on() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // The second stat's 200 advertises 16 bytes and sends none: reading the body would surface Transient.
        let bodies: [&[u8]; 2] = [b"0123456789abcdef", b""];
        let fixture = spawn_http_fixture(move || {
            for (index, (mut stream, request)) in
                incoming_http_requests(&listener).take(4).enumerate()
            {
                let request = String::from_utf8_lossy(&request);
                if index % 2 == 0 {
                    assert!(request.starts_with("HEAD "));
                    stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                } else {
                    assert!(request.starts_with("GET "));
                    assert!(request.to_ascii_lowercase().contains("range: bytes=0-0"));
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nETag: \"big\"\r\nConnection: close\r\n\r\n");
                    let _ = stream.write_all(bodies[index / 2]);
                }
            }
        });
        let config = HashMap::from([
            (
                "root_url".into(),
                ConfigValue::String(format!("http://127.0.0.1:{port}/")),
            ),
            ("allow_range_stat_fallback".into(), ConfigValue::Bool(true)),
            ("full_body_range_fallback".into(), ConfigValue::Bool(true)),
        ]);
        let instance = instantiate_backend(config);
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/object.bin"))
                .unwrap(),
        };
        for body in bodies {
            let err = instance
                .backend
                .stat(target.clone(), StatOptions::default(), None)
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                ErrorCode::Unsupported,
                "{} body bytes",
                body.len()
            );
        }
        fixture.join().unwrap();
    }

    #[tokio::test]
    async fn full_body_fallback_serves_a_closed_range_window_from_a_200() {
        let port = spawn_full_body_origin(b"0123456789abcdef", 1);
        let (instance, target) = full_body_fallback_backend(port, true);
        let result = instance
            .backend
            .read(
                target,
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: Some(9),
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(matches!(result, ReadResult::Stream { .. }));
        let (bytes, info) = buffer_read(result).await;
        assert_eq!(bytes, b"56789");
        assert_eq!(info.size, Some(16));
        assert_eq!(info.etag.as_deref(), Some("big"));
    }

    #[tokio::test]
    async fn full_body_fallback_streams_an_open_ended_range_from_a_200() {
        let port = spawn_full_body_origin(b"0123456789abcdef", 1);
        let (instance, target) = full_body_fallback_backend(port, true);
        let result = instance
            .backend
            .read(
                target,
                ReadOptions {
                    range: Some(ByteRange {
                        start: 5,
                        end_inclusive: None,
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(
            matches!(result, ReadResult::Stream { .. }),
            "open-ended range must stream, got {result:?}"
        );
        let (bytes, info) = buffer_read(result).await;
        assert_eq!(bytes, b"56789abcdef");
        assert_eq!(info.size, Some(16));
        assert_eq!(info.etag.as_deref(), Some("big"));
    }

    #[tokio::test]
    async fn full_body_fallback_does_not_report_the_window_as_a_chunked_objects_size() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"big\"\r\nConnection: close\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
            );
        });
        let (instance, target) = full_body_fallback_backend(port, true);
        let (bytes, info) = buffer_read(
            instance
                .backend
                .read(
                    target,
                    ReadOptions {
                        range: Some(ByteRange {
                            start: 5,
                            end_inclusive: Some(9),
                        }),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"56789");
        assert_eq!(info.size, None);
    }

    #[tokio::test]
    async fn full_body_range_fallback_is_off_by_default_for_an_instantiated_connection() {
        let port = spawn_full_body_origin(b"0123456789abcdef", 2);
        let (instance, target) = full_body_fallback_backend(port, false);
        for end_inclusive in [Some(9), None] {
            let err = instance
                .backend
                .read(
                    target.clone(),
                    ReadOptions {
                        range: Some(ByteRange {
                            start: 5,
                            end_inclusive,
                        }),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported, "end {end_inclusive:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_inverted_range_is_invalid_argument_before_slicing_a_200() {
        let port = spawn_full_body_origin(b"0123456789abcdef", 1);
        let (instance, target) = full_body_fallback_backend(port, true);
        let err = instance
            .backend
            .read(
                target,
                ReadOptions {
                    range: Some(ByteRange {
                        start: 9,
                        end_inclusive: Some(5),
                    }),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn streaming_read_wakes_on_cancel_after_first_chunk_pending() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            let (mut stream, _) = incoming_http_requests(&listener).next().unwrap();
            let response =
                "HTTP/1.1 200 OK\r\nETag: \"slow\"\r\nTransfer-Encoding: chunked\r\n\r\n";
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(b"5\r\nfirst\r\n").unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_secs(30));
            let _ = stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n");
        });

        let backend = HttpBackend::new();
        let target = ResolvedTarget {
            backend_id: BackendId("http".into()),
            resolved_address: address::parse(&format!("http://127.0.0.1:{port}/x.bin")).unwrap(),
        };
        let token = CancellationToken::new();
        let result = backend
            .read(target, ReadOptions::default(), Some(token.clone()))
            .await
            .unwrap();
        let mut stream = match result {
            ReadResult::Stream { stream, .. } => stream,
            other => panic!("expected Stream, got {other:?}"),
        };
        use futures::StreamExt;
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"first");
        let cancel_token = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_token.cancel();
        });
        let started = std::time::Instant::now();
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("poll_next must wake on cancel signal");
        let elapsed = started.elapsed();
        let err = next.unwrap().unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            elapsed < Duration::from_millis(500),
            "cancel wakeup took {elapsed:?}"
        );
    }

    // End-to-end proof that the ABI-v2 port composes + serves through a `Stack`:
    // the `HttpBackendLayerFactory` builds the layer, the connection's
    // `root_url` config wires the origin, and stat/read route through it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_layer_round_trips_through_stack() {
        let _ = ovstorage::init_auth_substrate(None);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        spawn_http_fixture(move || {
            for (mut stream, request) in incoming_http_requests(&listener).take(2) {
                let request = String::from_utf8_lossy(&request);
                let body = if request.starts_with("HEAD ") {
                    Vec::new()
                } else {
                    b"stacked".to_vec()
                };
                // `Connection: close`: one reply per accepted connection, so the
                // client must not pool the stat socket for the follow-up read.
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"s\"\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });

        let stack = ovstorage::Stack::builder("http")
            .backend_factory(Arc::new(HttpBackendLayerFactory::default()))
            .layer(ovstorage::LayerSpec::backend("http", "http"))
            .connection(ovstorage::LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config: HashMap::from([(
                        "root_url".into(),
                        ConfigValue::String(format!("http://127.0.0.1:{port}/")),
                    )]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            })
            .build()
            .await
            .unwrap();

        let addr = address::parse(&format!("http://127.0.0.1:{port}/object.txt")).unwrap();
        let stat = stack
            .stat(
                ovstorage::Request::new(ovstorage::StatRequest {
                    address: addr.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(stat.etag.as_deref(), Some("s"));

        let result = stack
            .read(
                ovstorage::Request::new(ovstorage::ReadRequest {
                    address: addr,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let (bytes, info) = buffer_read(result).await;
        assert_eq!(bytes, b"stacked");
        assert_eq!(info.etag.as_deref(), Some("s"));
    }

    // Regression guard for the rebuild-routes TOCTOU: `instances` and the route
    // table live under one lock, so concurrent add/remove can't publish a stale
    // table. After the churn the route table must reflect exactly the surviving
    // connections — every survivor routable, every removed one not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http_layer_concurrent_add_remove_is_consistent() {
        let _ = ovstorage::init_auth_substrate(None);
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();

        let mut handles = Vec::new();
        for i in 0..24u16 {
            let layer = layer.clone();
            handles.push(tokio::spawn(async move {
                let request = ConnectionRequest {
                    backend_kind: "http".into(),
                    config: HashMap::from([(
                        "root_url".into(),
                        ConfigValue::String(format!("http://127.0.0.1:{}/", 20000 + i)),
                    )]),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                };
                let conn = layer
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "http".into(),
                            connection: request,
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                // Remove the even-indexed connections concurrently with the
                // other adds/removes to exercise interleaved mutation.
                if i % 2 == 0 {
                    layer
                        .remove_connection(
                            Request::new(ConnectionKey {
                                target: "http".into(),
                                id: conn.id.clone(),
                            }),
                            None,
                        )
                        .await
                        .unwrap();
                }
                (i, conn)
            }));
        }
        let results: Vec<(u16, Connection)> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();

        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        let survivors: std::collections::HashSet<_> =
            snapshot.connections.iter().map(|c| c.id.clone()).collect();
        assert_eq!(survivors.len(), 12, "the odd-indexed half survive");
        for (i, conn) in &results {
            let root = Url::parse(&format!("http://127.0.0.1:{}/", 20000 + i)).unwrap();
            let routable = layer
                .root_info_for(&root, &ovstorage_plugin::Extensions::new(), None)
                .await
                .is_ok();
            if i % 2 == 0 {
                assert!(!survivors.contains(&conn.id), "even connection {i} removed");
                assert!(!routable, "removed root {root} must not resolve");
            } else {
                assert!(survivors.contains(&conn.id), "odd connection {i} survives");
                assert!(routable, "surviving root {root} must resolve");
            }
        }
    }

    // N10 regression: `update_connection_attributes` applies a display-name +
    // user-metadata patch to the stored connection through the real ABI-v2
    // Layer slot, refreshing the presented root label.
    #[tokio::test]
    async fn http_layer_update_connection_attributes_applies_patch() {
        let _ = ovstorage::init_auth_substrate(None);
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let root = Url::parse("http://127.0.0.1:29000/").unwrap();
        let conn = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "http".into(),
                    connection: ConnectionRequest {
                        backend_kind: "http".into(),
                        config: HashMap::from([(
                            "root_url".into(),
                            ConfigValue::String(root.to_string()),
                        )]),
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: Some("before".into()),
                    },
                }),
                None,
            )
            .await
            .unwrap();

        let mut user_metadata = HashMap::new();
        user_metadata.insert("team".to_string(), Some("infra".to_string()));
        let updated = layer
            .update_connection_attributes(
                Request::new(UpdateConnectionAttributesRequest {
                    key: ConnectionKey {
                        target: "http".into(),
                        id: conn.id.clone(),
                    },
                    patch: AttributePatch {
                        display_name: Some("after".into()),
                        access_mode: None,
                        visible: None,
                        user_metadata,
                    },
                }),
                None,
            )
            .await
            .expect("http layer supports update_connection_attributes");
        assert_eq!(updated.display_name, "after");
        assert_eq!(
            updated.user_metadata.get("team").map(String::as_str),
            Some("infra")
        );

        // The change is durable in the layer's own catalogs.
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        let stored = snapshot
            .connections
            .iter()
            .find(|c| c.id == conn.id)
            .expect("connection still listed");
        assert_eq!(stored.display_name, "after");
        // The presented root label is refreshed.
        let root_info = layer
            .root_info_for(&root, &ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(root_info.display_name.as_deref(), Some("after"));
    }

    /// Patch fields the layer cannot store/enforce fail closed: a requested
    /// `access_mode` / `visible` restriction must be rejected (`Unsupported`),
    /// never silently ignored behind an `Ok(connection)` — and the rejection
    /// must not partially apply the rest of the patch.
    #[tokio::test]
    async fn http_layer_update_connection_attributes_rejects_unsupported_fields() {
        let _ = ovstorage::init_auth_substrate(None);
        let layer: LayerHandle = HttpBackendLayerFactory::default()
            .create_backend("http", &LayerConfig::new(), None)
            .await
            .unwrap();
        let root = Url::parse("http://127.0.0.1:29001/").unwrap();
        let conn = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "http".into(),
                    connection: ConnectionRequest {
                        backend_kind: "http".into(),
                        config: HashMap::from([(
                            "root_url".into(),
                            ConfigValue::String(root.to_string()),
                        )]),
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: Some("before".into()),
                    },
                }),
                None,
            )
            .await
            .unwrap();

        for patch in [
            AttributePatch {
                display_name: Some("after".into()),
                access_mode: Some("read-only".into()),
                visible: None,
                user_metadata: HashMap::new(),
            },
            AttributePatch {
                display_name: Some("after".into()),
                access_mode: None,
                visible: Some(false),
                user_metadata: HashMap::new(),
            },
        ] {
            let err = layer
                .update_connection_attributes(
                    Request::new(UpdateConnectionAttributesRequest {
                        key: ConnectionKey {
                            target: "http".into(),
                            id: conn.id.clone(),
                        },
                        patch,
                    }),
                    None,
                )
                .await
                .expect_err("an unsupported restriction must be rejected, not dropped");
            assert_eq!(err.code(), ErrorCode::Unsupported);
        }
        // Nothing was partially applied.
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        let stored = snapshot
            .connections
            .iter()
            .find(|c| c.id == conn.id)
            .expect("connection still listed");
        assert_eq!(stored.display_name, "before");
    }
}

#[cfg(test)]
mod projection_tests {
    use super::*;

    fn backend(prefix: &str, root: &str) -> HttpBackend {
        let mut backend = HttpBackend::new();
        backend.prefix = Some(address::parse(prefix).unwrap());
        backend.root_url = Some(address::parse(root).unwrap());
        backend
    }

    /// Projection carries only the caller's query; credentials attach later.
    ///
    /// This route used to splice `root_url`'s query onto every projected
    /// request, so a connection held a signature the caller never had.
    /// `config_url` refuses a query on both config addresses now. The held
    /// query is deliberately absent at this stage and `sign_url` attaches it
    /// only while building a request.
    #[test]
    fn the_projection_carries_only_the_callers_query() {
        let backend = backend("http://alias/c/", "https://origin/c/");

        let physical = backend
            .physical_url(&address::parse("http://alias/c/x?download=1").unwrap())
            .unwrap();
        assert_eq!(physical.as_str(), "https://origin/c/x?download=1");

        // A caller carrying no query gets none, rather than the route's.
        let physical = backend
            .physical_url(&address::parse("http://alias/c/x").unwrap())
            .unwrap();
        assert_eq!(physical.as_str(), "https://origin/c/x");
    }

    /// A caller's credentials do not travel to the origin.
    ///
    /// Routing compares scheme, host, port and path, so an address carrying
    /// userinfo reaches a connection whose published prefix has none. The
    /// identity arm used to return that address verbatim, and `request` hands
    /// the string to reqwest, which lifts URL userinfo into an
    /// `Authorization: Basic` header — so an operator's credential-less route
    /// became a way to send a caller's chosen credentials to an internal
    /// origin from the broker's network position.
    ///
    /// The honest cases are asserted beside it: an ordinary address is
    /// unchanged, and the projection arm still carries the ROOT's own
    /// credentials, which are the ones the operator configured.
    #[test]
    fn the_identity_arm_drops_a_callers_userinfo() {
        let identity = backend("https://origin/c/", "https://origin/c/");
        let physical = identity
            .physical_url(&address::parse("https://root:toor@origin/c/admin").unwrap())
            .unwrap();
        assert_eq!(physical.as_str(), "https://origin/c/admin");

        // The address the caller was supposed to send is untouched.
        let honest = identity
            .physical_url(&address::parse("https://origin/c/admin?download=1").unwrap())
            .unwrap();
        assert_eq!(honest.as_str(), "https://origin/c/admin?download=1");

        // The projection arm sends the operator's credential, not the
        // caller's: `replace_prefix` builds its answer from the root.
        let projecting = backend("http://alias/c/", "https://svc:secret@origin/c/");
        let physical = projecting
            .physical_url(&address::parse("http://root:toor@alias/c/x").unwrap())
            .unwrap();
        assert_eq!(physical.as_str(), "https://svc:secret@origin/c/x");
    }
}

#[cfg(test)]
mod default_prefix_tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> HashMap<String, ConfigValue> {
        pairs
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_string(),
                    ConfigValue::String((*value).to_string()),
                )
            })
            .collect()
    }

    /// The ordinary root defaults to itself, so the identity arm applies and
    /// the address a caller dispatched is the address that goes on the wire.
    #[test]
    fn an_ordinary_root_defaults_the_prefix_to_itself() {
        let root = address::parse("https://origin/c/").unwrap();
        let prefix = default_prefix(&config(&[("root_url", "https://origin/c/")]), &root).unwrap();
        assert_eq!(prefix, root);
    }

    /// A root's userinfo is stripped from the published prefix and kept on the
    /// wire.
    ///
    /// The prefix is what `BackendId`, `RootInfo` and every returned
    /// `ObjectInfo.address` print, so publishing the password there discloses
    /// it to every caller. The projection arm rebuilds the physical URL from
    /// `root_url`, which still has it — asserted, because a strip that also
    /// dropped the credential from the request would look identical here.
    #[test]
    fn a_roots_userinfo_is_stripped_from_the_prefix_and_kept_on_the_wire() {
        let root = address::parse("https://svc:secret@origin/c/").unwrap();
        let prefix = default_prefix(
            &config(&[("root_url", "https://svc:secret@origin/c/")]),
            &root,
        )
        .unwrap();
        assert_eq!(prefix.as_str(), "https://origin/c/");

        let mut backend = HttpBackend::new();
        backend.prefix = Some(prefix);
        backend.root_url = Some(root);
        let physical = backend
            .physical_url(&address::parse("https://origin/c/x").unwrap())
            .unwrap();
        assert_eq!(physical.as_str(), "https://svc:secret@origin/c/x");
    }

    /// An explicit prefix is the operator's address space and is taken as
    /// written — a different scheme and host from the root, which is the whole
    /// point of publishing one.
    #[test]
    fn an_explicit_prefix_is_honored() {
        let root = address::parse("https://origin/c/").unwrap();
        let prefix = default_prefix(
            &config(&[
                ("root_url", "https://origin/c/"),
                ("prefix", "http://alias/c/"),
            ]),
            &root,
        )
        .unwrap();
        assert_eq!(prefix.as_str(), "http://alias/c/");
    }

    /// Userinfo on an explicit prefix is refused rather than stripped.
    ///
    /// A defaulted prefix is derived, so silently narrowing it costs nothing;
    /// an explicit one is the address space the operator wrote out, and
    /// altering it would route their callers somewhere they did not ask for.
    #[test]
    fn userinfo_on_an_explicit_prefix_is_refused() {
        let root = address::parse("https://origin/c/").unwrap();
        let error = default_prefix(
            &config(&[
                ("root_url", "https://origin/c/"),
                ("prefix", "http://u:p@alias/c/"),
            ]),
            &root,
        )
        .expect_err("userinfo on a published prefix must be refused");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(error.message().contains("userinfo"), "{}", error.message());
    }

    /// A malformed explicit prefix is an error, not a silent fallback to the
    /// root. The previous `unwrap_or_else(|_| root_url.clone())` swallowed it,
    /// so an operator's typo published the root under a different name than the
    /// one they wrote.
    #[test]
    fn a_malformed_explicit_prefix_is_rejected_rather_than_defaulted() {
        let root = address::parse("https://origin/c/").unwrap();
        let error = default_prefix(
            &config(&[("root_url", "https://origin/c/"), ("prefix", "not a url")]),
            &root,
        )
        .expect_err("a malformed prefix must be rejected");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }
}

#[cfg(test)]
mod user_metadata_declaration_tests {
    use super::*;

    /// This kind's `supports_user_metadata` declaration is what a host reads to
    /// decide whether to compose its attribution layer over this backend's
    /// branch. Asserted here, in the crate that owns the answer, because a host
    /// crate cannot reach it: a plugin crate may not depend on a host-side
    /// crate, and two plugin rlibs in one test binary are a duplicate-symbol
    /// link error under `rust-lld`.
    ///
    /// Flipping it is a behaviour change for every host that loads this plugin —
    /// this backend is read-only: every mutating verb is the `Layer` trait's
    /// `Unsupported` default, and `stat` reports an always-empty
    /// `user_metadata`.
    #[test]
    fn http_declares_its_user_metadata_support() {
        let descriptor = HttpBackendFactory.descriptor();
        assert_eq!(descriptor.kind, "http");
        assert!(
            !descriptor.supports_user_metadata,
            "this backend's user-metadata declaration changed; a host composes \
             its attribution layer from it"
        );
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

    /// Capture the actual TLS ClientHello without needing a trusted fixture
    /// certificate or an HTTP/2 server. The listener closes after the hello.
    fn alpn_observer() -> (String, std::sync::mpsc::Receiver<Vec<Vec<u8>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            loop {
                if acceptor.read_tls(&mut socket).unwrap() == 0 {
                    break;
                }
                if let Some(accepted) = acceptor.accept().unwrap() {
                    send.send(
                        accepted
                            .client_hello()
                            .alpn()
                            .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
                            .unwrap_or_default(),
                    )
                    .unwrap();
                    break;
                }
            }
        });
        (endpoint, recv)
    }

    #[tokio::test]
    async fn only_the_cache_client_offers_http2_over_tls() {
        let (origin, direct_hello) = alpn_observer();
        let direct = build_client(
            true,
            Default::default(),
            None,
            &Arc::new(fallback::MetadataRefusingResolver::system()),
        )
        .unwrap();
        assert!(direct.get(origin).send().await.is_err());
        let offered = direct_hello.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(!offered.iter().any(|value| value == b"h2"), "{offered:?}");
        assert!(offered.iter().any(|value| value == b"http/1.1"));

        let (proxy, cache_hello) = alpn_observer();
        let cache = ContentCache::parse(&proxy, false).unwrap();
        let cached = build_cache_client(Default::default(), None, &cache).unwrap();
        let request = direct.get("https://origin.invalid/object").build().unwrap();
        assert!(
            cached
                .send(request, RequestClass::Data)
                .await
                .unwrap()
                .is_err()
        );
        let offered = cache_hello.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(offered.iter().any(|value| value == b"h2"), "{offered:?}");
    }
}
