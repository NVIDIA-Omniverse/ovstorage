// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_broker_protocol::BROKER_SERVICE_NAME;
use ovstorage_plugin::service_discovery::{SERVICES_PATH_V2, same_grpc_service};

use super::*;

#[derive(Clone, Debug, Deserialize)]
pub struct BrokerDiscoveryConfig {
    /// Name of the broker's own entry in the services document when
    /// `services` is empty.
    #[serde(default = "default_discovery_name")]
    pub name: String,
    /// Entries of the services document. Empty publishes one entry for this
    /// broker, named `name`, at `external_endpoint` (or, for a loopback TCP
    /// listener only, the bind-derived gRPC URL).
    #[serde(default)]
    pub services: Vec<BrokerDiscoveryService>,
    #[serde(default)]
    pub auth_config: Option<BrokerAuthConfigDocument>,
    /// HTTP bind (`HOST:PORT`) for `/api/v2/services` +
    /// `/api/v1/auth-config`. Opt-in.
    #[serde(default)]
    pub bind: Option<String>,
    /// gRPC URL clients use to reach this broker, advertised when `services`
    /// is empty. Required when `bind` is set, `services` is empty and the
    /// listener is not a loopback TCP bind: a wildcard bind such as
    /// `0.0.0.0:8787` is not an address a client can dial, so startup refuses
    /// it rather than publishing it. `broker_endpoint` is accepted as an
    /// alias.
    #[serde(default, alias = "broker_endpoint")]
    pub external_endpoint: Option<String>,
}

impl Default for BrokerDiscoveryConfig {
    fn default() -> Self {
        Self {
            name: default_discovery_name(),
            services: Vec::new(),
            auth_config: None,
            bind: None,
            external_endpoint: None,
        }
    }
}

/// One `[[discovery.services]]` entry: a service and the transports it is
/// reachable on, in the shape of a schema-version 2 services entry.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrokerDiscoveryService {
    pub name: String,
    /// gRPC channel URL. Requires `grpc_services`.
    #[serde(default)]
    pub grpc_url: Option<String>,
    /// Fully-qualified gRPC service names served at `grpc_url`, e.g.
    /// `ovstorage.v2.BrokerService`.
    #[serde(default)]
    pub grpc_services: Vec<String>,
    /// REST base URL.
    #[serde(default)]
    pub rest_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BrokerAuthConfigDocument {
    pub openid_configuration: String,
    pub clients: BTreeMap<String, BrokerAuthClientDocument>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BrokerAuthClientDocument {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The schema-version 2 services document served at `/api/v2/services`, in
/// the format the content-services discovery serves and Client Library 2
/// reads.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct BrokerServicesDocument {
    #[serde(rename = "schema-version")]
    pub schema_version: u32,
    pub services: Vec<ServicesDocumentEntry>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ServicesDocumentEntry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcTransportDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rest: Option<RestTransportDocument>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct GrpcTransportDocument {
    pub url: String,
    pub endpoints: Vec<GrpcServiceDocument>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct GrpcServiceDocument {
    pub service: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RestTransportDocument {
    pub url: String,
    pub endpoints: Vec<serde_json::Value>,
}

#[derive(Clone)]
pub struct BrokerDiscoveryState {
    discovery: BrokerDiscoveryConfig,
    default_broker_endpoint: String,
}

impl BrokerDiscoveryState {
    pub fn new(discovery: BrokerDiscoveryConfig, default_broker_endpoint: String) -> Self {
        Self {
            discovery,
            default_broker_endpoint,
        }
    }
}

impl BrokerDiscoveryConfig {
    pub fn services_document(
        &self,
        default_broker_endpoint: &str,
    ) -> ovstorage::Result<BrokerServicesDocument> {
        let services = if self.services.is_empty() {
            let name = self.name.trim();
            if name.is_empty() {
                return Err(invalid_config("broker discovery name must not be empty"));
            }
            vec![BrokerDiscoveryService {
                name: name.to_string(),
                grpc_url: Some(
                    self.external_endpoint
                        .clone()
                        .unwrap_or_else(|| default_broker_endpoint.to_string()),
                ),
                grpc_services: vec![BROKER_SERVICE_NAME.to_string()],
                rest_url: None,
            }]
        } else {
            self.services.clone()
        };

        let mut entries = Vec::with_capacity(services.len());
        for service in services {
            if service.name.trim().is_empty() {
                return Err(invalid_config(
                    "broker discovery service name must not be empty",
                ));
            }
            let grpc = match (&service.grpc_url, service.grpc_services.is_empty()) {
                (Some(url), false) => {
                    validate_url("broker discovery service grpc_url", url)?;
                    if service
                        .grpc_services
                        .iter()
                        .any(|name| name.trim().is_empty())
                    {
                        return Err(invalid_config(format!(
                            "broker discovery service '{}' lists an empty grpc_services name",
                            service.name
                        )));
                    }
                    Some(GrpcTransportDocument {
                        url: url.clone(),
                        endpoints: service
                            .grpc_services
                            .iter()
                            .map(|name| GrpcServiceDocument {
                                service: name.clone(),
                            })
                            .collect(),
                    })
                }
                (None, true) => None,
                (Some(_), true) => {
                    return Err(invalid_config(format!(
                        "broker discovery service '{}' sets grpc_url without grpc_services",
                        service.name
                    )));
                }
                (None, false) => {
                    return Err(invalid_config(format!(
                        "broker discovery service '{}' sets grpc_services without grpc_url",
                        service.name
                    )));
                }
            };
            let rest = match &service.rest_url {
                Some(url) => {
                    validate_url("broker discovery service rest_url", url)?;
                    Some(RestTransportDocument {
                        url: url.clone(),
                        endpoints: Vec::new(),
                    })
                }
                None => None,
            };
            if grpc.is_none() && rest.is_none() {
                return Err(invalid_config(format!(
                    "broker discovery service '{}' sets neither grpc_url nor rest_url",
                    service.name
                )));
            }
            entries.push(ServicesDocumentEntry {
                name: service.name,
                grpc,
                rest,
            });
        }
        let advertises_broker = entries.iter().any(|entry| {
            entry.grpc.as_ref().is_some_and(|grpc| {
                grpc.endpoints
                    .iter()
                    .any(|endpoint| same_grpc_service(&endpoint.service, BROKER_SERVICE_NAME))
            })
        });
        if !advertises_broker {
            return Err(Error::new(
                ErrorCode::NotConfigured,
                format!(
                    "broker discovery services must include an entry whose grpc_services \
                     lists {BROKER_SERVICE_NAME}"
                ),
            ));
        }

        Ok(BrokerServicesDocument {
            schema_version: 2,
            services: entries,
        })
    }

    /// The gRPC URL to advertise for this broker when `services` is empty:
    /// `external_endpoint` when set, otherwise the running listener's
    /// endpoint. [`validate_broker_discovery_for_startup`] has already refused
    /// a served document whose fallback would not be a loopback TCP address.
    pub fn advertised_broker_endpoint(&self, listener_endpoint: &str) -> String {
        self.external_endpoint
            .clone()
            .unwrap_or_else(|| listener_endpoint.to_string())
    }

    pub fn auth_config_document(&self) -> ovstorage::Result<BrokerAuthConfigDocument> {
        let Some(document) = self.auth_config.clone() else {
            return Err(Error::new(
                ErrorCode::NotConfigured,
                "broker auth discovery is not configured",
            ));
        };
        validate_url(
            "broker auth discovery openid_configuration",
            &document.openid_configuration,
        )?;
        if !document.clients.contains_key("default") {
            return Err(Error::new(
                ErrorCode::NotConfigured,
                "broker auth discovery must include clients.default",
            ));
        }
        for (name, client) in &document.clients {
            if name.trim().is_empty() {
                return Err(invalid_config(
                    "broker auth discovery client name must not be empty",
                ));
            }
            if client.client_id.trim().is_empty() {
                return Err(invalid_config(
                    "broker auth discovery client_id must not be empty",
                ));
            }
        }
        Ok(document)
    }
}

/// Refuse a discovery configuration whose services document would advertise
/// an address clients cannot dial. With `[discovery] bind` set and no
/// `[[discovery.services]]`, the broker's own entry needs `external_endpoint`
/// unless the gRPC listener is a TCP bind on a loopback address, where the
/// bind-derived URL is dialable from the same host.
pub fn validate_broker_discovery_for_startup(config: &BrokerConfig) -> ovstorage::Result<()> {
    let discovery = &config.discovery;
    if let Some(endpoint) = &discovery.external_endpoint {
        validate_url("[discovery] external_endpoint", endpoint)?;
        // `grpc+tcp` is not a special scheme, so `url` keeps its host as an
        // opaque string; parse the IP literal from it.
        let unspecified = url::Url::parse(endpoint.trim())
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .and_then(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|address| address.is_unspecified());
        if unspecified {
            return Err(invalid_config(format!(
                "[discovery] external_endpoint '{endpoint}' names an unspecified \
                 (wildcard) address; set the host clients dial to reach the broker"
            )));
        }
    }
    if discovery.bind.is_none()
        || !discovery.services.is_empty()
        || discovery.external_endpoint.is_some()
    {
        return Ok(());
    }
    // No listener yet: `--listen` supplies it, and startup re-validates the
    // effective config after applying the override (main.rs refuses a run with
    // no listener at all), matching the other listener checks.
    let Some(listener) = config.listener.as_ref() else {
        return Ok(());
    };
    match listener.transport()? {
        BrokerTransport::Tcp(addr) if addr.ip().is_loopback() => Ok(()),
        BrokerTransport::Tcp(addr) => Err(invalid_config(format!(
            "[discovery] bind is set but the broker listens on non-loopback {addr}, which \
             clients cannot use as an endpoint; set [discovery] external_endpoint to the \
             gRPC URL clients dial (for example grpc+tls://broker.example.com:8787)"
        ))),
        _ => Err(invalid_config(
            "[discovery] bind is set but the listener is not a gRPC TCP listener; \
             set [discovery] external_endpoint to advertise an external endpoint",
        )),
    }
}

pub fn broker_discovery_app(state: BrokerDiscoveryState) -> Router {
    Router::new()
        .route(SERVICES_PATH_V2, get(discovery_services))
        .route("/api/v1/auth-config", get(discovery_auth_config))
        .with_state(state)
}

/// Discovery server handle; dropping shuts down the server.
pub struct BrokerDiscoveryServer {
    local_addr: std::net::SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl BrokerDiscoveryServer {
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Base URL for logging. Discovery is plaintext; TLS terminates at
    /// a reverse proxy.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }
}

impl Drop for BrokerDiscoveryServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

/// Bind discovery to `bind` on a background thread with its own runtime;
/// drop-to-shutdown lifecycle matches `spawn_broker_grpc_tcp_listener`.
pub fn spawn_broker_discovery_http_listener(
    state: BrokerDiscoveryState,
    bind: &str,
) -> ovstorage::Result<BrokerDiscoveryServer> {
    let listener = std::net::TcpListener::bind(bind).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("failed to bind broker discovery on '{bind}': {error}"),
        )
    })?;
    #[expect(
        clippy::disallowed_methods,
        reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
    )]
    listener.set_nonblocking(true).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("failed to set discovery listener nonblocking: {error}"),
        )
    })?;
    let local_addr = listener.local_addr().map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("failed to read discovery listener address: {error}"),
        )
    })?;
    tracing::info!(
        target: "ovstorage.broker.discovery",
        bind = %local_addr,
        "broker discovery listener started"
    );
    let app = broker_discovery_app(state);
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("ovs-disco".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Runtime::new() else {
                return;
            };
            runtime.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    return;
                };
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
                tracing::info!(
                    target: "ovstorage.broker.discovery",
                    "broker discovery listener stopped"
                );
            });
        })
        .expect("failed to spawn thread");
    Ok(BrokerDiscoveryServer {
        local_addr,
        shutdown: Some(shutdown),
    })
}

async fn discovery_services(State(state): State<BrokerDiscoveryState>) -> Response {
    match state
        .discovery
        .services_document(&state.default_broker_endpoint)
    {
        Ok(document) => {
            tracing::debug!(
                target: "ovstorage.broker.discovery",
                service_count = document.services.len(),
                "discovery services document resolved"
            );
            Json(document).into_response()
        }
        Err(error) => http_error_response(error),
    }
}

async fn discovery_auth_config(State(state): State<BrokerDiscoveryState>) -> Response {
    match state.discovery.auth_config_document() {
        Ok(document) => Json(document).into_response(),
        Err(error) => http_error_response(error),
    }
}
