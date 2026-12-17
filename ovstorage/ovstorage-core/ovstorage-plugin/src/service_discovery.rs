// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Services discovery shared by every plugin that locates its gRPC endpoints
//! through a discovery document: the Omniverse Storage Service client and the
//! broker client.
//!
//! This is a port of Client Library 2's
//! `provider_omnistorage/discovery/Discovery.cpp`, in behaviour and wire
//! format, so a deployment discovers identically from either library:
//!
//! - [`parse_discovery_services`] reads a `/services` body. A body carrying
//!   `schema-version` is parsed by that version (1 or 2; anything else is
//!   unsupported). A body without the field takes the version of the path it
//!   was fetched from — the one deliberate divergence from the C++, which
//!   rejects such a body. v2 service names are taken verbatim; v1 entries are
//!   up-adapted into the client's own fully-qualified names through a
//!   [`V1ServiceNames`] table the plugin builds from its generated protos.
//! - [`same_grpc_service`] matches an advertised name against a compiled one
//!   while ignoring the version segment.
//! - [`decide_discovery_response_action`] is the whole v2 → v1 fallback state
//!   machine, and [`discover_services`] runs it over a caller-supplied fetch,
//!   so each plugin keeps its own HTTP client and redirect policy.
//!
//! The parser and the decision are pure — no I/O, no logging — so they are
//! tested directly against the C++ suite's cases.

use std::future::Future;

use serde_json::Value;

/// Path serving the aggregated schema-version 2 document. Probed first.
/// A Rust-only HTTP path, not part of the plugin ABI.
/// cbindgen:ignore
pub const SERVICES_PATH_V2: &str = "/api/v2/services";
/// Path serving the schema-version 1 document. The fallback.
/// A Rust-only HTTP path, not part of the plugin ABI.
/// cbindgen:ignore
pub const SERVICES_PATH_V1: &str = "/api/v1/services";

/// The `schema-version` member of a discovery document.
/// A Rust-only JSON key, not part of the plugin ABI.
/// cbindgen:ignore
pub const SCHEMA_VERSION_KEY: &str = "schema-version";

/// One service a discovery document advertises.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceEndpoint {
    pub id: String,
    pub name: String,
    /// gRPC channel URL; empty when the service exposes no usable gRPC
    /// transport.
    pub grpc: String,
    /// REST base URL; empty when absent.
    pub rest: String,
    /// Fully-qualified gRPC service names this endpoint advertises, e.g.
    /// `nvidia.omniverse.storage.fileobject.v1beta.FileObjectService`.
    /// schema-version 2 supplies them verbatim; schema-version 1 is
    /// up-adapted into the same form. Match them with [`same_grpc_service`].
    pub grpc_services: Vec<String>,
}

impl ServiceEndpoint {
    /// Whether this endpoint has a gRPC URL and advertises `service_name`
    /// (compared with [`same_grpc_service`]).
    pub fn advertises(&self, service_name: &str) -> bool {
        !self.grpc.is_empty()
            && self
                .grpc_services
                .iter()
                .any(|advertised| same_grpc_service(advertised, service_name))
    }
}

/// The first endpoint with a gRPC URL that advertises `service_name`.
pub fn find_service<'a>(
    services: &'a [ServiceEndpoint],
    service_name: &str,
) -> Option<&'a ServiceEndpoint> {
    services
        .iter()
        .find(|endpoint| endpoint.advertises(service_name))
}

/// Outcome of parsing a discovery `/services` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryParseStatus {
    /// A supported schema with at least one gRPC service.
    Success,
    /// `schema-version` is present but not one this client understands.
    UnsupportedSchema,
    /// Parsed, but no service exposes a gRPC endpoint.
    NoGrpcServices,
    /// Malformed JSON or a structurally invalid document.
    InvalidResponse,
}

impl DiscoveryParseStatus {
    /// A short reason for a diagnostic.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::UnsupportedSchema => "unsupported schema version",
            Self::NoGrpcServices => "no grpc services",
            Self::InvalidResponse => "invalid response",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryParseResult {
    pub status: DiscoveryParseStatus,
    /// The schema version the body was parsed as: its `schema-version` when
    /// present, else the path's. 0 when the field is present but not an
    /// integer.
    pub schema_version: i64,
    pub services: Vec<ServiceEndpoint>,
}

impl DiscoveryParseResult {
    fn status_only(status: DiscoveryParseStatus, schema_version: i64) -> Self {
        Self {
            status,
            schema_version,
            services: Vec::new(),
        }
    }
}

/// A plugin's table from coarse schema-version 1 tokens to its own compiled
/// fully-qualified service names. Implementations take every name from a
/// generated proto constant (`…_server::SERVICE_NAME`), never a hand-written
/// string, so the table cannot disagree with what the plugin dials.
pub trait V1ServiceNames: Send + Sync {
    /// The name for a short `apis[].name` token, or `None` for a token the
    /// plugin does not consume.
    fn for_api_name(&self, token: &str) -> Option<String>;

    /// The names implied by a legacy `type`. A type may stand for several
    /// services (Client Library 2 expands `storage` to five); the default is
    /// the type read as a single api token.
    fn for_type(&self, service_type: &str) -> Vec<String> {
        self.for_api_name(service_type).into_iter().collect()
    }
}

/// Parse a discovery `/services` body. `path_schema_version` is the version
/// of the path the body was fetched from (1 for [`SERVICES_PATH_V1`], 2 for
/// [`SERVICES_PATH_V2`]); it applies only when the body carries no
/// `schema-version`.
pub fn parse_discovery_services(
    body: &[u8],
    path_schema_version: i64,
    v1_names: &dyn V1ServiceNames,
) -> DiscoveryParseResult {
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return DiscoveryParseResult::status_only(DiscoveryParseStatus::InvalidResponse, 0);
    };
    let schema_version = match document.get(SCHEMA_VERSION_KEY) {
        None => path_schema_version,
        Some(value) => value.as_i64().unwrap_or(0),
    };
    match schema_version {
        1 => parse_schema_v1(&document, v1_names),
        2 => parse_schema_v2(&document),
        other => DiscoveryParseResult::status_only(DiscoveryParseStatus::UnsupportedSchema, other),
    }
}

/// The value of a string member, or empty when missing or not a string.
fn optional_string(object: &Value, key: &str) -> String {
    object
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn finish(schema_version: i64, services: Vec<ServiceEndpoint>) -> DiscoveryParseResult {
    let status = if services.iter().any(|endpoint| !endpoint.grpc.is_empty()) {
        DiscoveryParseStatus::Success
    } else {
        DiscoveryParseStatus::NoGrpcServices
    };
    DiscoveryParseResult {
        status,
        schema_version,
        services,
    }
}

/// schema-version 1: each service carries its gRPC/REST URLs directly and
/// either an `apis` array of short names or a legacy `type`; both are
/// up-adapted to fully-qualified names.
fn parse_schema_v1(document: &Value, v1_names: &dyn V1ServiceNames) -> DiscoveryParseResult {
    let Some(entries) = document.get("services").and_then(Value::as_array) else {
        return DiscoveryParseResult::status_only(DiscoveryParseStatus::InvalidResponse, 1);
    };
    let services = entries
        .iter()
        .map(|service| {
            let grpc_services = match service.get("apis").and_then(Value::as_array) {
                Some(apis) => apis
                    .iter()
                    .filter(|api| api.is_object())
                    .filter_map(|api| v1_names.for_api_name(&optional_string(api, "name")))
                    .collect(),
                None => v1_names.for_type(&optional_string(service, "type")),
            };
            ServiceEndpoint {
                id: optional_string(service, "id"),
                name: optional_string(service, "name"),
                grpc: optional_string(service, "grpc"),
                rest: optional_string(service, "rest"),
                grpc_services,
            }
        })
        .collect();
    finish(1, services)
}

/// schema-version 2: `grpc` and `rest` are objects (`{url, endpoints}`). The
/// gRPC endpoints are fully-qualified service names taken verbatim. A gRPC
/// URL is recorded only for a block carrying an `endpoints` array: a block
/// with just a url would otherwise count as a gRPC service exposing nothing.
/// Only the REST base url is captured.
fn parse_schema_v2(document: &Value) -> DiscoveryParseResult {
    let Some(entries) = document.get("services").and_then(Value::as_array) else {
        return DiscoveryParseResult::status_only(DiscoveryParseStatus::InvalidResponse, 2);
    };
    let services = entries
        .iter()
        .filter(|service| service.is_object())
        .map(|service| {
            let mut endpoint = ServiceEndpoint {
                name: optional_string(service, "name"),
                ..ServiceEndpoint::default()
            };
            if let Some(grpc) = service.get("grpc").filter(|grpc| grpc.is_object())
                && let Some(endpoints) = grpc.get("endpoints").and_then(Value::as_array)
            {
                endpoint.grpc = optional_string(grpc, "url");
                endpoint.grpc_services = endpoints
                    .iter()
                    .filter(|entry| entry.is_object())
                    .map(|entry| optional_string(entry, "service"))
                    .filter(|name| !name.is_empty())
                    .collect();
            }
            if let Some(rest) = service.get("rest").filter(|rest| rest.is_object()) {
                endpoint.rest = optional_string(rest, "url");
            }
            endpoint
        })
        .collect();
    finish(2, services)
}

/// Defined beside the service entries it also keys selection for, so
/// discovery and selection share one matcher.
pub use ovstorage_layer::same_grpc_service;

/// What discovery does with one `/services` response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryResponseAction {
    /// HTTP success with a usable payload: deliver the services.
    DeliverServices,
    /// The v2 probe failed or was unusable: retry the v1 path.
    FallBackToV1,
    /// The v1 probe rejected the token (HTTP 401/403).
    ReportTokenRejected,
    /// An unrecoverable failure.
    ReportError,
}

/// How discovery reacts to a `/services` response, given whether it probed
/// the v2 path, whether the request succeeded, its status (meaningful only on
/// failure) and the parse status (meaningful only on success).
///
/// A failed v2 probe falls back to v1 whatever the status, 401/403 included:
/// a deployment without the v2 path may answer through an auth gateway
/// fronting the unknown path, and the same token is sent to v1, so a
/// genuinely bad token is still rejected there.
pub fn decide_discovery_response_action(
    on_v2: bool,
    http_success: bool,
    http_status: u16,
    parse_status: DiscoveryParseStatus,
) -> DiscoveryResponseAction {
    if http_success {
        if parse_status == DiscoveryParseStatus::Success {
            return DiscoveryResponseAction::DeliverServices;
        }
        return if on_v2 {
            DiscoveryResponseAction::FallBackToV1
        } else {
            DiscoveryResponseAction::ReportError
        };
    }
    if on_v2 {
        return DiscoveryResponseAction::FallBackToV1;
    }
    if http_status == 401 || http_status == 403 {
        return DiscoveryResponseAction::ReportTokenRejected;
    }
    DiscoveryResponseAction::ReportError
}

/// One HTTP answer to a `/services` GET: its status, and a future that reads
/// its body. The runner awaits `body` only for a 2xx status, so a rejection
/// is classified by its status even when its body cannot be read (a
/// truncated or reset error body).
pub struct ServicesResponse<B> {
    pub status: u16,
    pub body: B,
}

/// Services discovered, with the path and schema they came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredServices {
    pub path: &'static str,
    pub schema_version: i64,
    pub services: Vec<ServiceEndpoint>,
}

/// Why discovery failed. Every variant describes the v1 attempt, since a
/// failed v2 probe always falls back.
#[derive(Debug)]
pub enum DiscoveryFailure<E> {
    /// The request could not be completed (connect, TLS, redirect policy,
    /// body read).
    Transport { path: &'static str, error: E },
    /// HTTP 401 or 403.
    TokenRejected { path: &'static str, status: u16 },
    /// Any other non-success HTTP status.
    Status { path: &'static str, status: u16 },
    /// HTTP success with an unusable body.
    Unusable {
        path: &'static str,
        status: DiscoveryParseStatus,
        body: Vec<u8>,
    },
}

/// Run the v2 → v1 discovery sequence. `fetch` GETs one services path
/// (relative to the caller's discovery URL) and answers with the response or
/// a transport error; it is called at most twice. A transport error on the
/// v2 probe, including a failed read of a 2xx body, falls back like any
/// other v2 failure.
pub async fn discover_services<F, Fut, B, E>(
    v1_names: &dyn V1ServiceNames,
    mut fetch: F,
) -> std::result::Result<DiscoveredServices, DiscoveryFailure<E>>
where
    F: FnMut(&'static str) -> Fut,
    Fut: Future<Output = std::result::Result<ServicesResponse<B>, E>>,
    B: Future<Output = std::result::Result<Vec<u8>, E>>,
    E: std::fmt::Display,
{
    let mut path = SERVICES_PATH_V2;
    loop {
        let on_v2 = path == SERVICES_PATH_V2;
        let path_schema_version = if on_v2 { 2 } else { 1 };
        let response = match fetch(path).await {
            Ok(response) => response,
            Err(error) if on_v2 => {
                tracing::debug!(
                    target: "ovstorage.discovery",
                    error = %error,
                    "discovery: v2 services request failed, trying v1",
                );
                path = SERVICES_PATH_V1;
                continue;
            }
            Err(error) => return Err(DiscoveryFailure::Transport { path, error }),
        };
        let status = response.status;
        let http_success = (200..300).contains(&status);
        let (parsed, body) = if http_success {
            match response.body.await {
                Ok(body) => (
                    parse_discovery_services(&body, path_schema_version, v1_names),
                    body,
                ),
                Err(error) if on_v2 => {
                    tracing::debug!(
                        target: "ovstorage.discovery",
                        error = %error,
                        "discovery: v2 services body unreadable, trying v1",
                    );
                    path = SERVICES_PATH_V1;
                    continue;
                }
                Err(error) => return Err(DiscoveryFailure::Transport { path, error }),
            }
        } else {
            (
                DiscoveryParseResult::status_only(DiscoveryParseStatus::InvalidResponse, 0),
                Vec::new(),
            )
        };
        match decide_discovery_response_action(on_v2, http_success, status, parsed.status) {
            DiscoveryResponseAction::DeliverServices => {
                tracing::debug!(
                    target: "ovstorage.discovery",
                    path,
                    schema_version = parsed.schema_version,
                    service_count = parsed.services.len(),
                    "discovery: services discovered",
                );
                return Ok(DiscoveredServices {
                    path,
                    schema_version: parsed.schema_version,
                    services: parsed.services,
                });
            }
            DiscoveryResponseAction::FallBackToV1 => {
                if http_success {
                    tracing::warn!(
                        target: "ovstorage.discovery",
                        reason = parsed.status.describe(),
                        "discovery: unusable v2 services response, trying v1",
                    );
                } else {
                    tracing::debug!(
                        target: "ovstorage.discovery",
                        status,
                        "discovery: v2 services unavailable, trying v1",
                    );
                }
                path = SERVICES_PATH_V1;
            }
            DiscoveryResponseAction::ReportTokenRejected => {
                return Err(DiscoveryFailure::TokenRejected { path, status });
            }
            DiscoveryResponseAction::ReportError => {
                return Err(if http_success {
                    DiscoveryFailure::Unusable {
                        path,
                        status: parsed.status,
                        body,
                    }
                } else {
                    DiscoveryFailure::Status { path, status }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE_OBJECT: &str = "nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService";
    const FILE_FOLDER: &str = "nvidia.omniverse.storage.filefolder.v1alpha.FileFolderService";
    const VERSIONING: &str = "nvidia.omniverse.storage.versioning.v1alpha.VersioningService";
    const CAPABILITIES: &str = "nvidia.omniverse.storage.capabilities.v1alpha.CapabilitiesService";
    const METADATA: &str = "nvidia.omniverse.storage.metadata.v1alpha.MetadataService";
    const EVENT_CONSUMER: &str =
        "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService";
    const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";

    /// Client Library 2's token table, so these tests are the C++ suite's.
    struct ClientLibraryNames;

    impl V1ServiceNames for ClientLibraryNames {
        fn for_api_name(&self, token: &str) -> Option<String> {
            let name = match token {
                "fileobject" => FILE_OBJECT,
                "filefolder" => FILE_FOLDER,
                "versioning" => VERSIONING,
                "capabilities" => CAPABILITIES,
                "metadata" => METADATA,
                "event-consumer" | "notification-consumer" | "notifications-consumer" => {
                    EVENT_CONSUMER
                }
                "live" | "live-service" | "live-edit" | "live-edit-service" => LIVE,
                _ => return None,
            };
            Some(name.to_string())
        }

        fn for_type(&self, service_type: &str) -> Vec<String> {
            if service_type == "storage" {
                [
                    "fileobject",
                    "filefolder",
                    "versioning",
                    "capabilities",
                    "metadata",
                ]
                .iter()
                .filter_map(|token| self.for_api_name(token))
                .collect()
            } else {
                self.for_api_name(service_type).into_iter().collect()
            }
        }
    }

    fn parse(body: &str) -> DiscoveryParseResult {
        parse_discovery_services(body.as_bytes(), 2, &ClientLibraryNames)
    }

    fn parse_from_v1_path(body: &str) -> DiscoveryParseResult {
        parse_discovery_services(body.as_bytes(), 1, &ClientLibraryNames)
    }

    fn named<'a>(result: &'a DiscoveryParseResult, name: &str) -> &'a ServiceEndpoint {
        result
            .services
            .iter()
            .find(|service| service.name == name)
            .unwrap_or_else(|| panic!("no service named {name}"))
    }

    // ---- same_grpc_service ----

    #[test]
    fn names_differing_only_by_version_match() {
        assert!(same_grpc_service(
            "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService",
            FILE_OBJECT
        ));
        assert!(same_grpc_service(FILE_OBJECT, FILE_OBJECT));
    }

    #[test]
    fn names_differing_by_package_do_not_match() {
        assert!(!same_grpc_service(
            "nvidia.omniverse.discovery.capabilities.v2alpha.CapabilitiesService",
            CAPABILITIES
        ));
    }

    #[test]
    fn a_version_shaped_package_segment_stays_significant() {
        // Only the penultimate segment is dropped; a `v2` package segment
        // elsewhere still has to match.
        assert!(!same_grpc_service(
            "nvidia.v2.storage.v1alpha.FileObjectService",
            "nvidia.v3.storage.v1alpha.FileObjectService"
        ));
        assert!(same_grpc_service(
            "ovstorage.v2.BrokerService",
            "ovstorage.v3.BrokerService"
        ));
    }

    #[test]
    fn names_differing_by_class_or_segment_count_do_not_match() {
        assert!(!same_grpc_service(FILE_OBJECT, FILE_FOLDER));
        assert!(!same_grpc_service(
            FILE_OBJECT,
            "nvidia.omniverse.fileobject.v1alpha.FileObjectService"
        ));
    }

    // ---- schema-version 1 ----

    #[test]
    fn v1_legacy_storage_type_up_adapts_to_the_storage_services() {
        let result = parse(
            r#"{ "schema-version": 1, "services": [
                { "id": "srv-1", "name": "Storage", "type": "storage",
                  "grpc": "grpc://host:8011", "rest": "https://host" } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        assert_eq!(result.schema_version, 1);
        assert_eq!(result.services.len(), 1);
        let service = &result.services[0];
        assert_eq!(service.id, "srv-1");
        assert_eq!(service.grpc, "grpc://host:8011");
        assert_eq!(service.rest, "https://host");
        for name in [FILE_OBJECT, FILE_FOLDER, VERSIONING, CAPABILITIES, METADATA] {
            assert!(service.advertises(name), "{name}");
        }
        assert!(!service.advertises(LIVE));
    }

    #[test]
    fn v1_short_api_names_up_adapt_and_unknown_ones_contribute_nothing() {
        let result = parse(
            r#"{ "schema-version": 1, "services": [
                { "name": "Storage", "grpc": "grpc://host:8011",
                  "apis": [ { "name": "fileobject", "versions": ["v1alpha", "v1beta"] },
                            { "name": "unknown-service" } ] } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        let service = &result.services[0];
        assert!(service.advertises(FILE_OBJECT));
        assert_eq!(service.grpc_services, vec![FILE_OBJECT.to_string()]);
    }

    #[test]
    fn v1_an_apis_array_overrides_the_type() {
        let result = parse(
            r#"{ "schema-version": 1, "services": [
                { "name": "S", "type": "storage", "grpc": "grpc://host:8011",
                  "apis": [ { "name": "metadata" } ] } ] }"#,
        );
        assert_eq!(result.services[0].grpc_services, vec![METADATA.to_string()]);
    }

    #[test]
    fn v1_the_plural_notifications_alias_maps_to_the_event_consumer() {
        let result = parse(
            r#"{ "schema-version": 1, "services": [
                { "name": "Notifications", "grpc": "grpc://host:8011",
                  "apis": [ { "name": "notifications-consumer" } ] } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        assert!(result.services[0].advertises(EVENT_CONSUMER));
    }

    #[test]
    fn v1_a_document_with_no_grpc_service_is_unusable() {
        let result = parse(
            r#"{ "schema-version": 1, "services": [ { "name": "rest-only", "rest": "https://host" } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::NoGrpcServices);
    }

    #[test]
    fn v1_without_a_services_array_is_invalid() {
        let result = parse(r#"{ "schema-version": 1 }"#);
        assert_eq!(result.status, DiscoveryParseStatus::InvalidResponse);
        assert_eq!(result.schema_version, 1);
    }

    // ---- schema-version 2 ----

    #[test]
    fn v2_grpc_service_names_are_captured_verbatim() {
        let result = parse(
            r#"{ "schema-version": 2, "services": [ {
                "name": "storage-service", "capability_source": "grpc",
                "rest": { "url": "https://storage.example.com", "endpoints": [
                    { "name": "fileobject", "versions": { "v1alpha": { "path": "/v1alpha/fileobject" } } } ] },
                "grpc": { "url": "https://grpc.storage.example.com", "endpoints": [
                    { "service": "nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService" },
                    { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" },
                    { "service": "nvidia.omniverse.storage.metadata.v1alpha.MetadataService" } ] } } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        assert_eq!(result.schema_version, 2);
        let service = &result.services[0];
        assert_eq!(service.name, "storage-service");
        assert_eq!(service.grpc, "https://grpc.storage.example.com");
        assert_eq!(service.rest, "https://storage.example.com");
        assert_eq!(
            service.grpc_services,
            vec![
                "nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService".to_string(),
                "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService".to_string(),
                "nvidia.omniverse.storage.metadata.v1alpha.MetadataService".to_string(),
            ]
        );
        assert!(service.advertises(FILE_OBJECT));
        assert!(service.advertises(METADATA));
    }

    #[test]
    fn v2_the_discovery_capabilities_service_is_not_the_storage_one() {
        let result = parse(
            r#"{ "schema-version": 2, "services": [
                { "name": "event-consumer-service", "grpc": { "url": "https://grpc.ec.example.com", "endpoints": [
                    { "service": "nvidia.omniverse.discovery.capabilities.v2alpha.CapabilitiesService" },
                    { "service": "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService" } ] } } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        let consumer = named(&result, "event-consumer-service");
        assert!(consumer.advertises(EVENT_CONSUMER));
        assert!(!consumer.advertises(CAPABILITIES));
    }

    #[test]
    fn v2_a_grpc_block_without_endpoints_is_not_a_grpc_service() {
        let result = parse(
            r#"{ "schema-version": 2, "services": [
                { "name": "malformed", "grpc": { "url": "https://grpc.malformed.example.com" } } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::NoGrpcServices);
        assert_eq!(result.services.len(), 1);
        assert!(result.services[0].grpc.is_empty());
        assert!(result.services[0].grpc_services.is_empty());
    }

    #[test]
    fn v2_a_rest_only_service_is_captured_without_a_grpc_url() {
        let result = parse(
            r#"{ "schema-version": 2, "services": [
                { "name": "storage-service", "grpc": { "url": "https://grpc.storage.example.com", "endpoints": [
                    { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" } ] } },
                { "name": "userinfo-service", "rest": { "url": "https://userinfo.example.com", "endpoints": [
                    { "name": "userinfo", "versions": { "v1alpha": { "path": "/api/v1alpha/" } } } ] } } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        let userinfo = named(&result, "userinfo-service");
        assert!(userinfo.grpc.is_empty());
        assert!(userinfo.grpc_services.is_empty());
        assert_eq!(userinfo.rest, "https://userinfo.example.com");
    }

    /// The full schema-version 2 response served by the
    /// discovery-service-operator, from Client Library 2's golden test.
    #[test]
    fn v2_a_full_aggregator_response_wires_storage_and_the_consumer() {
        let result = parse(
            r#"{ "schema-version": 2, "services": [
            { "name": "event-aggregation-service", "capability_source": "grpc",
              "rest": { "url": "https://event-aggregation.example.com",
                        "endpoints": [ { "name": "events", "versions": { "v1beta": { "path": "/api/v1beta/events" } } } ] },
              "grpc": { "url": "https://grpc.event-aggregation.example.com",
                        "endpoints": [ { "service": "nvidia.omniverse.discovery.capabilities.v2alpha.CapabilitiesService" },
                                       { "service": "nvidia.omniverse.notifications.publisher.v1beta.EventPublishingService" } ] } },
            { "name": "event-consumer-service", "capability_source": "grpc",
              "grpc": { "url": "https://grpc.event-consumer.example.com",
                        "endpoints": [ { "service": "nvidia.omniverse.discovery.capabilities.v2alpha.CapabilitiesService" },
                                       { "service": "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService" } ] } },
            { "name": "live-edit-service", "capability_source": "grpc",
              "grpc": { "url": "https://grpc.live-edit.example.com",
                        "endpoints": [ { "service": "nvidia.omniverse.live.v1alpha.LiveService" } ] } },
            { "name": "storage-service", "capability_source": "grpc",
              "rest": { "url": "https://storage.example.com", "endpoints": [] },
              "grpc": { "url": "https://grpc.storage.example.com",
                        "endpoints": [ { "service": "nvidia.omniverse.storage.capabilities.v1alpha.CapabilitiesService" },
                                       { "service": "nvidia.omniverse.storage.capabilities.v1beta.CapabilitiesService" },
                                       { "service": "nvidia.omniverse.storage.filefolder.v1alpha.FileFolderService" },
                                       { "service": "nvidia.omniverse.storage.filefolder.v1beta.FileFolderService" },
                                       { "service": "nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService" },
                                       { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" },
                                       { "service": "nvidia.omniverse.storage.metadata.v1alpha.MetadataService" },
                                       { "service": "nvidia.omniverse.storage.versioning.v1alpha.VersioningService" },
                                       { "service": "nvidia.omniverse.storage.versioning.v1beta.VersioningService" } ] } },
            { "name": "userinfo-service", "capability_source": "grpc",
              "rest": { "url": "https://userinfo.example.com",
                        "endpoints": [ { "name": "userinfo", "versions": { "v1alpha": { "path": "/api/v1alpha/" } } } ] } }
            ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        assert_eq!(result.services.len(), 5);
        let storage = named(&result, "storage-service");
        assert_eq!(storage.grpc, "https://grpc.storage.example.com");
        for name in [FILE_OBJECT, FILE_FOLDER, VERSIONING, CAPABILITIES, METADATA] {
            assert!(storage.advertises(name), "{name}");
        }
        let consumer = named(&result, "event-consumer-service");
        assert!(consumer.advertises(EVENT_CONSUMER));
        assert!(!consumer.advertises(CAPABILITIES));
        assert!(named(&result, "userinfo-service").grpc.is_empty());
        // The storage CapabilitiesService resolves to the storage service,
        // not to the aggregator listed first with the discovery one.
        assert_eq!(
            find_service(&result.services, CAPABILITIES).map(|s| s.name.as_str()),
            Some("storage-service")
        );
    }

    // ---- schema discrimination ----

    #[test]
    fn an_unknown_schema_version_is_unsupported() {
        let result = parse(r#"{ "schema-version": 3, "services": [] }"#);
        assert_eq!(result.status, DiscoveryParseStatus::UnsupportedSchema);
        assert_eq!(result.schema_version, 3);
    }

    #[test]
    fn a_non_integer_schema_version_is_unsupported() {
        let result = parse(r#"{ "schema-version": "2", "services": [] }"#);
        assert_eq!(result.status, DiscoveryParseStatus::UnsupportedSchema);
        assert_eq!(result.schema_version, 0);
    }

    #[test]
    fn malformed_json_is_invalid() {
        assert_eq!(
            parse("not json {").status,
            DiscoveryParseStatus::InvalidResponse
        );
    }

    #[test]
    fn a_missing_schema_version_takes_the_path_version() {
        let v1_body = r#"{ "services": [ { "type": "storage", "grpc": "grpc://host:1" } ] }"#;
        let v1 = parse_from_v1_path(v1_body);
        assert_eq!(v1.status, DiscoveryParseStatus::Success);
        assert_eq!(v1.schema_version, 1);
        assert!(v1.services[0].advertises(FILE_OBJECT));

        let v2_body = r#"{ "services": [ { "name": "s", "grpc": { "url": "https://g",
            "endpoints": [ { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" } ] } } ] }"#;
        let v2 = parse(v2_body);
        assert_eq!(v2.status, DiscoveryParseStatus::Success);
        assert_eq!(v2.schema_version, 2);
        assert!(v2.services[0].advertises(FILE_OBJECT));

        // The same v1 body read as v2 has no usable gRPC block.
        assert_eq!(parse(v1_body).status, DiscoveryParseStatus::NoGrpcServices);
    }

    #[test]
    fn a_present_schema_version_overrides_the_path() {
        let result = parse_from_v1_path(
            r#"{ "schema-version": 2, "services": [ { "name": "s", "grpc": { "url": "https://g",
                "endpoints": [ { "service": "ovstorage.v2.BrokerService" } ] } } ] }"#,
        );
        assert_eq!(result.status, DiscoveryParseStatus::Success);
        assert_eq!(result.schema_version, 2);
    }

    // ---- the fallback state machine ----

    use DiscoveryParseStatus as P;
    use DiscoveryResponseAction as A;

    const UNUSABLE: [P; 3] = [P::UnsupportedSchema, P::NoGrpcServices, P::InvalidResponse];

    #[test]
    fn a_usable_payload_is_delivered_on_either_path() {
        assert_eq!(
            decide_discovery_response_action(true, true, 200, P::Success),
            A::DeliverServices
        );
        assert_eq!(
            decide_discovery_response_action(false, true, 200, P::Success),
            A::DeliverServices
        );
    }

    #[test]
    fn an_unusable_v2_payload_falls_back() {
        for status in UNUSABLE {
            assert_eq!(
                decide_discovery_response_action(true, true, 200, status),
                A::FallBackToV1
            );
        }
    }

    #[test]
    fn any_v2_http_error_falls_back_including_401_and_403() {
        for code in [401, 403, 404, 500, 502] {
            assert_eq!(
                decide_discovery_response_action(true, false, code, P::InvalidResponse),
                A::FallBackToV1,
                "{code}"
            );
        }
    }

    #[test]
    fn an_unusable_v1_payload_is_an_error() {
        for status in UNUSABLE {
            assert_eq!(
                decide_discovery_response_action(false, true, 200, status),
                A::ReportError
            );
        }
    }

    #[test]
    fn a_v1_401_or_403_rejects_the_token() {
        for code in [401, 403] {
            assert_eq!(
                decide_discovery_response_action(false, false, code, P::InvalidResponse),
                A::ReportTokenRejected
            );
        }
    }

    #[test]
    fn a_non_auth_v1_http_error_is_an_error() {
        for code in [404, 500, 502, 503] {
            assert_eq!(
                decide_discovery_response_action(false, false, code, P::InvalidResponse),
                A::ReportError
            );
        }
    }

    // ---- the runner ----

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(future)
    }

    type Scripted = std::result::Result<
        ServicesResponse<std::future::Ready<std::result::Result<Vec<u8>, String>>>,
        String,
    >;

    fn respond(status: u16, body: &str) -> Scripted {
        Ok(ServicesResponse {
            status,
            body: std::future::ready(Ok(body.as_bytes().to_vec())),
        })
    }

    /// A response whose headers arrived but whose body read fails.
    fn truncated(status: u16) -> Scripted {
        Ok(ServicesResponse {
            status,
            body: std::future::ready(Err("error decoding response body".to_string())),
        })
    }

    const V1_BODY: &str =
        r#"{ "schema-version": 1, "services": [ { "type": "storage", "grpc": "grpc://v1:1" } ] }"#;
    const V2_BODY: &str = r#"{ "schema-version": 2, "services": [ { "name": "s", "grpc": {
        "url": "https://v2", "endpoints": [ { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" } ] } } ] }"#;

    /// Runs discovery against a scripted server, returning the outcome and
    /// the paths requested in order.
    fn run(
        script: impl Fn(&str) -> Scripted,
    ) -> (
        std::result::Result<DiscoveredServices, DiscoveryFailure<String>>,
        Vec<&'static str>,
    ) {
        let requested = std::cell::RefCell::new(Vec::new());
        let outcome = block_on(discover_services(&ClientLibraryNames, |path| {
            requested.borrow_mut().push(path);
            let answer = script(path);
            async move { answer }
        }));
        (outcome, requested.into_inner())
    }

    #[test]
    fn a_v2_document_is_used_without_probing_v1() {
        let (outcome, requested) = run(|_| respond(200, V2_BODY));
        let found = outcome.expect("v2 discovered");
        assert_eq!(found.path, SERVICES_PATH_V2);
        assert_eq!(found.services[0].grpc, "https://v2");
        assert_eq!(requested, vec![SERVICES_PATH_V2]);
    }

    #[test]
    fn a_v2_401_falls_back_to_a_working_v1() {
        let (outcome, requested) = run(|path| {
            if path == SERVICES_PATH_V2 {
                respond(401, "")
            } else {
                respond(200, V1_BODY)
            }
        });
        let found = outcome.expect("v1 discovered");
        assert_eq!(found.path, SERVICES_PATH_V1);
        assert_eq!(found.services[0].grpc, "grpc://v1:1");
        assert_eq!(requested, vec![SERVICES_PATH_V2, SERVICES_PATH_V1]);
    }

    #[test]
    fn a_v2_transport_error_falls_back() {
        let (outcome, _) = run(|path| {
            if path == SERVICES_PATH_V2 {
                Err("connection reset".to_string())
            } else {
                respond(200, V1_BODY)
            }
        });
        assert_eq!(outcome.expect("v1 discovered").path, SERVICES_PATH_V1);
    }

    #[test]
    fn a_v1_401_after_fallback_rejects_the_token() {
        let (outcome, requested) = run(|_| respond(401, ""));
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::TokenRejected {
                path: SERVICES_PATH_V1,
                status: 401
            })
        ));
        assert_eq!(requested, vec![SERVICES_PATH_V2, SERVICES_PATH_V1]);
    }

    #[test]
    fn an_unusable_v1_body_reports_its_status() {
        let (outcome, _) = run(|path| {
            if path == SERVICES_PATH_V2 {
                respond(404, "")
            } else {
                respond(200, r#"{ "schema-version": 1, "services": [] }"#)
            }
        });
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::Unusable {
                status: P::NoGrpcServices,
                ..
            })
        ));
    }

    #[test]
    fn a_v1_transport_error_is_reported() {
        let (outcome, requested) = run(|_| Err("refused".to_string()));
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::Transport {
                path: SERVICES_PATH_V1,
                ..
            })
        ));
        assert_eq!(requested.len(), 2);
    }

    #[test]
    fn a_v1_401_whose_body_cannot_be_read_still_rejects_the_token() {
        let (outcome, requested) = run(|_| truncated(401));
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::TokenRejected {
                path: SERVICES_PATH_V1,
                status: 401
            })
        ));
        assert_eq!(requested, vec![SERVICES_PATH_V2, SERVICES_PATH_V1]);
    }

    #[test]
    fn a_v1_503_whose_body_cannot_be_read_reports_its_status() {
        let (outcome, _) = run(|_| truncated(503));
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::Status {
                path: SERVICES_PATH_V1,
                status: 503
            })
        ));
    }

    #[test]
    fn an_unreadable_v2_success_body_falls_back() {
        let (outcome, requested) = run(|path| {
            if path == SERVICES_PATH_V2 {
                truncated(200)
            } else {
                respond(200, V1_BODY)
            }
        });
        assert_eq!(outcome.expect("v1 discovered").path, SERVICES_PATH_V1);
        assert_eq!(requested, vec![SERVICES_PATH_V2, SERVICES_PATH_V1]);
    }

    #[test]
    fn an_unreadable_v1_success_body_is_a_transport_error() {
        let (outcome, _) = run(|path| {
            if path == SERVICES_PATH_V2 {
                respond(404, "")
            } else {
                truncated(200)
            }
        });
        assert!(matches!(
            outcome,
            Err(DiscoveryFailure::Transport {
                path: SERVICES_PATH_V1,
                ..
            })
        ));
    }
}
