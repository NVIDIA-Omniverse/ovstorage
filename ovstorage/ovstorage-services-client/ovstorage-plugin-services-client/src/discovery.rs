// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Services discovery: learn the Omniverse Storage Service gRPC endpoints a
//! client connects to. Probes `/api/v2/services` and falls back to
//! `/api/v1/services`, exactly as Client Library 2's
//! `provider_omnistorage/discovery/Discovery.cpp` does; the parser and the
//! fallback state machine are shared with the broker client in
//! [`ovstorage_plugin::service_discovery`].

pub use ovstorage_plugin::service_discovery::ServiceEndpoint;
use ovstorage_plugin::service_discovery::{
    DiscoveryFailure, DiscoveryParseStatus, ServicesResponse, V1ServiceNames, discover_services,
    find_service,
};
use ovstorage_plugin::{Error, ErrorCode, Result};

use crate::auth::DiscoveryState;

/// The fully-qualified gRPC service names this plugin dials, each taken from
/// its generated server module rather than written by hand.
pub mod service_names {
    use ovstorage_services_protos::nvidia::omniverse::notifications::consumer::v1beta::event_consumer_service_server;
    use ovstorage_services_protos::nvidia::omniverse::storage::{
        capabilities::v1alpha::capabilities_service_server,
        filefolder::v1alpha::file_folder_service_server,
        fileobject::v1alpha::file_object_service_server,
        metadata::v1alpha::metadata_service_server, versioning::v1alpha::versioning_service_server,
    };

    pub const FILE_OBJECT: &str = file_object_service_server::SERVICE_NAME;
    pub const FILE_FOLDER: &str = file_folder_service_server::SERVICE_NAME;
    pub const VERSIONING: &str = versioning_service_server::SERVICE_NAME;
    pub const CAPABILITIES: &str = capabilities_service_server::SERVICE_NAME;
    pub const METADATA: &str = metadata_service_server::SERVICE_NAME;
    pub const EVENT_CONSUMER: &str = event_consumer_service_server::SERVICE_NAME;

    /// The services a schema-version 1 `storage` entry serves.
    pub const STORAGE: [&str; 5] = [FILE_OBJECT, FILE_FOLDER, VERSIONING, CAPABILITIES, METADATA];
}

/// Client Library 2's schema-version 1 token table, restricted to the
/// services this plugin consumes (it has no Live client, so the `live`
/// tokens contribute nothing).
pub struct StorageV1ServiceNames;

impl V1ServiceNames for StorageV1ServiceNames {
    fn for_api_name(&self, token: &str) -> Option<String> {
        use service_names::*;
        let name = match token {
            "fileobject" => FILE_OBJECT,
            "filefolder" => FILE_FOLDER,
            "versioning" => VERSIONING,
            "capabilities" => CAPABILITIES,
            "metadata" => METADATA,
            "event-consumer" | "notification-consumer" | "notifications-consumer" => EVENT_CONSUMER,
            _ => return None,
        };
        Some(name.to_string())
    }

    fn for_type(&self, service_type: &str) -> Vec<String> {
        if service_type == "storage" {
            service_names::STORAGE
                .iter()
                .map(|name| name.to_string())
                .collect()
        } else {
            self.for_api_name(service_type).into_iter().collect()
        }
    }
}

/// A services document as this connection fetched it.
#[derive(Clone, Debug, Default)]
pub struct ServicesDocument {
    /// The schema version the document was read as: 2 for a v2 document, 1
    /// for a v1 document, up-adapted into this plugin's own names.
    pub schema_version: i64,
    pub endpoints: Vec<ServiceEndpoint>,
    /// When the document was fetched, in nanoseconds since the Unix epoch.
    pub fetched_at_unix_nanos: u64,
}

/// Discover the services the deployment publishes. Stamps `Authorization:
/// Bearer …` from `auth_state` when a token is present — the Omniverse
/// Storage Service gates services discovery behind OIDC on auth-required
/// deployments — on both the v2 probe and the v1 fallback.
///
/// Failures describe the v1 attempt, since any v2 failure falls back: HTTP
/// 401 maps to `AuthRequired` and 403 to `PermissionDenied`, so the
/// ConnectionSet parks for authentication. HTTP 408 and 429, all 5xx
/// statuses, other non-success statuses, and transport failures map to
/// retryable errors, which park initial validation as `BackendUnreachable`;
/// a request that runs out of its setup deadline is `DeadlineExceeded`.
/// Other 4xx statuses map to non-retryable `InvalidArgument`, so validation
/// rejects the connection; an unusable document is `InvalidArgument`, or
/// `NotConfigured` when it parsed but publishes no gRPC service.
pub async fn fetch_services_document(
    client: &reqwest::Client,
    discovery_url: &str,
    auth_state: &DiscoveryState,
) -> Result<ServicesDocument> {
    let trimmed = discovery_url.trim_end_matches('/');
    tracing::debug!(
        target: "ovstorage.omniverse_storage_service.discovery",
        plugin = "omniverse-storage-service",
        "omniverse-storage-service: fetching service endpoints",
    );
    let token = auth_state.access_token().await;
    // Each path's request, body included, has its own setup deadline, so a
    // v2 request that runs out of time still leaves the v1 fallback its own.
    let outcome = discover_services(&StorageV1ServiceNames, |path| {
        let url = format!("{trimmed}{path}");
        let token = token.clone();
        async move {
            let answer = crate::setup::send_idempotent(
                "services discovery",
                crate::setup::CallDeadline::Setup,
                || {
                    let request = client.get(&url);
                    match &token {
                        Some(token) => request.bearer_auth(token),
                        None => request,
                    }
                },
            )
            .await?
            .map_err(|err| Error::new(ErrorCode::Transient, err.to_string()))?;
            let body = answer
                .body
                .map_err(|err| Error::new(ErrorCode::Transient, err.to_string()));
            Ok::<_, Error>(ServicesResponse {
                status: answer.status.as_u16(),
                body: std::future::ready(body),
            })
        }
    })
    .await;
    match outcome {
        Ok(found) => {
            tracing::debug!(
                target: "ovstorage.omniverse_storage_service.discovery",
                plugin = "omniverse-storage-service",
                path = found.path,
                schema_version = found.schema_version,
                endpoint_count = found.services.len(),
                "omniverse-storage-service: service endpoints fetched",
            );
            tracing::trace!(
                target: "ovstorage.omniverse_storage_service.discovery",
                plugin = "omniverse-storage-service",
                services = ?found.services,
                "omniverse-storage-service: discovered services",
            );
            Ok(ServicesDocument {
                schema_version: found.schema_version,
                endpoints: found.services,
                fetched_at_unix_nanos: unix_nanos_now(),
            })
        }
        // A request that ran out of its setup deadline keeps that code; any
        // other transport failure is retryable.
        Err(DiscoveryFailure::Transport { path, error }) => Err(Error::new(
            match error.code() {
                ErrorCode::DeadlineExceeded => ErrorCode::DeadlineExceeded,
                _ => ErrorCode::Transient,
            },
            format!(
                "omniverse-storage-service: services discovery fetch failed for {trimmed}{path}: {}",
                error.message()
            ),
        )),
        Err(
            DiscoveryFailure::TokenRejected { path, status }
            | DiscoveryFailure::Status { path, status },
        ) => {
            let (code, hint) = match status {
                401 => (
                    ErrorCode::AuthRequired,
                    "; authentication required: check the configured credentials",
                ),
                403 => (
                    ErrorCode::PermissionDenied,
                    "; access denied: check the configured permissions",
                ),
                408 => (ErrorCode::DeadlineExceeded, ""),
                429 => (ErrorCode::ResourceExhausted, ""),
                status => (ovstorage_plugin::http_status_error_code(status), ""),
            };
            Err(Error::new(
                code,
                format!(
                    "omniverse-storage-service: services discovery returned HTTP {status} from {trimmed}{path}{hint}"
                ),
            ))
        }
        Err(DiscoveryFailure::Unusable { path, status, body }) => {
            // Preview the body so operators can spot schema drift without
            // adding ad-hoc traces.
            tracing::warn!(
                target: "ovstorage.omniverse_storage_service.discovery",
                plugin = "omniverse-storage-service",
                reason = status.describe(),
                body_preview = %String::from_utf8_lossy(&body[..body.len().min(512)]),
                "omniverse-storage-service: services discovery document unusable",
            );
            let code = if status == DiscoveryParseStatus::NoGrpcServices {
                ErrorCode::NotConfigured
            } else {
                ErrorCode::InvalidArgument
            };
            Err(Error::new(
                code,
                format!(
                    "omniverse-storage-service: services discovery document from {trimmed}{path} is unusable: {}",
                    status.describe()
                ),
            ))
        }
    }
}

fn unix_nanos_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// Find the gRPC endpoint serving `service_name` (a fully-qualified name
/// from [`service_names`]; any advertised version matches). Returns
/// `(uri, plaintext)`.
pub fn find_grpc_endpoint_for_service(
    endpoints: &[ServiceEndpoint],
    service_name: &str,
) -> Result<(String, bool)> {
    let pick = find_service(endpoints, service_name).ok_or_else(|| {
        let seen = endpoints
            .iter()
            .filter(|endpoint| !endpoint.grpc.is_empty())
            .flat_map(|endpoint| endpoint.grpc_services.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        Error::new(
            ErrorCode::NotConfigured,
            format!(
                "omniverse-storage-service: discovery advertises no gRPC endpoint for \
                 {service_name} (services seen: [{seen}])"
            ),
        )
    })?;
    let uri = normalize_grpc_uri(&pick.grpc);
    let plaintext = uri.starts_with("http://");
    tracing::info!(
        target: "ovstorage.omniverse_storage_service.discovery",
        plugin = "omniverse-storage-service",
        service = service_name,
        grpc_uri = %uri,
        "omniverse-storage-service: gRPC endpoint resolved",
    );
    Ok((uri, plaintext))
}

/// Normalize a gRPC endpoint spelling to a tonic-dialable URI. Shared by
/// discovery-published `grpc` values and by an operator-configured direct
/// endpoint, so one address has one meaning however it arrives.
pub(crate) fn normalize_grpc_uri(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    // gRPC name-resolution convention: `grpc://` = plaintext (≈ http),
    // `grpcs://` = TLS (≈ https). Tonic doesn't recognise either, so
    // rewrite. Case-insensitive guard against real-world payloads
    // that uppercase the scheme.
    if let Some(rest) = strip_scheme_ci(trimmed, "grpcs://") {
        return format!("https://{rest}");
    }
    if let Some(rest) = strip_scheme_ci(trimmed, "grpc://") {
        return format!("http://{rest}");
    }
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    // Bare host:port — pick scheme by host class. Local addresses
    // (localhost, *.local, loopback / private / link-local IPs)
    // typically run plaintext; everything else defaults to TLS so
    // we don't quietly downgrade a public domain.
    let host = extract_host(trimmed);
    if ovstorage::net::is_local_cleartext_host(host) {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    }
}

/// Compared over BYTES, not over a `str` slice. `s[..prefix_len]` panics when
/// byte `prefix_len` lands inside a multi-byte character — which it does for
/// any internationalized host, since the two schemes differ in length:
/// matching `"grpcs://"` (8 bytes) against `grpc://<non-ASCII>` (7 bytes of
/// scheme) cuts the first host character in half. The prefix is ASCII, so a
/// byte-wise match implies `prefix_len` is a character boundary and the slice
/// below is safe by construction.
pub(crate) fn strip_scheme_ci<'a>(s: &'a str, scheme_lower: &str) -> Option<&'a str> {
    let prefix_len = scheme_lower.len();
    let head = s.as_bytes().get(..prefix_len)?;
    if head.eq_ignore_ascii_case(scheme_lower.as_bytes()) {
        Some(&s[prefix_len..])
    } else {
        None
    }
}

/// Best-effort host extraction from an authority-like `host[:port]`
/// or bracketed `[ipv6]:port`. Used only by `normalize_grpc_uri` to
/// route into `is_local_cleartext_host`; if the input is ambiguous
/// (e.g., unbracketed IPv6), returns the whole string and lets the
/// classifier decide — falling back to TLS on no-match is the
/// safer default.
fn extract_host(authority: &str) -> &str {
    if let Some(after_open) = authority.strip_prefix('[')
        && let Some((host, _)) = after_open.split_once(']')
    {
        return host;
    }
    if authority.matches(':').count() == 1 {
        return authority
            .split_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority);
    }
    authority
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_services_request_that_runs_out_of_its_deadline_reports_deadline_exceeded() {
        let server = wiremock::MockServer::start().await;
        // v2 is absent; v1 never answers within the setup deadline.
        wiremock::Mock::given(wiremock::matchers::path("/api/v1/services"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_delay(3 * crate::setup::SETUP_CALL_DEADLINE),
            )
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeadlineExceeded, "{err:?}");
        assert!(err.message().contains("/api/v1/services"), "{err:?}");
    }

    #[tokio::test]
    async fn discovery_401_maps_to_auth_required() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(401)
                    .set_body_string("secret-access-token-value")
                    .insert_header("x-error-detail", "secret-access-token-value"),
            )
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        state
            .install_tokens("secret-access-token-value".into(), None, None)
            .await;

        let err = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        assert!(err.message().contains("HTTP 401"));
        assert!(err.message().starts_with(&format!(
            "omniverse-storage-service: services discovery returned HTTP 401 from {}/api/v1/services",
            server.uri()
        )));
        assert!(!err.message().contains("secret-access-token-value"));
        // The v2 probe's 401 falls back; the v1 answer decides. Both carry
        // the bearer.
        let requests = server.received_requests().await.unwrap();
        let paths: Vec<&str> = requests.iter().map(|r| r.url.path()).collect();
        assert_eq!(paths, ["/api/v2/services", "/api/v1/services"]);
        for request in &requests {
            assert_eq!(
                request.headers["authorization"].to_str().unwrap(),
                "Bearer secret-access-token-value"
            );
        }
    }

    #[tokio::test]
    async fn discovery_403_permission_denied() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/services"))
            .respond_with(wiremock::ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.message().contains("HTTP 403"));
    }

    #[tokio::test]
    async fn discovery_status_errors_have_the_expected_codes() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let state = DiscoveryState::new("default");
        for (status, expected) in [
            (404, ErrorCode::InvalidArgument),
            (408, ErrorCode::DeadlineExceeded),
            (429, ErrorCode::ResourceExhausted),
        ] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/services"))
                .respond_with(wiremock::ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let err = fetch_services_document(&client, &server.uri(), &state)
                .await
                .unwrap_err();
            assert_eq!(err.code(), expected, "HTTP {status}");
            assert!(err.message().contains(&format!("HTTP {status}")));
        }
    }

    #[tokio::test]
    async fn discovery_5xx_stays_transient() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let state = DiscoveryState::new("default");
        for status in [500, 502, 503] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/api/v1/services"))
                .respond_with(wiremock::ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let err = fetch_services_document(&client, &server.uri(), &state)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Transient);
            assert_eq!(
                err.message(),
                format!(
                    "omniverse-storage-service: services discovery returned HTTP {status} from {}/api/v1/services",
                    server.uri()
                )
            );
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let err = fetch_services_document(&client, &url, &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert!(err.message().contains("services discovery fetch failed"));
    }

    /// A schema-version 1 entry of `kind`, up-adapted as the parser does.
    fn endpoint(kind: &str, grpc: Option<&str>) -> ServiceEndpoint {
        ServiceEndpoint {
            id: format!("{kind}-01"),
            name: format!("{kind} service"),
            grpc: grpc.unwrap_or_default().to_string(),
            rest: String::new(),
            grpc_services: StorageV1ServiceNames.for_type(kind),
        }
    }

    /// The service a test's v1 `kind` stands for.
    fn find_grpc_endpoint_for_kind(
        endpoints: &[ServiceEndpoint],
        kind: &str,
    ) -> Result<(String, bool)> {
        let service = match kind {
            "storage" => service_names::FILE_OBJECT,
            "notification-consumer" => service_names::EVENT_CONSUMER,
            other => panic!("no test mapping for {other}"),
        };
        find_grpc_endpoint_for_service(endpoints, service)
    }

    /// A `grpc://` value cannot serve as a discovery root: services discovery
    /// is an HTTP GET, and the HTTP client speaks only `http`/`https`. This is
    /// what makes the `grpc://` spelling free to mean "dial this endpoint
    /// directly" — it names no configuration that resolves today.
    ///
    /// The control is the point. An unreachable port fails with the same
    /// message, so "it returned an error" would prove nothing about the
    /// scheme. This drives a LIVE server and asserts the `http://` spelling of
    /// the very same authority SUCCEEDS, then that only the scheme differs in
    /// the failing cases. `grpcs://` is covered too: it is the TLS spelling and
    /// would otherwise be the one plausibly mistaken for `https`.
    #[tokio::test]
    async fn services_discovery_refuses_a_grpc_scheme_root() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/services"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{"services":[{"type":"storage","grpc":"grpc://127.0.0.1:1"}]}"#,
            ))
            .mount(&server)
            .await;
        let authority = server.uri().strip_prefix("http://").unwrap().to_string();

        let http = reqwest::Client::new();
        let state = crate::auth::DiscoveryState::new("default");

        // Control: the same authority over `http://` is a working discovery
        // root. Without this the failures below could be a dead port.
        fetch_services_document(&http, &format!("http://{authority}"), &state)
            .await
            .expect("the http:// spelling of this authority is a live discovery root");

        for scheme in ["grpc", "grpcs"] {
            let root = format!("{scheme}://{authority}");
            let err = fetch_services_document(&http, &root, &state)
                .await
                .expect_err("a grpc:// root is not a discovery URL");
            assert!(
                err.message().contains("services discovery fetch failed"),
                "expected the request itself to be refused for {root}, got: {}",
                err.message(),
            );
        }
        assert_eq!(
            server.received_requests().await.map(|r| r.len()),
            Some(2),
            "only the http:// control (its v2 probe and v1 fallback) may reach the server; a grpc:// root must \
             not produce a request at all",
        );
    }

    #[test]
    fn find_picks_matching_kind() {
        let endpoints = vec![
            endpoint("storage", Some("https://grpc.storage.example/")),
            endpoint(
                "notification-consumer",
                Some("https://grpc.events.example/"),
            ),
        ];
        let (uri, _) = find_grpc_endpoint_for_kind(&endpoints, "storage").unwrap();
        assert_eq!(uri, "https://grpc.storage.example");
        let (uri, _) = find_grpc_endpoint_for_kind(&endpoints, "notification-consumer").unwrap();
        assert_eq!(uri, "https://grpc.events.example");
    }

    #[test]
    fn find_rejects_when_kind_missing() {
        let endpoints = vec![endpoint("storage", Some("https://grpc.storage.example/"))];
        let err = find_grpc_endpoint_for_kind(&endpoints, "notification-consumer").unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
        assert!(err.message().contains(service_names::EVENT_CONSUMER));
        assert!(err.message().contains(service_names::FILE_OBJECT)); // lists services seen
    }

    #[test]
    fn find_errors_when_empty() {
        let err = find_grpc_endpoint_for_kind(&[], "storage").unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
    }

    #[test]
    fn find_errors_when_kind_has_no_grpc_url() {
        let endpoints = vec![endpoint("storage", None)];
        let err = find_grpc_endpoint_for_kind(&endpoints, "storage").unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured);
    }

    /// `grpc://` is the canonical scheme for plaintext gRPC in the
    /// gRPC name-resolution standard (mirrors `http://`). Tonic
    /// doesn't recognise the scheme; rewrite to `http://` and route
    /// to the plaintext channel.
    #[test]
    fn find_normalizes_grpc_scheme_to_http_plaintext() {
        let eps = vec![endpoint("storage", Some("grpc://host:1"))];
        let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
        assert_eq!(uri, "http://host:1");
        assert!(plaintext);
    }

    /// `grpcs://` is the TLS counterpart (mirrors `https://`).
    #[test]
    fn find_normalizes_grpcs_scheme_to_https_tls() {
        let eps = vec![endpoint("storage", Some("grpcs://host:1"))];
        let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
        assert_eq!(uri, "https://host:1");
        assert!(!plaintext);
    }

    #[test]
    fn find_preserves_http_scheme_as_plaintext() {
        let eps = vec![endpoint("storage", Some("http://host:1"))];
        let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
        assert_eq!(uri, "http://host:1");
        assert!(plaintext);
    }

    #[test]
    fn find_preserves_https_scheme_as_tls() {
        let eps = vec![endpoint("storage", Some("https://host:1"))];
        let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
        assert_eq!(uri, "https://host:1");
        assert!(!plaintext);
    }

    /// Case-insensitive scheme match — discovery payloads from
    /// real-world deployments occasionally uppercase the scheme.
    #[test]
    fn find_normalizes_uppercase_grpc_scheme() {
        let eps = vec![endpoint("storage", Some("GRPC://host:1"))];
        let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
        assert_eq!(uri, "http://host:1");
        assert!(plaintext);
    }

    /// Bare authority with a local host class → plaintext. Today's
    /// "always http" default would also produce plaintext here; the
    /// test guards against the smart-detection variant breaking it.
    #[test]
    fn find_routes_bare_local_host_to_plaintext() {
        for raw in [
            "localhost:1",
            "127.0.0.1:1",
            "[::1]:1",
            "broker.local:1",
            "192.168.1.5:1",
        ] {
            let eps = vec![endpoint("storage", Some(raw))];
            let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
            assert!(plaintext, "expected plaintext for {raw}, got uri={uri}");
            assert!(
                uri.starts_with("http://"),
                "expected http:// for {raw}, got {uri}",
            );
        }
    }

    /// Bare authority with a public host class → TLS. An
    /// "always http" default would silently downgrade a public
    /// domain.
    #[test]
    fn find_routes_bare_public_host_to_tls() {
        for raw in ["example.com:1", "broker.example.com:1", "8.8.8.8:1"] {
            let eps = vec![endpoint("storage", Some(raw))];
            let (uri, plaintext) = find_grpc_endpoint_for_kind(&eps, "storage").unwrap();
            assert!(!plaintext, "expected TLS for {raw}, got uri={uri}");
            assert!(
                uri.starts_with("https://"),
                "expected https:// for {raw}, got {uri}",
            );
        }
    }

    /// A schema-version 2 aggregator document wires every service this
    /// plugin dials from one fetch, with no v1 request.
    #[tokio::test]
    async fn a_v2_document_resolves_storage_and_the_consumer() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v2/services"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(
                r#"{ "schema-version": 2, "services": [
                    { "name": "event-consumer-service", "grpc": { "url": "https://grpc.ec.example.com", "endpoints": [
                        { "service": "nvidia.omniverse.discovery.capabilities.v2alpha.CapabilitiesService" },
                        { "service": "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService" } ] } },
                    { "name": "storage-service", "grpc": { "url": "https://grpc.storage.example.com", "endpoints": [
                        { "service": "nvidia.omniverse.storage.capabilities.v1beta.CapabilitiesService" },
                        { "service": "nvidia.omniverse.storage.filefolder.v1beta.FileFolderService" },
                        { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" },
                        { "service": "nvidia.omniverse.storage.metadata.v1alpha.MetadataService" },
                        { "service": "nvidia.omniverse.storage.versioning.v1beta.VersioningService" } ] } } ] }"#,
            ))
            .mount(&server)
            .await;
        let state = DiscoveryState::new("default");
        let endpoints = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap()
            .endpoints;
        for name in service_names::STORAGE {
            let (uri, plaintext) = find_grpc_endpoint_for_service(&endpoints, name).unwrap();
            assert_eq!(uri, "https://grpc.storage.example.com", "{name}");
            assert!(!plaintext);
        }
        let (uri, _) =
            find_grpc_endpoint_for_service(&endpoints, service_names::EVENT_CONSUMER).unwrap();
        assert_eq!(uri, "https://grpc.ec.example.com");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Serves every connection a response whose headers promise a longer
    /// body than is sent, then closes it, so the body read fails.
    async fn truncated_body_server(status_line: &'static str) -> String {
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
                let response =
                    format!("HTTP/1.1 {status_line}\r\nContent-Length: 100\r\n\r\nshort");
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    /// A rejection is classified by its status even when its body cannot be
    /// read.
    #[tokio::test]
    async fn a_401_with_a_truncated_body_is_auth_required() {
        let uri = truncated_body_server("401 Unauthorized").await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &uri, &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired, "{}", err.message());
        assert!(err.message().contains("HTTP 401"), "{}", err.message());
    }

    #[tokio::test]
    async fn a_403_with_a_truncated_body_is_permission_denied() {
        let uri = truncated_body_server("403 Forbidden").await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &uri, &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied, "{}", err.message());
    }

    /// Serves `/api/v2/services` as 404 and `/api/v1/services` as `v1_body`.
    async fn v1_only_server(v1_body: &str) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v2/services"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/services"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(v1_body))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_v1_document_with_no_grpc_service_is_not_configured() {
        let server = v1_only_server(r#"{ "services": [] }"#).await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotConfigured, "{}", err.message());
        assert!(
            err.message()
                .contains(&format!("{}/api/v1/services", server.uri())),
            "{}",
            err.message()
        );
    }

    #[tokio::test]
    async fn a_malformed_v1_document_is_invalid_argument() {
        let server = v1_only_server("not json").await;
        let state = DiscoveryState::new("default");
        let err = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{}", err.message());
        assert!(
            err.message()
                .contains(&format!("{}/api/v1/services", server.uri())),
            "{}",
            err.message()
        );
    }

    /// Every v1 token this plugin ships maps to the generated name it dials,
    /// and tokens for services it has no client for map to nothing.
    #[test]
    fn the_v1_token_table_maps_every_shipped_token() {
        use service_names::*;
        let expected = [
            ("fileobject", Some(FILE_OBJECT)),
            ("filefolder", Some(FILE_FOLDER)),
            ("versioning", Some(VERSIONING)),
            ("capabilities", Some(CAPABILITIES)),
            ("metadata", Some(METADATA)),
            ("event-consumer", Some(EVENT_CONSUMER)),
            ("notification-consumer", Some(EVENT_CONSUMER)),
            ("notifications-consumer", Some(EVENT_CONSUMER)),
            ("live", None),
            ("storage", None),
            ("unknown", None),
        ];
        for (token, name) in expected {
            assert_eq!(
                StorageV1ServiceNames.for_api_name(token).as_deref(),
                name,
                "{token}"
            );
        }
        let storage = StorageV1ServiceNames.for_type("storage");
        assert_eq!(storage, STORAGE.map(str::to_string));
        assert!(StorageV1ServiceNames.for_type("live").is_empty());
    }

    /// A v1 document naming services through `apis` wires each one through
    /// the shipped table, `apis` overriding `type`.
    #[tokio::test]
    async fn a_v1_apis_document_resolves_storage_and_the_consumer() {
        let server = v1_only_server(
            r#"{ "schema-version": 1, "services": [
                { "type": "live", "grpc": "grpc://storage:1", "apis": [
                    { "name": "fileobject" }, { "name": "filefolder" }, { "name": "versioning" },
                    { "name": "capabilities" }, { "name": "metadata" }, { "name": "live" } ] },
                { "type": "storage", "grpc": "grpc://consumer:2", "apis": [
                    { "name": "notifications-consumer" } ] } ] }"#,
        )
        .await;
        let state = DiscoveryState::new("default");
        let endpoints = fetch_services_document(&reqwest::Client::new(), &server.uri(), &state)
            .await
            .unwrap()
            .endpoints;
        for name in service_names::STORAGE {
            let (uri, plaintext) = find_grpc_endpoint_for_service(&endpoints, name).unwrap();
            assert_eq!(uri, "http://storage:1", "{name}");
            assert!(plaintext);
        }
        let (uri, _) =
            find_grpc_endpoint_for_service(&endpoints, service_names::EVENT_CONSUMER).unwrap();
        assert_eq!(uri, "http://consumer:2");
    }

    /// The service names are the generated proto identities.
    #[test]
    fn service_names_are_the_generated_identities() {
        assert_eq!(
            service_names::FILE_OBJECT,
            "nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService"
        );
        assert_eq!(
            service_names::EVENT_CONSUMER,
            "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService"
        );
    }
}
