// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-RPC latency histogram and access log for the broker gRPC service.
//!
//! [`RpcMetrics`] wraps the generated `BrokerServiceServer` on every listener.
//! For each call it observes [`RPC_SECONDS`] labelled `op` (the gRPC method in
//! snake_case, e.g. `stat`) and `status` (the gRPC status in snake_case, e.g.
//! `ok`, `not_found`), and emits one `debug` event on the
//! `ovstorage.broker.access` target.
//!
//! `op` is one of the fixed [`BROKER_RPC_OPS`] labels; any other request path
//! (a nonexistent method, which the generated service rejects before
//! authentication) shares the single `unknown` label, so client-chosen paths
//! cannot grow the histogram's series.
//!
//! The access event carries the `principal` the per-listener auth layer
//! verified for the call, read from a request-local
//! [`PrincipalSlot`] the wrapper scopes around the handler:
//! the verified principal id, `<unresolved>` when authentication failed, or
//! `<none>` when the call never reached the auth layer. It is never taken from
//! an unverified token claim.
//!
//! The duration runs from the request arriving at the service until the
//! handler returns its response headers. For a unary RPC that is the whole
//! call; for a streaming RPC it is the time to open the stream, and the
//! status is the one the handler returned before streaming (`ok` once the
//! stream opened), since an error carried only in the trailers of a stream
//! is not visible at this point.
//!
//! A call whose future is dropped before the handler returns (a client
//! deadline or cancellation resets the HTTP/2 stream) is recorded once with
//! status `cancelled` and the time until it was dropped.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tonic::codegen::{Service, http};
use tonic::server::NamedService;

use ovstorage_authz_layer::request_principal::PrincipalSlot;

use crate::observability::RPC_SECONDS;

/// The principal logged for a call that never reached the auth layer (a
/// request refused before dispatch, an unknown method, or a health-only path).
const NO_PRINCIPAL: &str = "<none>";

/// The `op` label for a request path that is not a known broker method.
const UNKNOWN_OP: &str = "unknown";

/// `(gRPC method, op label)` for every `ovstorage.v2.BrokerService` RPC.
const BROKER_RPC_OPS: &[(&str, &str)] = &[
    ("ListAddressRoots", "list_address_roots"),
    ("WatchAddressRoots", "watch_address_roots"),
    ("Stat", "stat"),
    ("Read", "read"),
    ("Write", "write"),
    ("WriteRedirect", "write_redirect"),
    ("ContinueWrite", "continue_write"),
    ("Delete", "delete"),
    ("List", "list"),
    ("ListVersions", "list_versions"),
    ("GetLatestVersion", "get_latest_version"),
    ("WatchDirectory", "watch_directory"),
    ("CreateDirectory", "create_directory"),
    ("DeleteDirectory", "delete_directory"),
    ("Copy", "copy"),
    ("Rename", "rename"),
    ("UpdateMetadata", "update_metadata"),
    ("CheckAccess", "check_access"),
    ("Auth", "auth"),
    ("RegisterCredential", "register_credential"),
];

/// The `tracing` target of the per-RPC access log.
pub(crate) const ACCESS_LOG_TARGET: &str = "ovstorage.broker.access";

/// A gRPC service wrapper that records [`RPC_SECONDS`] and an access-log event
/// per call; see the module docs.
#[derive(Clone)]
pub(crate) struct RpcMetrics<S> {
    inner: S,
    transport: &'static str,
}

impl<S> RpcMetrics<S> {
    pub(crate) fn new(inner: S, transport: &'static str) -> Self {
        Self { inner, transport }
    }
}

impl<S: NamedService> NamedService for RpcMetrics<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, ReqBody, ResBody> Service<http::Request<ReqBody>> for RpcMetrics<S>
where
    S: Service<http::Request<ReqBody>, Response = http::Response<ResBody>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<ReqBody>) -> Self::Future {
        let op = rpc_op(request.uri().path());
        let audit_id = request
            .headers()
            .get(crate::grpc::X_OV_AUDIT_ID)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let principal = PrincipalSlot::new();
        let observation = RpcObservation {
            op,
            transport: self.transport,
            audit_id,
            started: Instant::now(),
            principal: principal.clone(),
            recorded: false,
        };
        let response = self.inner.call(request);
        Box::pin(async move {
            let mut observation = observation;
            let result = principal.scope(response).await;
            let status = match &result {
                Ok(response) => response_status(response.headers()),
                // The tonic server maps a transport-level service error to
                // `unknown`; the generated services never produce one.
                Err(_) => "unknown".to_owned(),
            };
            observation.record(&status);
            result
        })
    }
}

/// One call's pending observation. It records exactly once: with the handler's
/// status when the handler returns, or as `cancelled` when the call's future
/// is dropped first (a client deadline or an HTTP/2 reset), so a request
/// that never completes is still counted.
struct RpcObservation {
    op: &'static str,
    transport: &'static str,
    audit_id: Option<String>,
    started: Instant,
    principal: PrincipalSlot,
    recorded: bool,
}

/// The `status` label of a call whose future was dropped before the handler
/// returned.
const CANCELLED_STATUS: &str = "cancelled";

impl RpcObservation {
    fn record(&mut self, status: &str) {
        if std::mem::replace(&mut self.recorded, true) {
            return;
        }
        let elapsed = self.started.elapsed();
        metrics::histogram!(RPC_SECONDS, "op" => self.op, "status" => status.to_owned())
            .record(elapsed.as_secs_f64());
        let principal = self.principal.get();
        tracing::debug!(
            target: ACCESS_LOG_TARGET,
            op = self.op,
            principal = principal.as_deref().unwrap_or(NO_PRINCIPAL),
            status = %status,
            duration_ms = elapsed.as_secs_f64() * 1000.0,
            transport = self.transport,
            audit_id = self.audit_id.as_deref(),
            "broker rpc"
        );
    }
}

impl Drop for RpcObservation {
    fn drop(&mut self) {
        self.record(CANCELLED_STATUS);
    }
}

/// The `op` label for a gRPC request path `/ovstorage.v2.BrokerService/Method`:
/// the fixed label of a known broker method, or [`UNKNOWN_OP`] for anything
/// else, so the label set stays bounded whatever path a client sends.
fn rpc_op(path: &str) -> &'static str {
    path.strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .filter(|(service, _)| *service == BROKER_SERVICE_NAME)
        .and_then(|(_, method)| {
            BROKER_RPC_OPS
                .iter()
                .find(|(name, _)| *name == method)
                .map(|(_, op)| *op)
        })
        .unwrap_or(UNKNOWN_OP)
}

const BROKER_SERVICE_NAME: &str = <crate::protocol::pb::broker_service_server::BrokerServiceServer<
    crate::grpc::GrpcBrokerService,
> as NamedService>::NAME;

/// The `status` label from response headers. A handler error or a
/// trailers-only response carries `grpc-status` in the headers; a successful
/// response carries it only in the trailers, so its absence means `ok`.
fn response_status(headers: &http::HeaderMap) -> String {
    let code = headers
        .get("grpc-status")
        .map(|value| tonic::Code::from_bytes(value.as_bytes()))
        .unwrap_or(tonic::Code::Ok);
    snake_case(&format!("{code:?}"))
}

fn snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (index, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::{GrpcBrokerService, ListenerTransport, broker_handle};
    use crate::protocol;
    use ovstorage_authz_layer::request_principal;

    #[test]
    fn labels_are_snake_case() {
        assert_eq!(rpc_op("/ovstorage.v2.BrokerService/Stat"), "stat");
        assert_eq!(
            rpc_op("/ovstorage.v2.BrokerService/ListVersions"),
            "list_versions"
        );
        assert_eq!(rpc_op(""), "unknown");
        // Client-chosen paths never mint a label of their own.
        assert_eq!(
            rpc_op("/ovstorage.v2.BrokerService/NoSuchMethod"),
            "unknown"
        );
        assert_eq!(rpc_op("/ovstorage.v2.BrokerService/stat"), "unknown");
        assert_eq!(rpc_op("/other.Service/Stat"), "unknown");
        assert_eq!(rpc_op("/ovstorage.v2.BrokerService/Stat/extra"), "unknown");
        let mut headers = http::HeaderMap::new();
        assert_eq!(response_status(&headers), "ok");
        headers.insert("grpc-status", http::HeaderValue::from_static("5"));
        assert_eq!(response_status(&headers), "not_found");
    }

    fn wrapped_service(
        broker: crate::Broker,
    ) -> RpcMetrics<protocol::pb::broker_service_server::BrokerServiceServer<GrpcBrokerService>>
    {
        RpcMetrics::new(
            protocol::pb::broker_service_server::BrokerServiceServer::new(GrpcBrokerService {
                broker_handle: broker_handle(broker),
                transport: ListenerTransport::Tcp,
                forwarded: None,
                trusted_peers: Vec::new(),
            }),
            "tcp",
        )
    }

    fn grpc_request(
        path: &str,
        bearer: Option<&str>,
        frame: Vec<u8>,
    ) -> http::Request<tonic::body::BoxBody> {
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        if let Some(bearer) = bearer {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        builder
            .body(tonic::body::boxed(http_body_util::Full::new(
                bytes::Bytes::from(frame),
            )))
            .unwrap()
    }

    /// Distinct nonexistent methods all observe under the one `unknown` op
    /// label, so client-chosen paths cannot create new histogram series.
    #[tokio::test]
    async fn unknown_methods_share_one_op_label() {
        let (broker, _) = crate::test_utils::recording_test_broker(Default::default()).await;
        let mut service = wrapped_service(broker);
        let recorder = crate::observability::build_test_prometheus_recorder();
        let handle = recorder.handle();
        {
            let _guard = metrics::set_default_local_recorder(&recorder);
            for method in ["NoSuchMethodA", "NoSuchMethodB", "Attacker-Chosen-1"] {
                let path = format!("/ovstorage.v2.BrokerService/{method}");
                let response = service
                    .call(grpc_request(&path, None, Vec::new()))
                    .await
                    .unwrap();
                drop(response);
            }
        }
        let rendered = handle.render();
        let counts: Vec<_> = rendered
            .lines()
            .filter(|line| line.starts_with("broker_rpc_seconds_count{"))
            .collect();
        assert_eq!(
            counts.len(),
            1,
            "one series for every unknown method:\n{rendered}"
        );
        assert!(counts[0].contains("op=\"unknown\""), "{}", counts[0]);
        assert!(
            counts[0].contains("status=\"unimplemented\""),
            "the generated service's refusal is the observed status: {}",
            counts[0]
        );
        assert!(counts[0].ends_with(" 3"), "{}", counts[0]);
        assert!(!rendered.contains("NoSuchMethod"), "{rendered}");
    }

    /// The access event names the principal the auth layer verified for an
    /// authenticated call, and `<unresolved>` for a refused token.
    #[tokio::test(flavor = "multi_thread")]
    async fn access_log_attributes_verified_principal() {
        let secret = b"abcdefghijklmnopqrstuvwxyz012345";
        let (jwks_url, _shutdown) = crate::tests::spawn_test_jwks_server("test-key", secret);
        let broker = crate::test_utils::BrokerStackFixture::new()
            .jwt(crate::BrokerJwtParams {
                issuer: "https://issuer.test".into(),
                audience: "ovstorage-client".into(),
                jwks_url,
            })
            .build_broker()
            .await;
        let mut service = wrapped_service(broker);
        let token = |audience: &str| {
            crate::tests::signed_test_jwt(
                "alice",
                "https://issuer.test",
                audience,
                "test-key",
                secret,
                3600,
            )
        };

        let mut principal_of = async |bearer: Option<String>| {
            let request = grpc_request(
                "/ovstorage.v2.BrokerService/Stat",
                bearer.as_deref(),
                stat_request_frame("test://demo/missing"),
            );
            let logs = ovstorage_test_log::ThreadLogs::start();
            drop(service.call(request).await.unwrap());
            let events = logs.events();
            let access: Vec<_> = events
                .iter()
                .filter(|event| event.target() == ACCESS_LOG_TARGET)
                .collect();
            assert_eq!(access.len(), 1, "one access-log event per RPC: {events:?}");
            (
                access[0].field_text("principal").map(str::to_owned),
                access[0].field_text("status").map(str::to_owned),
            )
        };

        let (principal, status) = principal_of(Some(token("ovstorage-client"))).await;
        assert_eq!(
            principal.as_deref(),
            Some("alice"),
            "an authenticated call is attributed to its verified principal"
        );
        assert_eq!(status.as_deref(), Some("not_found"));
        // Same `sub`, wrong audience: authn refuses it, and the unverified
        // subject is never substituted.
        let (principal, status) = principal_of(Some(token("somebody-else"))).await;
        assert_eq!(principal.as_deref(), Some(request_principal::UNRESOLVED));
        assert_eq!(status.as_deref(), Some("unauthenticated"));
        let (principal, status) = principal_of(None).await;
        assert_eq!(
            principal.as_deref(),
            Some(request_principal::UNRESOLVED),
            "a JWT listener refuses a call without a bearer"
        );
        assert_eq!(status.as_deref(), Some("unauthenticated"));
    }

    /// A gRPC-framed `StatRequest { address }` (field 1, length-delimited).
    fn stat_request_frame(address: &str) -> Vec<u8> {
        assert!(address.len() < 128, "single-byte varint length");
        let mut message = vec![0x0a, address.len() as u8];
        message.extend_from_slice(address.as_bytes());
        let mut frame = vec![0u8];
        frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
        frame.extend_from_slice(&message);
        frame
    }

    /// A stat through the wrapped broker service shows up as one
    /// `broker_rpc_seconds{op="stat"}` observation on a metrics scrape, and
    /// emits one access-log event.
    #[tokio::test]
    async fn stat_observes_rpc_seconds_and_logs_access() {
        let (broker, _) = crate::test_utils::recording_test_broker(Default::default()).await;
        let mut service = RpcMetrics::new(
            protocol::pb::broker_service_server::BrokerServiceServer::new(GrpcBrokerService {
                broker_handle: broker_handle(broker),
                transport: ListenerTransport::Tcp,
                forwarded: None,
                trusted_peers: Vec::new(),
            }),
            "tcp",
        );
        let request = http::Request::builder()
            .method("POST")
            .uri("/ovstorage.v2.BrokerService/Stat")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header(crate::grpc::X_OV_AUDIT_ID, "audit-943")
            .body(tonic::body::boxed(http_body_util::Full::new(
                bytes::Bytes::from(stat_request_frame("test://demo/missing")),
            )))
            .unwrap();

        let recorder = crate::observability::build_test_prometheus_recorder();
        let handle = recorder.handle();
        let response = {
            let _guard = metrics::set_default_local_recorder(&recorder);
            let logs = ovstorage_test_log::ThreadLogs::start();
            let response = service.call(request).await.unwrap();
            let events = logs.events();
            let access: Vec<_> = events
                .iter()
                .filter(|event| event.target() == ACCESS_LOG_TARGET)
                .collect();
            assert_eq!(access.len(), 1, "one access-log event per RPC: {events:?}");
            assert_eq!(access[0].level(), tracing::Level::DEBUG);
            assert_eq!(access[0].field_text("op"), Some("stat"));
            assert_eq!(access[0].field_text("transport"), Some("tcp"));
            assert_eq!(access[0].field_text("audit_id"), Some("audit-943"));
            assert_eq!(access[0].field_text("status"), Some("not_found"));
            assert!(access[0].field("duration_ms").is_some());
            response
        };
        drop(response);

        let rendered = handle.render();
        let count = rendered
            .lines()
            .find(|line| {
                line.starts_with("broker_rpc_seconds_count{") && line.contains("op=\"stat\"")
            })
            .unwrap_or_else(|| panic!("no broker_rpc_seconds count for stat:\n{rendered}"));
        assert!(count.contains("status=\"not_found\""), "{count}");
        assert!(count.ends_with(" 1"), "{count}");
        assert!(
            rendered.contains("broker_rpc_seconds_bucket{"),
            "the RPC histogram renders buckets:\n{rendered}"
        );
    }

    /// A call whose future is dropped before the handler returns (a client
    /// deadline or HTTP/2 reset) is still recorded, once, as `cancelled`.
    #[tokio::test]
    async fn a_dropped_call_records_once_as_cancelled() {
        struct Pending;
        impl Service<http::Request<()>> for Pending {
            type Response = http::Response<()>;
            type Error = std::convert::Infallible;
            type Future = std::future::Pending<Result<http::Response<()>, Self::Error>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _request: http::Request<()>) -> Self::Future {
                std::future::pending()
            }
        }

        let mut service = RpcMetrics::new(Pending, "tcp");
        let recorder = crate::observability::build_test_prometheus_recorder();
        let handle = recorder.handle();
        {
            let _guard = metrics::set_default_local_recorder(&recorder);
            let logs = ovstorage_test_log::ThreadLogs::start();
            let request = http::Request::builder()
                .uri("/ovstorage.v2.BrokerService/Stat")
                .body(())
                .unwrap();
            let call = service.call(request);
            let timed_out = tokio::time::timeout(std::time::Duration::from_millis(10), call).await;
            assert!(timed_out.is_err(), "the handler never returns");
            let events = logs.events();
            let access: Vec<_> = events
                .iter()
                .filter(|event| event.target() == ACCESS_LOG_TARGET)
                .collect();
            assert_eq!(access.len(), 1, "one access-log event per RPC: {events:?}");
            assert_eq!(access[0].field_text("status"), Some("cancelled"));
            assert_eq!(access[0].field_text("op"), Some("stat"));
        }
        let rendered = handle.render();
        let counts: Vec<_> = rendered
            .lines()
            .filter(|line| line.starts_with("broker_rpc_seconds_count{"))
            .collect();
        assert_eq!(counts.len(), 1, "{rendered}");
        assert!(counts[0].contains("op=\"stat\""), "{}", counts[0]);
        assert!(counts[0].contains("status=\"cancelled\""), "{}", counts[0]);
        assert!(counts[0].ends_with(" 1"), "{}", counts[0]);
    }
}
