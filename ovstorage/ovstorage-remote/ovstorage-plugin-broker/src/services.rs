// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The services a broker publishes on its roots.
//!
//! A broker publishes its services only through its discovery document, never
//! per root, so every root one broker connection publishes carries the same
//! list: the services the document lists other than the broker service
//! itself, which is the connection. Each entry is `Discovered`; the host
//! stamps the connection's realm on it.
//!
//! - Every fully-qualified name a gRPC block lists becomes one `grpc` entry
//!   whose `kind` is that name and whose `endpoint` is the block's URL.
//! - A service with a REST URL and no gRPC block becomes one `http` entry
//!   whose `kind` is the service's `name`.
//! - `tls` comes from the endpoint's scheme. A plaintext scheme is kept only
//!   for a loopback or local host, the rule the client applies to the broker
//!   endpoint itself.
//! - A root carries at most one entry per `(transport, kind)`: the first in
//!   document order wins and each later one is dropped with a WARN.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use ovstorage_broker_protocol::BROKER_SERVICE_NAME;
use ovstorage_plugin::service_discovery::{ServiceEndpoint, same_grpc_service};
use ovstorage_plugin::{RootInfo, ServiceEntry, ServiceSource, TransportSecurity};

const GRPC_TRANSPORT: &str = "grpc";
const HTTP_TRANSPORT: &str = "http";

/// The services one broker connection publishes on each of its roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BrokerServices {
    pub(crate) entries: Vec<ServiceEntry>,
    /// When the discovery document was fetched, in nanoseconds since the Unix
    /// epoch; 0 for a connection with no discovery document (a direct
    /// endpoint).
    pub(crate) refreshed_at_unix_nanos: u64,
}

impl BrokerServices {
    /// The services of a fetched discovery document, logging at WARN each
    /// service it skips.
    pub(crate) fn from_discovery(services: &[ServiceEndpoint], fetched_at: SystemTime) -> Self {
        let (entries, skipped) = service_entries(services);
        for skipped in skipped {
            skipped.log();
        }
        Self {
            entries,
            refreshed_at_unix_nanos: fetched_at
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
                .unwrap_or(0),
        }
    }

    /// Replace a root's services with these.
    pub(crate) fn apply_to(&self, info: &mut RootInfo) {
        info.services.clone_from(&self.entries);
        info.services_refreshed_at_unix_nanos = self.refreshed_at_unix_nanos;
    }
}

/// A listed service left off the roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SkippedService {
    /// A later entry for a `(transport, kind)` an earlier entry already took.
    Duplicate {
        transport: String,
        kind: String,
        endpoint: String,
    },
    /// An entry whose endpoint a client cannot use as published.
    Unusable {
        kind: String,
        endpoint: String,
        reason: &'static str,
    },
}

impl SkippedService {
    fn log(&self) {
        match self {
            Self::Duplicate {
                transport,
                kind,
                endpoint,
            } => tracing::warn!(
                target: "ovstorage.broker.discovery",
                transport = %transport,
                kind = %kind,
                endpoint = %endpoint,
                "broker discovery lists a service whose (transport, kind) an earlier \
                 entry already published; keeping the first"
            ),
            Self::Unusable {
                kind,
                endpoint,
                reason,
            } => tracing::warn!(
                target: "ovstorage.broker.discovery",
                kind = %kind,
                endpoint = %endpoint,
                reason,
                "broker discovery lists a service a client cannot use; leaving it off the roots"
            ),
        }
    }
}

/// The entries a discovery document's services yield, in document order, and
/// the services left off. Pure, so the rules are tested without I/O.
pub(crate) fn service_entries(
    services: &[ServiceEndpoint],
) -> (Vec<ServiceEntry>, Vec<SkippedService>) {
    let mut collected = Collected::default();
    for service in services {
        if !service.grpc.is_empty() {
            for kind in &service.grpc_services {
                if same_grpc_service(kind, BROKER_SERVICE_NAME) {
                    continue;
                }
                collected.push(GRPC_TRANSPORT, kind, &service.grpc);
            }
        } else if !service.rest.is_empty() {
            if service.name.trim().is_empty() {
                collected.skipped.push(SkippedService::Unusable {
                    kind: String::new(),
                    endpoint: service.rest.clone(),
                    reason: "a REST service needs a name to serve as its kind",
                });
                continue;
            }
            collected.push(HTTP_TRANSPORT, &service.name, &service.rest);
        }
    }
    (collected.entries, collected.skipped)
}

#[derive(Default)]
struct Collected {
    entries: Vec<ServiceEntry>,
    skipped: Vec<SkippedService>,
    seen: HashSet<(String, String)>,
}

impl Collected {
    fn push(&mut self, transport: &str, kind: &str, endpoint: &str) {
        let tls = match transport_security(endpoint) {
            Ok(tls) => tls,
            Err(reason) => {
                self.skipped.push(SkippedService::Unusable {
                    kind: kind.to_owned(),
                    endpoint: endpoint.to_owned(),
                    reason,
                });
                return;
            }
        };
        if !self.seen.insert((transport.to_owned(), kind.to_owned())) {
            self.skipped.push(SkippedService::Duplicate {
                transport: transport.to_owned(),
                kind: kind.to_owned(),
                endpoint: endpoint.to_owned(),
            });
            return;
        }
        self.entries.push(ServiceEntry {
            kind: kind.to_owned(),
            endpoint: endpoint.to_owned(),
            transport: transport.to_owned(),
            tls,
            source: ServiceSource::Discovered,
            ..ServiceEntry::default()
        });
    }
}

/// How a client secures the channel to `endpoint`, from its scheme. A
/// plaintext scheme is accepted only for a loopback or local host.
fn transport_security(endpoint: &str) -> Result<TransportSecurity, &'static str> {
    let url = url::Url::parse(endpoint).map_err(|_| "the endpoint is not a URL")?;
    let host = url.host_str().ok_or("the endpoint has no host")?;
    match url.scheme() {
        "https" | "grpcs" | "grpc+tls" => Ok(TransportSecurity::Required),
        "grpc" => Ok(TransportSecurity::Default),
        "http" | "grpc+tcp" if ovstorage::is_local_cleartext_host(host) => {
            Ok(TransportSecurity::Plaintext)
        }
        "http" | "grpc+tcp" => Err("a plaintext endpoint is accepted only for a loopback host"),
        _ => Err("the endpoint scheme is not one a client dials"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";

    fn grpc(name: &str, url: &str, services: &[&str]) -> ServiceEndpoint {
        ServiceEndpoint {
            name: name.into(),
            grpc: url.into(),
            grpc_services: services.iter().map(|s| (*s).to_owned()).collect(),
            ..ServiceEndpoint::default()
        }
    }

    fn rest(name: &str, url: &str) -> ServiceEndpoint {
        ServiceEndpoint {
            name: name.into(),
            rest: url.into(),
            ..ServiceEndpoint::default()
        }
    }

    fn keys(entries: &[ServiceEntry]) -> Vec<(&str, &str, &str, TransportSecurity)> {
        entries
            .iter()
            .map(|entry| {
                (
                    entry.transport.as_str(),
                    entry.kind.as_str(),
                    entry.endpoint.as_str(),
                    entry.tls,
                )
            })
            .collect()
    }

    #[test]
    fn listed_services_become_discovered_entries_without_the_broker_service() {
        let (entries, skipped) = service_entries(&[
            grpc(
                "broker",
                "grpc+tls://broker.example:443",
                &[BROKER_SERVICE_NAME, "acme.audit.v1.AuditService"],
            ),
            grpc("live", "https://live.example:443", &[LIVE]),
            rest("search", "https://search.example/api"),
        ]);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(
            keys(&entries),
            vec![
                (
                    "grpc",
                    "acme.audit.v1.AuditService",
                    "grpc+tls://broker.example:443",
                    TransportSecurity::Required
                ),
                (
                    "grpc",
                    LIVE,
                    "https://live.example:443",
                    TransportSecurity::Required
                ),
                (
                    "http",
                    "search",
                    "https://search.example/api",
                    TransportSecurity::Required
                ),
            ]
        );
        for entry in &entries {
            assert_eq!(entry.source, ServiceSource::Discovered);
            assert_eq!(entry.requested_realm, None);
            assert_eq!(entry.auth_realm, None, "the host stamps the realm");
        }
    }

    /// Any advertised version of the broker service is the connection.
    #[test]
    fn the_broker_service_is_omitted_at_any_version() {
        let (entries, skipped) = service_entries(&[grpc(
            "broker",
            "grpc+tls://broker.example:443",
            &["ovstorage.v3.BrokerService"],
        )]);
        assert!(entries.is_empty());
        assert!(skipped.is_empty());
    }

    #[test]
    fn tls_follows_the_scheme_and_plaintext_is_loopback_only() {
        let (entries, skipped) = service_entries(&[
            grpc("a", "grpc://live.example:443", &["a.v1.A"]),
            grpc("b", "grpc+tcp://127.0.0.1:50051", &["b.v1.B"]),
            rest("c", "http://localhost:8080/api"),
            grpc("d", "grpc+tcp://live.example:50051", &["d.v1.D"]),
            rest("e", "http://search.example/api"),
            grpc("f", "ftp://live.example", &["f.v1.F"]),
            grpc("g", "not a url", &["g.v1.G"]),
        ]);
        assert_eq!(
            keys(&entries),
            vec![
                (
                    "grpc",
                    "a.v1.A",
                    "grpc://live.example:443",
                    TransportSecurity::Default
                ),
                (
                    "grpc",
                    "b.v1.B",
                    "grpc+tcp://127.0.0.1:50051",
                    TransportSecurity::Plaintext
                ),
                (
                    "http",
                    "c",
                    "http://localhost:8080/api",
                    TransportSecurity::Plaintext
                ),
            ]
        );
        let unusable: Vec<&str> = skipped
            .iter()
            .map(|skipped| match skipped {
                SkippedService::Unusable { kind, .. } => kind.as_str(),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(unusable, vec!["d.v1.D", "e", "f.v1.F", "g.v1.G"]);
    }

    #[test]
    fn the_first_entry_per_transport_and_kind_wins() {
        let (entries, skipped) = service_entries(&[
            grpc("live-a", "https://live-a.example:443", &[LIVE]),
            grpc("live-b", "https://live-b.example:443", &[LIVE]),
            rest("live-a", "https://live-a.example/api"),
            rest("search", "https://search-a.example/api"),
            rest("search", "https://search-b.example/api"),
        ]);
        assert_eq!(
            keys(&entries),
            vec![
                (
                    "grpc",
                    LIVE,
                    "https://live-a.example:443",
                    TransportSecurity::Required
                ),
                // A different transport is a different key.
                (
                    "http",
                    "live-a",
                    "https://live-a.example/api",
                    TransportSecurity::Required
                ),
                (
                    "http",
                    "search",
                    "https://search-a.example/api",
                    TransportSecurity::Required
                ),
            ]
        );
        assert_eq!(
            skipped,
            vec![
                SkippedService::Duplicate {
                    transport: "grpc".into(),
                    kind: LIVE.into(),
                    endpoint: "https://live-b.example:443".into(),
                },
                SkippedService::Duplicate {
                    transport: "http".into(),
                    kind: "search".into(),
                    endpoint: "https://search-b.example/api".into(),
                },
            ]
        );
    }

    /// A duplicate is reported to the operator at WARN.
    #[test]
    fn a_duplicate_is_logged_at_warn() {
        let (services, events) = ovstorage_test_log::capture(|| {
            BrokerServices::from_discovery(
                &[
                    grpc("live-a", "https://live-a.example:443", &[LIVE]),
                    grpc("live-b", "https://live-b.example:443", &[LIVE]),
                ],
                UNIX_EPOCH + std::time::Duration::from_nanos(42),
            )
        });
        assert_eq!(services.entries.len(), 1);
        assert_eq!(services.refreshed_at_unix_nanos, 42);
        let warnings: Vec<_> = events
            .iter()
            .filter(|event| event.level() == tracing::Level::WARN)
            .map(|event| event.rendered())
            .collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("live-b.example") && warnings[0].contains(LIVE),
            "{warnings:?}"
        );
    }
}
