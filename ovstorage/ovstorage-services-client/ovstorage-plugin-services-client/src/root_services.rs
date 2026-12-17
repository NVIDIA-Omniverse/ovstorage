// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The services a connection publishes on each of its roots, derived from
//! the services document discovery fetched.
//!
//! - Each fully-qualified gRPC service a schema-version 2 entry advertises is
//!   one entry: `transport = "grpc"`, `kind` = that name, `endpoint` = the
//!   entry's gRPC URL.
//! - A schema-version 2 entry that advertises no gRPC service but has a REST
//!   URL is one entry: `transport = "http"`, `kind` = the entry's `name`,
//!   `endpoint` = that URL.
//! - The storage services are the connection itself, so their names are
//!   omitted wherever they are advertised.
//! - A schema-version 1 document publishes nothing: it is up-adapted into the
//!   names this plugin dials, so it carries no other service.
//! - An endpoint is published only when it parses as a URL naming a host,
//!   with a valid port if it has one and no userinfo, in a scheme that fits
//!   its transport: a gRPC URL is read through the plugin's own dial rule
//!   (`normalize_grpc_uri`) and names no path, query or fragment; a REST URL
//!   is `http://` or `https://`.
//! - `tls` is how the plugin itself would dial the endpoint: `grpcs://` and
//!   `https://` are `Required`, `grpc://` and `http://` are `Plaintext`, and a
//!   bare gRPC `host[:port]` is `Plaintext` for a host the plugin dials in
//!   cleartext (a local host) and `Default` for any other.
//! - An entry with no usable endpoint or no kind is dropped with a WARN, as is
//!   a later entry repeating a `(transport, kind)` already published.
//!
//! Every entry is `Discovered` and requests no realm: ovstorage stamps the
//! realm from the connection that published the root.

use std::collections::HashSet;

use ovstorage_plugin::{ServiceEntry, ServiceSource, TransportSecurity, same_grpc_service};

use crate::discovery::{ServicesDocument, normalize_grpc_uri, service_names};

const LOG_TARGET: &str = "ovstorage.omniverse_storage_service.discovery";
const GRPC: &str = "grpc";
const HTTP: &str = "http";

/// The services every root of one connection carries, and when they were
/// obtained. The default (no entries, refreshed at 0) is a connection that
/// never ran discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootServices {
    pub entries: Vec<ServiceEntry>,
    /// When the services document was fetched, in nanoseconds since the Unix
    /// epoch; 0 when it never was.
    pub refreshed_at_unix_nanos: u64,
}

impl RootServices {
    /// The services `document` publishes, logging each dropped entry at WARN.
    pub fn from_document(document: &ServicesDocument) -> Self {
        let mut published = Published::default();
        if document.schema_version == 2 {
            for endpoint in &document.endpoints {
                let grpc_services: Vec<&str> = endpoint
                    .grpc_services
                    .iter()
                    .map(String::as_str)
                    .filter(|name| !is_storage_service(name))
                    .collect();
                if !endpoint.grpc_services.is_empty() {
                    if grpc_services.is_empty() {
                        continue;
                    }
                    let Some(tls) = grpc_transport_security(&endpoint.grpc) else {
                        warn_dropped(&endpoint.name, "its gRPC URL is missing or not a gRPC URL");
                        continue;
                    };
                    for kind in grpc_services {
                        published.push(entry(kind, &endpoint.grpc, GRPC, tls));
                    }
                } else if !endpoint.rest.is_empty() {
                    if endpoint.name.trim().is_empty() {
                        warn_dropped(&endpoint.name, "its REST entry has no name");
                        continue;
                    }
                    let Some(tls) = http_transport_security(&endpoint.rest) else {
                        warn_dropped(&endpoint.name, "its REST URL is not an HTTP URL");
                        continue;
                    };
                    published.push(entry(endpoint.name.trim(), &endpoint.rest, HTTP, tls));
                } else {
                    warn_dropped(
                        &endpoint.name,
                        "it advertises no gRPC service and no REST URL",
                    );
                }
            }
        }
        Self {
            entries: published.entries,
            refreshed_at_unix_nanos: document.fetched_at_unix_nanos,
        }
    }
}

/// Entries in document order, at most one per `(transport, kind)`.
#[derive(Default)]
struct Published {
    entries: Vec<ServiceEntry>,
    keys: HashSet<(String, String)>,
}

impl Published {
    fn push(&mut self, entry: ServiceEntry) {
        if self
            .keys
            .insert((entry.transport.clone(), entry.kind.clone()))
        {
            self.entries.push(entry);
        } else {
            tracing::warn!(
                target: LOG_TARGET,
                plugin = "omniverse-storage-service",
                transport = entry.transport,
                kind = entry.kind,
                "omniverse-storage-service: dropped a discovered service repeating a (transport, \
                 kind) already published; the first entry wins",
            );
        }
    }
}

fn entry(kind: &str, endpoint: &str, transport: &str, tls: TransportSecurity) -> ServiceEntry {
    ServiceEntry {
        kind: kind.to_owned(),
        endpoint: endpoint.trim().to_owned(),
        transport: transport.to_owned(),
        tls,
        source: ServiceSource::Discovered,
        ..ServiceEntry::default()
    }
}

fn warn_dropped(name: &str, reason: &str) {
    tracing::warn!(
        target: LOG_TARGET,
        plugin = "omniverse-storage-service",
        name,
        reason,
        "omniverse-storage-service: dropped a malformed discovered service",
    );
}

/// Whether `name` is one of the storage services the connection itself
/// dials, in any version.
fn is_storage_service(name: &str) -> bool {
    service_names::STORAGE
        .iter()
        .any(|storage| same_grpc_service(name, storage))
}

/// How the plugin secures the channel to a gRPC entry's `url`, or `None`
/// when the plugin could not dial it. The URL is read through the plugin's own
/// dial rule, so `tls` is `Plaintext` exactly when the plugin dials the
/// endpoint in cleartext. An explicit `grpcs://` or `https://` is `Required`;
/// a bare `host[:port]` the plugin dials over TLS is `Default`, which is TLS
/// for every host that is not loopback.
fn grpc_transport_security(url: &str) -> Option<TransportSecurity> {
    let url = url.trim();
    let explicit_scheme = url.contains("://");
    // The dial rule trims trailing slashes, which would turn a bare scheme
    // such as `grpcs://` into a host named after it.
    if url.is_empty() || (explicit_scheme && !url.trim_end_matches('/').contains("://")) {
        return None;
    }
    let dial = url::Url::parse(&normalize_grpc_uri(url)).ok()?;
    // A gRPC target is an origin: the method path replaces any path it names.
    let origin_only =
        matches!(dial.path(), "" | "/") && dial.query().is_none() && dial.fragment().is_none();
    let tls = origin_only.then(|| http_url_security(&dial)).flatten()?;
    Some(match tls {
        TransportSecurity::Required if !explicit_scheme => TransportSecurity::Default,
        tls => tls,
    })
}

/// How a client secures the channel to a REST entry's `url`, or `None` when it
/// is not an `http://` or `https://` URL naming a host.
fn http_transport_security(url: &str) -> Option<TransportSecurity> {
    http_url_security(&url::Url::parse(url.trim()).ok()?)
}

/// `Required` for an `https` URL and `Plaintext` for an `http` one, when the
/// URL names a host and carries no userinfo; `None` for anything else. The
/// parse has already rejected an invalid port or host.
fn http_url_security(url: &url::Url) -> Option<TransportSecurity> {
    if url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    match url.scheme() {
        "https" => Some(TransportSecurity::Required),
        "http" => Some(TransportSecurity::Plaintext),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::ServiceEndpoint;

    const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";
    const EVENTS: &str = "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService";

    fn grpc(name: &str, url: &str, services: &[&str]) -> ServiceEndpoint {
        ServiceEndpoint {
            name: name.into(),
            grpc: url.into(),
            grpc_services: services.iter().map(|s| s.to_string()).collect(),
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

    fn document(schema_version: i64, endpoints: Vec<ServiceEndpoint>) -> ServicesDocument {
        ServicesDocument {
            schema_version,
            endpoints,
            fetched_at_unix_nanos: 17,
        }
    }

    fn published(services: &RootServices) -> Vec<(&str, &str, &str, TransportSecurity)> {
        services
            .entries
            .iter()
            .map(|e| {
                (
                    e.transport.as_str(),
                    e.kind.as_str(),
                    e.endpoint.as_str(),
                    e.tls,
                )
            })
            .collect()
    }

    #[test]
    fn a_v2_document_publishes_every_service_but_storage() {
        let services = RootServices::from_document(&document(
            2,
            vec![
                grpc(
                    "storage-service",
                    "grpcs://storage.example:443",
                    &[
                        "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService",
                        "nvidia.omniverse.storage.capabilities.v1beta.CapabilitiesService",
                    ],
                ),
                grpc("live-edit-service", "grpcs://live.example:443", &[LIVE]),
                grpc("events", "grpc://127.0.0.1:9", &[EVENTS]),
                rest("thumbnails", "https://thumbs.example/api"),
            ],
        ));
        assert_eq!(
            published(&services),
            [
                (
                    GRPC,
                    LIVE,
                    "grpcs://live.example:443",
                    TransportSecurity::Required
                ),
                (
                    GRPC,
                    EVENTS,
                    "grpc://127.0.0.1:9",
                    TransportSecurity::Plaintext
                ),
                (
                    HTTP,
                    "thumbnails",
                    "https://thumbs.example/api",
                    TransportSecurity::Required
                ),
            ]
        );
        assert_eq!(services.refreshed_at_unix_nanos, 17);
        for entry in &services.entries {
            assert_eq!(entry.source, ServiceSource::Discovered);
            assert_eq!(entry.requested_realm, None);
            assert_eq!(entry.auth_realm, None);
        }
    }

    /// A service sharing the storage entry is published; only the storage
    /// names themselves are the connection.
    #[test]
    fn a_service_beside_storage_on_one_entry_is_published() {
        let services = RootServices::from_document(&document(
            2,
            vec![grpc(
                "storage-service",
                "storage.example:443",
                &[service_names::FILE_OBJECT, LIVE],
            )],
        ));
        assert_eq!(
            published(&services),
            [(
                GRPC,
                LIVE,
                "storage.example:443",
                TransportSecurity::Default
            )]
        );
    }

    #[test]
    fn a_v1_document_publishes_nothing_but_records_its_fetch() {
        let services = RootServices::from_document(&document(
            1,
            vec![grpc(
                "storage",
                "grpc://storage:1",
                &[service_names::FILE_OBJECT, service_names::EVENT_CONSUMER],
            )],
        ));
        assert!(services.entries.is_empty());
        assert_eq!(services.refreshed_at_unix_nanos, 17);
    }

    /// Each malformed entry is dropped before it can claim its
    /// `(transport, kind)`, so a valid entry of the same kind after it is
    /// published.
    #[test]
    fn malformed_entries_are_dropped() {
        let services = RootServices::from_document(&document(
            2,
            vec![
                grpc("no-url", "", &[LIVE]),
                grpc("bad-scheme", "ftp://live.example", &[LIVE]),
                grpc("no-host", "grpcs://", &[LIVE]),
                grpc("hostless", "grpcs://:443", &[LIVE]),
                grpc("bare-hostless", ":443", &[LIVE]),
                grpc("space", "grpcs://bad host:443", &[LIVE]),
                grpc("bad-port", "grpcs://live.example:bad", &[LIVE]),
                grpc("port-range", "grpcs://live.example:70000", &[LIVE]),
                grpc("userinfo", "grpcs://user:pw@live.example", &[LIVE]),
                grpc("path", "grpcs://live.example/live", &[LIVE]),
                rest("", "https://thumbs.example"),
                rest("thumbs", "ws://thumbs.example"),
                rest("thumbs", "grpcs://thumbs.example:443"),
                rest("thumbs", "grpc://thumbs.example"),
                rest("thumbs", "thumbs.example"),
                rest("thumbs", "https://:80"),
                ServiceEndpoint {
                    name: "nothing".into(),
                    ..ServiceEndpoint::default()
                },
                grpc("live", "grpcs://live.example", &[LIVE]),
                rest("thumbs", "https://thumbs.example/api"),
            ],
        ));
        assert_eq!(
            published(&services),
            [
                (
                    GRPC,
                    LIVE,
                    "grpcs://live.example",
                    TransportSecurity::Required
                ),
                (
                    HTTP,
                    "thumbs",
                    "https://thumbs.example/api",
                    TransportSecurity::Required
                ),
            ]
        );
    }

    #[test]
    fn the_first_entry_per_transport_and_kind_wins() {
        let services = RootServices::from_document(&document(
            2,
            vec![
                grpc("live-a", "grpcs://a.example", &[LIVE]),
                grpc("live-b", "grpcs://b.example", &[LIVE]),
                rest("live", "https://rest.example"),
                rest("live", "https://rest2.example"),
            ],
        ));
        assert_eq!(
            published(&services),
            [
                (GRPC, LIVE, "grpcs://a.example", TransportSecurity::Required),
                (
                    HTTP,
                    "live",
                    "https://rest.example",
                    TransportSecurity::Required
                ),
            ]
        );
    }

    #[test]
    fn grpc_transport_security_follows_the_dial_rule() {
        for (url, expected) in [
            ("grpcs://h:1", Some(TransportSecurity::Required)),
            ("HTTPS://h", Some(TransportSecurity::Required)),
            ("https://h/", Some(TransportSecurity::Required)),
            ("grpc://h:1", Some(TransportSecurity::Plaintext)),
            ("http://h", Some(TransportSecurity::Plaintext)),
            ("h:1", Some(TransportSecurity::Default)),
            ("", None),
            ("ftp://h", None),
            ("https://", None),
            ("grpcs://:443", None),
            (":443", None),
            ("grpcs://h:bad", None),
            ("grpcs://bad host:1", None),
            ("h:1/path", None),
            ("grpcs://h:1?q", None),
        ] {
            assert_eq!(grpc_transport_security(url), expected, "{url}");
        }
    }

    /// A bare `host[:port]` is `Plaintext` exactly when the plugin dials it in
    /// cleartext, so a host following `tls` connects as the plugin does.
    #[test]
    fn a_bare_grpc_authority_publishes_the_tls_the_plugin_dials() {
        for url in [
            "10.0.0.5:50051",
            "192.168.1.2:443",
            "live.local:50051",
            "localhost:50051",
            "127.0.0.1:9",
            "[::1]:50051",
            "live.example:443",
            "8.8.8.8:8080",
        ] {
            let dials_plaintext = normalize_grpc_uri(url).starts_with("http://");
            let tls = grpc_transport_security(url).unwrap_or_else(|| panic!("{url} is dialable"));
            assert_eq!(
                tls == TransportSecurity::Plaintext,
                dials_plaintext,
                "{url}: published {tls:?}"
            );
            if !dials_plaintext {
                assert_eq!(tls, TransportSecurity::Default, "{url}");
            }
        }
        assert_eq!(
            grpc_transport_security("10.0.0.5:50051"),
            Some(TransportSecurity::Plaintext)
        );
        assert_eq!(
            grpc_transport_security("live.example:443"),
            Some(TransportSecurity::Default)
        );
    }

    #[test]
    fn http_transport_security_accepts_only_http_urls() {
        for (url, expected) in [
            ("https://h/api", Some(TransportSecurity::Required)),
            ("HTTP://h:8080", Some(TransportSecurity::Plaintext)),
            ("grpcs://h:443", None),
            ("grpc://h", None),
            ("ws://h", None),
            ("h:443", None),
            ("https://:80", None),
            ("https://h:bad", None),
            ("https://u:p@h", None),
            ("", None),
        ] {
            assert_eq!(http_transport_security(url), expected, "{url}");
        }
    }
}
