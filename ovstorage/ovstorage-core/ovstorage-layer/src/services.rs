// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Services associated with an address root.
//!
//! A root's [`RootInfo::services`] list is that root's services: a flat list
//! that consumers filter by `(transport, kind)`, comparing a gRPC `kind` with
//! [`same_grpc_service`]. A finer-grained association is a finer-grained
//! root, expressed through the existing alias and route machinery.
//!
//! Realms are stamped by the host, never by a provider: [`stamp_services`]
//! runs at the public boundary ([`Stack`](crate::Stack)) and sets the auth
//! fields of every entry from the connection that published the root.

use crate::{ConnectionId, RootInfo, UserMetadata};

/// The `auth_realm` of a service that takes no credential.
pub const NO_AUTH_REALM: &str = "none";

/// How a client secures the channel to a service endpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default, Hash)]
pub enum TransportSecurity {
    /// TLS, except on a loopback endpoint.
    #[default]
    Default,
    /// TLS always.
    Required,
    /// No TLS.
    Plaintext,
}

/// Where a service entry comes from. Provenance only; it does not rank
/// entries.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default, Hash)]
pub enum ServiceSource {
    /// Found by the backend's own discovery (a services document).
    #[default]
    Discovered,
    /// Declared by the stack owner's configuration.
    Declared,
}

/// One service associated with a root.
///
/// Providers fill `kind`, `endpoint`, `transport`, `tls`, `source`,
/// `metadata` and optionally `requested_realm`. The host owns the `auth_*`
/// fields and `provider`: [`stamp_services`] sets them at the public
/// boundary, so a provider cannot attach another connection's realm to an
/// endpoint it names.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ServiceEntry {
    /// Transport-defined identifier. For `grpc`, the fully-qualified service
    /// name (`nvidia.omniverse.live.v1alpha.LiveService`).
    pub kind: String,
    /// URL or authority of the service.
    pub endpoint: String,
    /// `grpc`, `http`, `nucleus`, or another transport a consumer may ignore.
    pub transport: String,
    pub tls: TransportSecurity,
    pub source: ServiceSource,
    /// The realm the provider expects. The host drops an entry whose
    /// requested realm differs from the one it stamps.
    pub requested_realm: Option<String>,
    /// The sign-in the service accepts: a realm name, or [`NO_AUTH_REALM`].
    /// Stamped by the host; `None` only before stamping.
    pub auth_realm: Option<String>,
    /// The Layer instance owning the connection that serves `auth_realm`;
    /// `None` for [`NO_AUTH_REALM`].
    pub auth_owning_target: Option<String>,
    /// The connection that serves `auth_realm`, paired with
    /// `auth_owning_target`.
    pub auth_connection_id: Option<ConnectionId>,
    /// The Layer that answered, for diagnostics. Stamped by the host.
    pub provider: Option<String>,
    pub metadata: UserMetadata,
}

/// Whether two fully-qualified gRPC service names denote the same service,
/// ignoring the version. Names have the shape
/// `<package...>.<version>.<ServiceClass>` with the version always the
/// penultimate segment; matching drops that segment from each name by
/// position and compares the rest exactly. Any advertised version therefore
/// matches the compiled one, while every other segment stays significant —
/// including a version-shaped package segment such as `v2` — so services
/// that differ only by package (the storage vs. the discovery
/// `CapabilitiesService`) never match.
pub fn same_grpc_service(lhs: &str, rhs: &str) -> bool {
    fn without_version(name: &str) -> Vec<&str> {
        let mut segments: Vec<&str> = name.split('.').collect();
        if segments.len() >= 2 {
            segments.remove(segments.len() - 2);
        }
        segments
    }
    without_version(lhs) == without_version(rhs)
}

/// An entry [`stamp_services`] dropped because the provider requested a realm
/// other than its publishing connection's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DroppedService {
    pub kind: String,
    pub requested: String,
    pub stamped: String,
}

/// Stamp the host-owned fields of every entry of `info.services` from the
/// connection that published the root, dropping the entries whose
/// `requested_realm` differs and returning them.
///
/// - `publishing_realm` is the realm of the connection that published the
///   root (`info.owning_target`, `info.connection_id`); `None` when that
///   connection reports none, which stamps [`NO_AUTH_REALM`].
/// - Every entry takes that realm; the auth connection is the publishing
///   connection, or none for [`NO_AUTH_REALM`].
/// - `provider` is the root's owning target, else its layer kind; a
///   provider-set value is overwritten like the auth fields.
pub fn stamp_services(info: &mut RootInfo, publishing_realm: Option<&str>) -> Vec<DroppedService> {
    let stamped = publishing_realm.unwrap_or(NO_AUTH_REALM).to_owned();
    let provider = info
        .owning_target
        .clone()
        .unwrap_or_else(|| info.layer_kind.clone());
    let (owning_target, connection_id) = if stamped == NO_AUTH_REALM {
        (None, None)
    } else {
        (info.owning_target.clone(), info.connection_id.clone())
    };
    let mut dropped = Vec::new();
    info.services.retain_mut(|entry| {
        if let Some(requested) = &entry.requested_realm
            && *requested != stamped
        {
            dropped.push(DroppedService {
                kind: entry.kind.clone(),
                requested: requested.clone(),
                stamped: stamped.clone(),
            });
            return false;
        }
        entry.auth_realm = Some(stamped.clone());
        entry.auth_owning_target = owning_target.clone();
        entry.auth_connection_id = connection_id.clone();
        entry.provider = Some(provider.clone());
        true
    });
    dropped
}

/// [`stamp_services`], logging each dropped entry at WARN.
pub fn stamp_services_logged(info: &mut RootInfo, publishing_realm: Option<&str>) {
    for DroppedService {
        kind,
        requested,
        stamped,
    } in stamp_services(info, publishing_realm)
    {
        tracing::warn!(
            root = %crate::redact_url(&info.root),
            kind,
            requested,
            stamped,
            "dropped a service entry whose requested realm differs from its \
             publishing connection's"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AddressVisibility, Capabilities, RangeReadStrategy, RouteSource};

    fn root(owning_target: Option<&str>, services: Vec<ServiceEntry>) -> RootInfo {
        RootInfo {
            root: url::Url::parse("https://storage.example/").unwrap(),
            display_name: None,
            layer_kind: "services".into(),
            connection_id: Some(ConnectionId("c1".into())),
            owning_target: owning_target.map(str::to_owned),
            reads_in_place: false,
            case_insensitive: false,
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::ConnectionContributed {
                connection_id: ConnectionId("c1".into()),
            },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
            services,
            services_refreshed_at_unix_nanos: 7,
        }
    }

    fn entry(kind: &str, requested: Option<&str>) -> ServiceEntry {
        ServiceEntry {
            kind: kind.into(),
            endpoint: "grpcs://live.example:443".into(),
            transport: "grpc".into(),
            requested_realm: requested.map(str::to_owned),
            // A provider-supplied auth claim is overwritten by stamping.
            auth_realm: Some("forged".into()),
            auth_owning_target: Some("forged".into()),
            auth_connection_id: Some(ConnectionId("forged".into())),
            provider: Some("forged".into()),
            ..ServiceEntry::default()
        }
    }

    const REALM: &str = "discovery:https://storage.example/";

    #[test]
    fn matching_requested_realm_is_stamped_from_the_publishing_connection() {
        let mut info = root(Some("svc"), vec![entry("a.v1.Live", Some(REALM))]);
        assert!(stamp_services(&mut info, Some(REALM)).is_empty());
        let stamped = &info.services[0];
        assert_eq!(stamped.auth_realm.as_deref(), Some(REALM));
        assert_eq!(stamped.auth_owning_target.as_deref(), Some("svc"));
        assert_eq!(stamped.auth_connection_id, Some(ConnectionId("c1".into())));
        assert_eq!(stamped.provider.as_deref(), Some("svc"));
    }

    #[test]
    fn differing_requested_realm_is_dropped() {
        let mut info = root(
            Some("svc"),
            vec![
                entry("a.v1.Live", Some("oidc:https://idp.example/")),
                entry("a.v1.Other", None),
            ],
        );
        let dropped = stamp_services(&mut info, Some(REALM));
        assert_eq!(
            dropped,
            vec![DroppedService {
                kind: "a.v1.Live".into(),
                requested: "oidc:https://idp.example/".into(),
                stamped: REALM.into(),
            }]
        );
        assert_eq!(info.services.len(), 1);
        assert_eq!(info.services[0].kind, "a.v1.Other");
    }

    #[test]
    fn absent_requested_realm_takes_the_publishing_realm() {
        let mut info = root(Some("svc"), vec![entry("a.v1.Live", None)]);
        assert!(stamp_services(&mut info, Some(REALM)).is_empty());
        assert_eq!(info.services[0].auth_realm.as_deref(), Some(REALM));
    }

    #[test]
    fn a_connection_without_a_realm_stamps_none_and_no_connection() {
        let mut info = root(None, vec![entry("a.v1.Live", None)]);
        assert!(stamp_services(&mut info, None).is_empty());
        let stamped = &info.services[0];
        assert_eq!(stamped.auth_realm.as_deref(), Some(NO_AUTH_REALM));
        assert_eq!(stamped.auth_owning_target, None);
        assert_eq!(stamped.auth_connection_id, None);
        assert_eq!(stamped.provider.as_deref(), Some("services"));

        let mut info = root(None, vec![entry("a.v1.Live", Some(REALM))]);
        assert_eq!(stamp_services(&mut info, None).len(), 1);
        assert!(info.services.is_empty());
    }

    #[test]
    fn grpc_kinds_match_across_versions_only() {
        assert!(same_grpc_service(
            "nvidia.omniverse.live.v1alpha.LiveService",
            "nvidia.omniverse.live.v1.LiveService"
        ));
        assert!(!same_grpc_service(
            "nvidia.omniverse.live.v1.LiveService",
            "nvidia.omniverse.other.v1.LiveService"
        ));
    }
}
