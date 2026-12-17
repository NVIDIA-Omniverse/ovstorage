// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A DNS resolver that refuses a name resolving to a cloud instance-metadata
//! address, for the direct HTTP clients that fetch a URL some server chose:
//! the `http` plugin's connections and anonymous fallback, and the Hugging
//! Face `resolve` read.
//!
//! `instance_metadata::refuse_instance_metadata` judges a host as written,
//! which catches the literal addresses and the metadata names. This judges
//! what a name resolves to, before the connector dials it. It covers the
//! direct route only: a request sent through a proxy is resolved by the
//! proxy.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use crate::instance_metadata::is_instance_metadata_host_str;
use crate::{Error, ErrorCode};

/// How a [`MetadataRefusingResolver`] looks a name up: the system resolver in
/// production, a fixed table in tests.
type Lookup = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

/// The DNS resolver of a client that must not be steered at an instance's
/// own credentials.
///
/// The literal-host check judges the host as it was written, which catches
/// the literal addresses and the metadata names but not a name of someone
/// else's choosing that resolves to `169.254.169.254`. This resolver judges what the
/// name resolves to, before the connector dials it: if **any** resolved
/// address is an instance-metadata address the whole name is refused, rather
/// than filtered down to its other addresses, because a name that points into
/// that range on a caller's behalf has shown what it is for. An IP-literal
/// host never reaches a resolver; the literal-host check judges it.
///
/// One host can be exempted ([`Self::trusting`]): the host an operator
/// configured the connection for. That host is the operator's own choice,
/// not a server's, so it resolves as it would without this resolver. A
/// resolver is asked for a name and never sees the scheme or port, so the
/// exemption covers the name on every port: a client built on an exempting
/// resolver must send only to the origin the operator configured.
#[derive(Clone)]
pub struct MetadataRefusingResolver {
    lookup: Lookup,
    /// The one host whose addresses are not judged, lower-cased.
    trusted_host: Option<String>,
}

impl MetadataRefusingResolver {
    /// Resolve through the system resolver, as reqwest's default does.
    pub fn system() -> Self {
        Self {
            lookup: Arc::new(|host| {
                Box::pin(async move {
                    tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map(Iterator::collect)
                })
            }),
            trusted_host: None,
        }
    }

    /// The same resolver, exempting `host` from the refusal. For the host of
    /// a configured root: an operator who names it has chosen where the
    /// connection goes, whatever it resolves to, and the refusal is for
    /// destinations a server chose. Every other name, a redirect target
    /// above all, is still judged.
    ///
    /// The exemption is by name alone. Send a request to any origin other
    /// than the configured one, the same host on another scheme or port
    /// included, on a client whose resolver has no exemption.
    #[must_use]
    pub fn trusting(mut self, host: &str) -> Self {
        self.trusted_host = Some(host.to_ascii_lowercase());
        self
    }

    /// Resolve every name through `table`, for tests that need a name to
    /// resolve somewhere the system resolver would not send it.
    #[doc(hidden)]
    pub fn from_table(table: Vec<(&'static str, SocketAddr)>) -> Self {
        Self {
            lookup: Arc::new(move |host| {
                let addresses: Vec<SocketAddr> = table
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(&host))
                    .map(|(_, address)| *address)
                    .collect();
                Box::pin(async move {
                    if addresses.is_empty() {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "name not in the test table",
                        ))
                    } else {
                        Ok(addresses)
                    }
                })
            }),
            trusted_host: None,
        }
    }
}

/// Whether any of `addresses` is a cloud instance-metadata address.
fn refuses(addresses: &[SocketAddr]) -> bool {
    addresses
        .iter()
        .any(|address| is_instance_metadata_host_str(&address.ip().to_string()))
}

/// The refusal for a name that resolves to an instance-metadata address.
fn name_refused(host: &str) -> Error {
    Error::new(
        ErrorCode::PermissionDenied,
        format!(
            "refusing to contact {host}: the name resolves to a cloud instance-metadata \
             endpoint, and ovstorage never fetches from one on a caller's behalf"
        ),
    )
}

impl ::reqwest::dns::Resolve for MetadataRefusingResolver {
    fn resolve(&self, name: ::reqwest::dns::Name) -> ::reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let lookup = self.lookup.clone();
        let trusted = self
            .trusted_host
            .as_deref()
            .is_some_and(|trusted| trusted.eq_ignore_ascii_case(&host));
        Box::pin(async move {
            let addresses = lookup(host.clone()).await?;
            if !trusted && refuses(&addresses) {
                return Err(Box::new(MetadataNameRefused { host }) as _);
            }
            Ok(Box::new(addresses.into_iter()) as ::reqwest::dns::Addrs)
        })
    }
}

/// The resolver's refusal, carried through reqwest's error chain so
/// [`metadata_refusal`] can recognize it.
#[derive(Debug)]
struct MetadataNameRefused {
    host: String,
}

impl std::fmt::Display for MetadataNameRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} resolves to a cloud instance-metadata endpoint",
            self.host
        )
    }
}

impl std::error::Error for MetadataNameRefused {}

/// The typed refusal for a request whose host a [`MetadataRefusingResolver`]
/// refused, or `None` when `error` is anything else.
///
/// `PermissionDenied`, as for a literal metadata host: the refusal is final,
/// and a retry would resolve the same name to the same address again.
pub fn metadata_refusal(error: &::reqwest::Error) -> Option<Error> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(refused) = current.downcast_ref::<MetadataNameRefused>() {
            return Some(name_refused(&refused.host));
        }
        source = current.source();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::reqwest::dns::Resolve as _;
    use std::str::FromStr as _;

    fn table() -> MetadataRefusingResolver {
        MetadataRefusingResolver::from_table(vec![
            ("configured.test", "169.254.169.254:80".parse().unwrap()),
            ("elsewhere.test", "169.254.169.254:80".parse().unwrap()),
            ("public.test", "192.0.2.10:80".parse().unwrap()),
        ])
    }

    async fn resolves(resolver: &MetadataRefusingResolver, host: &str) -> bool {
        resolver
            .resolve(::reqwest::dns::Name::from_str(host).unwrap())
            .await
            .is_ok()
    }

    /// The host an operator configured resolves wherever it points. Any other
    /// name that resolves to an instance-metadata address is refused, the
    /// same address included.
    #[tokio::test]
    async fn only_the_trusted_host_may_resolve_to_an_instance_metadata_address() {
        let plain = table();
        assert!(!resolves(&plain, "configured.test").await);
        assert!(!resolves(&plain, "elsewhere.test").await);
        assert!(resolves(&plain, "public.test").await);

        let trusting = table().trusting("Configured.TEST");
        assert!(resolves(&trusting, "configured.test").await);
        assert!(resolves(&trusting, "CONFIGURED.test").await);
        assert!(!resolves(&trusting, "elsewhere.test").await);
        assert!(resolves(&trusting, "public.test").await);
    }
}
