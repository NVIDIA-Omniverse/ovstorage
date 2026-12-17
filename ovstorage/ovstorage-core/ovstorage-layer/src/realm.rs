// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Credential realm names.
//!
//! A realm names the authority a connection signs in to, so a caller can ask
//! for "the token for this realm" without knowing which connection serves it.
//! The grammar is `<kind>:<body>/`:
//!
//! - `discovery:<root>/` — an Omniverse Storage Service (or broker) reached
//!   through discovery at the absolute `http`/`https` URL `<root>`;
//! - `nucleus:<server>/` — a Nucleus server, `<server>` being `host[:port]`;
//! - `oidc:<issuer>/` — an OpenID Connect issuer at the absolute
//!   `http`/`https` URL `<issuer>`.
//!
//! [`normalize_realm`] is the one spelling every producer and consumer
//! compares: the kind and host are lower-cased, a default port, user info,
//! query, and fragment are dropped, and the path always ends in `/`. The C
//! runtime implements the same rules.

use url::Url;

use crate::{Error, ErrorCode, Result};

/// Realm kind for a service reached through discovery.
pub const REALM_KIND_DISCOVERY: &str = "discovery";
/// Realm kind for a Nucleus server.
pub const REALM_KIND_NUCLEUS: &str = "nucleus";
/// Realm kind for an OpenID Connect issuer.
pub const REALM_KIND_OIDC: &str = "oidc";

/// A realm can carry URL user info, so the error names only the realm's
/// kind, never its body.
fn invalid(realm: &str, why: &str) -> Error {
    let kind = realm.split_once(':').map(|(kind, _)| kind).filter(|kind| {
        [REALM_KIND_DISCOVERY, REALM_KIND_NUCLEUS, REALM_KIND_OIDC]
            .iter()
            .any(|known| kind.eq_ignore_ascii_case(known))
    });
    let message = match kind {
        Some(kind) => format!(
            "invalid `{}:` credential realm: {why}",
            kind.to_ascii_lowercase()
        ),
        None => format!("invalid credential realm: {why}"),
    };
    Error::new(ErrorCode::InvalidArgument, message)
}

/// Normalize a realm string to its canonical spelling.
///
/// # Errors
///
/// [`ErrorCode::InvalidArgument`] when the kind is not `discovery`,
/// `nucleus`, or `oidc`, the body is empty, a URL body is not an absolute
/// `http`/`https` URL with a host, or a Nucleus body is not `host[:port]`.
pub fn normalize_realm(realm: &str) -> Result<String> {
    let Some((kind, body)) = realm.split_once(':') else {
        return Err(invalid(realm, "expected `<kind>:<body>`"));
    };
    let kind = kind.to_ascii_lowercase();
    if body.is_empty() {
        return Err(invalid(realm, "empty body"));
    }
    match kind.as_str() {
        REALM_KIND_DISCOVERY | REALM_KIND_OIDC => {
            let url = Url::parse(body).map_err(|_| invalid(realm, "body is not a URL"))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(invalid(realm, "URL scheme must be http or https"));
            }
            let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
                return Err(invalid(realm, "URL has no host"));
            };
            let mut out = format!("{kind}:{}://{}", url.scheme(), host.to_ascii_lowercase());
            if let Some(port) = url.port() {
                out.push(':');
                out.push_str(&port.to_string());
            }
            let path = url.path();
            out.push_str(if path.is_empty() { "/" } else { path });
            if !out.ends_with('/') {
                out.push('/');
            }
            Ok(out)
        }
        REALM_KIND_NUCLEUS => {
            let authority = match body.split_once("://") {
                Some((_, rest)) => rest.split('/').next().unwrap_or_default(),
                None => body.strip_suffix('/').unwrap_or(body),
            };
            if authority.is_empty()
                || authority
                    .chars()
                    .any(|c| matches!(c, '/' | '?' | '#' | '@') || c.is_whitespace())
            {
                return Err(invalid(realm, "Nucleus realm body must be `host[:port]`"));
            }
            // The host takes the same IDNA and IPv6 canonicalization a URL
            // host does; a port stays as spelled, since Nucleus has no default.
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty()
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && (!host.contains(':') || host.ends_with(']')) =>
                {
                    (host, Some(port))
                }
                _ => (authority, None),
            };
            let host = url::Host::parse(host)
                .map_err(|_| invalid(realm, "Nucleus realm host is not a valid host"))?;
            let port = port
                .map(|port| {
                    port.parse::<u16>()
                        .map_err(|_| invalid(realm, "Nucleus realm port is out of range"))
                })
                .transpose()?;
            Ok(match port {
                Some(port) => format!("{REALM_KIND_NUCLEUS}:{host}:{port}/"),
                None => format!("{REALM_KIND_NUCLEUS}:{host}/"),
            })
        }
        _ => Err(invalid(
            realm,
            "kind must be `discovery`, `nucleus`, or `oidc`",
        )),
    }
}

/// The realm of a service reached through discovery at `root`.
///
/// # Errors
///
/// See [`normalize_realm`].
pub fn discovery_realm(root: &Url) -> Result<String> {
    normalize_realm(&format!("{REALM_KIND_DISCOVERY}:{root}"))
}

/// The realm of the Nucleus server `server` (`host[:port]`).
///
/// # Errors
///
/// See [`normalize_realm`].
pub fn nucleus_realm(server: &str) -> Result<String> {
    normalize_realm(&format!("{REALM_KIND_NUCLEUS}:{server}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_each_kind() {
        let cases = [
            (
                "discovery:https://Storage.Example.com",
                "discovery:https://storage.example.com/",
            ),
            (
                "DISCOVERY:https://storage.example.com:443/api?x=1#f",
                "discovery:https://storage.example.com/api/",
            ),
            (
                "discovery:http://u:p@localhost:8080/root/",
                "discovery:http://localhost:8080/root/",
            ),
            (
                "oidc:https://login.example.com/realms/ov",
                "oidc:https://login.example.com/realms/ov/",
            ),
            // Dot segments, IPv6 compression and IDNA follow `Url::parse`;
            // the C runtime pins the same cases.
            (
                "oidc:https://issuer.example/a/../tenant",
                "oidc:https://issuer.example/tenant/",
            ),
            (
                "discovery:https://[0:0:0:0:0:0:0:1]",
                "discovery:https://[::1]/",
            ),
            (
                "discovery:https://bücher.example",
                "discovery:https://xn--bcher-kva.example/",
            ),
            ("nucleus:Server.Example.com", "nucleus:server.example.com/"),
            (
                "nucleus:bücher.example:3009",
                "nucleus:xn--bcher-kva.example:3009/",
            ),
            ("nucleus:[0:0:0:0:0:0:0:1]", "nucleus:[::1]/"),
            ("nucleus:server:3009/", "nucleus:server:3009/"),
            (
                "nucleus:omniverse://Server.example.com/Projects",
                "nucleus:server.example.com/",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_realm(input).unwrap(), expected, "{input}");
            assert_eq!(normalize_realm(expected).unwrap(), expected, "{expected}");
        }
    }

    #[test]
    fn rejects_malformed_realms() {
        for input in [
            "",
            "discovery",
            "discovery:",
            "s3:bucket",
            "discovery:ftp://host/",
            "discovery:not a url",
            "nucleus:",
            "nucleus:host/path",
            "nucleus:user@host",
        ] {
            let error = normalize_realm(input).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{input}");
        }
    }

    #[test]
    fn errors_never_carry_the_realm_body() {
        for input in [
            "discovery:https://alice:secret@example.com:bad/",
            "secret-kind:alice:secret",
            "nucleus:alice:secret@host",
        ] {
            let error = normalize_realm(input).unwrap_err();
            assert!(!error.to_string().contains("secret"), "{error}");
        }
    }

    #[test]
    fn helpers_build_normalized_realms() {
        let root = Url::parse("https://Storage.example.com").unwrap();
        assert_eq!(
            discovery_realm(&root).unwrap(),
            "discovery:https://storage.example.com/"
        );
        assert_eq!(nucleus_realm("Host:3009").unwrap(), "nucleus:host:3009/");
    }
}
