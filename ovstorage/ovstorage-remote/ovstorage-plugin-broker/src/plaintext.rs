// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The connection's cleartext policy.
//!
//! Every URL this plugin contacts either carries a credential or chooses where
//! one goes, and each site asks this module before it dials. There are two
//! questions, and a site must pick one, because they exempt different hosts
//! from the `allow_plaintext_credentials` opt-in:
//!
//! - [`PlaintextPolicy::permits_credentials`] — for anything that carries a
//!   credential or names where one is sent: the auth-config URL, the OpenID
//!   document and every endpoint it names, the token endpoint, and a broker
//!   channel that carries a bearer. Only **loopback** is exempt, the same
//!   reading the Omniverse Storage Service plugin gives the key: a secret seen
//!   on a private network can still be replayed anywhere its audience is
//!   accepted.
//! - [`PlaintextPolicy::permits_discovery`] — for the credential-free services
//!   document fetch, and the broker address it yields before any bearer rides
//!   on it. Every **local** host is exempt (loopback, private and link-local
//!   addresses, `localhost`, `.local`): the set the bare-host scheme inference
//!   and the `grpc://` TLS selection use, since the document itself discloses
//!   nothing.
//!
//! Every redirect hop is judged by the credential rule, whatever the request
//! is for ([`redirect_allowed`]): the operator names the configured origin,
//! but whoever answered names a redirect target. And a document fetched under
//! the discovery rule alone chooses no bearer recipient: the broker endpoint
//! it names gets a bearer only if its origin also passes the credential rule
//! (`AuthorizationInterceptor::for_channel`).

use std::collections::HashMap;
use std::net::IpAddr;

use ovstorage_plugin::{ConfigValue, Error, ErrorCode, Result};

/// Connection config key that permits plaintext beyond the hosts each question
/// exempts. Same name and the same reading as the Omniverse Storage Service
/// plugin's key.
pub const ALLOW_PLAINTEXT_CREDENTIALS_KEY: &str = "allow_plaintext_credentials";

/// Which question an endpoint answers to. Every HTTP client and every check
/// names one, so a new endpoint cannot be added without choosing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carries {
    /// The endpoint carries a credential or chooses where one is sent.
    Credentials,
    /// The credential-free discovery document.
    Discovery,
}

/// Whether a connection may use a plaintext scheme beyond the exempt hosts.
///
/// The default refuses. It is `Copy` so a staging or per-request copy of the
/// connection state carries it without sharing anything else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlaintextPolicy {
    opted_in: bool,
}

impl PlaintextPolicy {
    /// The policy that permits plaintext to any host.
    pub const fn allowing_plaintext_credentials() -> Self {
        Self { opted_in: true }
    }

    /// Read the opt-in from a connection config.
    ///
    /// **Absent means no.** Anything that is not literally `true` reads as no:
    /// a value of the wrong type is not a permission granted in a spelling this
    /// function failed to recognise, and reading it as one would turn a config
    /// typo into a credential disclosure.
    pub fn from_config(config: &HashMap<String, ConfigValue>) -> Self {
        Self {
            opted_in: matches!(
                config.get(ALLOW_PLAINTEXT_CREDENTIALS_KEY),
                Some(ConfigValue::Bool(true))
            ),
        }
    }

    /// Whether a credential may be sent to `url`, or `url` may choose where
    /// one is sent. Plaintext passes only for a loopback host or with the
    /// opt-in.
    pub fn permits_credentials(&self, url: &url::Url) -> bool {
        self.permits(url, Carries::Credentials)
    }

    /// Whether the credential-free discovery document may be fetched from
    /// `url`, or a broker address it yields accepted before any bearer rides
    /// on it. Plaintext passes for a local host or with the opt-in.
    pub fn permits_discovery(&self, url: &url::Url) -> bool {
        self.permits(url, Carries::Discovery)
    }

    /// [`Self::permits_credentials`] or [`Self::permits_discovery`], by `carries`.
    ///
    /// A URL with a TLS scheme, or a scheme that is not a network transport
    /// (`unix`, `npipe`), always passes; `grpc` passes because it selects TLS
    /// for any non-local host on its own.
    pub fn permits(&self, url: &url::Url, carries: Carries) -> bool {
        if !is_plaintext_scheme(url.scheme()) || self.opted_in {
            return true;
        }
        match judged_as(url, carries) {
            Carries::Credentials => is_loopback(url),
            // Loopback is named first so the discovery set always contains the
            // credential set, whatever spellings the shared classifier misses.
            Carries::Discovery => {
                is_loopback(url)
                    || url
                        .host_str()
                        .is_some_and(ovstorage::net::is_local_cleartext_host)
            }
        }
    }

    /// Refuse `url` unless [`Self::permits`] accepts it for `carries`. `what`
    /// names the endpoint in the error (`"broker discovery address"`,
    /// `"token endpoint"`).
    pub fn check(&self, url: &url::Url, carries: Carries, what: &str) -> Result<()> {
        if self.permits(url, carries) {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::InvalidArgument,
            refusal(url, judged_as(url, carries), what),
        ))
    }

    /// [`Self::check`] on a string, refusing one that is not a URL.
    pub fn check_str(&self, url: &str, carries: Carries, what: &str) -> Result<url::Url> {
        let parsed = url::Url::parse(url).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("broker: {what} is not a URL: {error}"),
            )
        })?;
        self.check(&parsed, carries, what)?;
        Ok(parsed)
    }
}

/// The refusal message for `url`, naming the key that would permit it.
pub fn refusal(url: &url::Url, carries: Carries, what: &str) -> String {
    let (host_class, consequence) = match carries {
        Carries::Credentials => (
            "loopback",
            "a credential sent there, or chosen by what it returns, is readable and replayable \
             by anyone on the link",
        ),
        Carries::Discovery => (
            "local",
            "whoever can read or rewrite the link chooses where this connection's credentials go",
        ),
    };
    format!(
        "broker: refusing plaintext {what} '{}': {} is not a {host_class} host, so {consequence}. \
         Use https:// (or grpc+tls://), or set '{ALLOW_PLAINTEXT_CREDENTIALS_KEY}' on this \
         connection to state that the link is trusted end to end.",
        redacted(url),
        url.host_str().unwrap_or("the URL"),
    )
}

/// The question `url` actually answers. A URL carrying userinfo sends it as
/// `Authorization: Basic` on every request, so it carries a credential
/// whatever the endpoint is for.
fn judged_as(url: &url::Url, carries: Carries) -> Carries {
    if !url.username().is_empty() || url.password().is_some() {
        Carries::Credentials
    } else {
        carries
    }
}

/// Schemes this plugin dials without TLS.
fn is_plaintext_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "grpc+tcp")
}

/// Whether `url` addresses this machine: a loopback IP literal (an IPv4-mapped
/// one included) or the name `localhost` exactly, with an optional trailing
/// dot. Deliberately narrow — what else resolves to loopback is not something
/// this plugin can verify, so it asks rather than assumes.
fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback(),
            None => v6.is_loopback(),
        },
        Some(url::Host::Domain(name)) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.eq_ignore_ascii_case("localhost")
                || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        None => false,
    }
}

/// `url` with userinfo and query removed, for an error message.
fn redacted(url: &url::Url) -> String {
    let mut shown = url.clone();
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.set_query(None);
    shown.set_fragment(None);
    shown.to_string()
}

/// Whether an HTTP client may follow a redirect from `previous` to `next`.
///
/// A redirect keeps its scheme — an `https` chain stays on `https`, and an
/// `http` chain never upgrades into a chain the operator did not configure —
/// and every hop must pass the **credential** rule, whatever the request is
/// for. The broader discovery rule trusts a host because the operator named
/// it; a redirect target is named by whoever answered, and a services
/// document it serves chooses where the bearer goes.
pub fn redirect_allowed(policy: PlaintextPolicy, previous: &url::Url, next: &url::Url) -> bool {
    previous.scheme() == next.scheme() && policy.permits_credentials(next)
}

/// The redirect policy every HTTP client of this plugin uses: at most five
/// hops, each judged by [`redirect_allowed`].
pub fn redirect_policy(policy: PlaintextPolicy) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("broker: HTTP redirect chain exceeded 5 hops");
        }
        let allowed = attempt
            .previous()
            .last()
            .is_some_and(|previous| redirect_allowed(policy, previous, attempt.url()));
        if allowed {
            attempt.follow()
        } else {
            let next = redacted(attempt.url());
            attempt.error(format!(
                "broker: refused redirect to '{next}': a redirect keeps its scheme and reaches \
                 a plaintext host only if it is loopback or the connection sets \
                 '{ALLOW_PLAINTEXT_CREDENTIALS_KEY}'",
            ))
        }
    })
}

/// An HTTP/1 client whose redirects follow [`redirect_policy`]. Every HTTP
/// request this plugin makes, the interactive OAuth flows included, goes
/// through one of these.
pub fn http_client(policy: PlaintextPolicy) -> Result<reqwest::Client> {
    ovstorage_http::client_builder()
        .http1_only()
        .redirect(redirect_policy(policy))
        .build()
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("broker: failed to construct HTTP client: {error}"),
            )
        })
}

/// `error` with its sources, so a refused redirect reports why rather than
/// only that following it failed.
pub fn error_chain(error: &reqwest::Error) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    const REFUSE: PlaintextPolicy = PlaintextPolicy { opted_in: false };
    const ALLOW: PlaintextPolicy = PlaintextPolicy::allowing_plaintext_credentials();
    const BOTH: [Carries; 2] = [Carries::Credentials, Carries::Discovery];

    #[test]
    fn plaintext_to_a_non_local_host_needs_the_opt_in_on_both_paths() {
        for url in [
            "http://broker.example.com",
            "http://8.8.8.8:8080/api",
            "grpc+tcp://broker.example.com:50051",
        ] {
            let url = parse(url);
            for carries in BOTH {
                let err = REFUSE.check(&url, carries, "test endpoint").unwrap_err();
                assert_eq!(err.code(), ErrorCode::InvalidArgument);
                assert!(
                    err.message().contains(ALLOW_PLAINTEXT_CREDENTIALS_KEY),
                    "{}",
                    err.message()
                );
                assert!(ALLOW.check(&url, carries, "test endpoint").is_ok());
            }
        }
    }

    /// A private or `.local` host is exempt for the credential-free discovery
    /// fetch only; a credential path needs the opt-in for it.
    #[test]
    fn a_private_host_is_exempt_for_discovery_but_not_for_credentials() {
        for url in [
            "http://10.0.0.5",
            "http://192.168.1.10:8080",
            "http://[fc00::1]:8080",
            "http://broker.local",
            "grpc+tcp://10.0.0.5:50051",
        ] {
            let url = parse(url);
            assert!(REFUSE.permits_discovery(&url), "{url}");
            assert!(!REFUSE.permits_credentials(&url), "{url}");
            assert!(ALLOW.permits_credentials(&url), "{url}");
        }
        // A name that merely resolves to loopback is not loopback.
        assert!(!REFUSE.permits_credentials(&parse("http://localhost.localdomain")));
    }

    #[test]
    fn loopback_and_tls_schemes_need_no_opt_in_on_either_path() {
        for url in [
            "http://localhost:8787",
            "http://LOCALHOST.:8787",
            "http://127.0.0.1:8787",
            "http://127.1.2.3",
            "http://[::1]:8787",
            "http://[::ffff:127.0.0.1]:8787",
            "grpc+tcp://127.0.0.1:50051",
            "grpc+tcp://[::1]:50051",
            "grpc+tcp://localhost:50051",
            "https://broker.example.com",
            "grpc+tls://broker.example.com:443",
            "grpc://broker.example.com:443",
            "unix:/run/broker.sock",
        ] {
            for carries in BOTH {
                assert!(REFUSE.permits(&parse(url), carries), "{url} {carries:?}");
            }
        }
    }

    #[test]
    fn only_a_literal_true_opts_in() {
        let with = |value: Option<ConfigValue>| {
            let mut config = HashMap::new();
            if let Some(value) = value {
                config.insert(ALLOW_PLAINTEXT_CREDENTIALS_KEY.to_string(), value);
            }
            PlaintextPolicy::from_config(&config)
        };
        assert_eq!(with(Some(ConfigValue::Bool(true))), ALLOW);
        for value in [
            None,
            Some(ConfigValue::Bool(false)),
            Some(ConfigValue::String("true".into())),
        ] {
            assert_eq!(with(value), REFUSE);
        }
    }

    #[test]
    fn the_refusal_names_no_userinfo_or_query() {
        let url = parse("http://user:pw@broker.example.com/x?token=abc");
        for carries in BOTH {
            let error = REFUSE.check(&url, carries, "test endpoint").unwrap_err();
            let message = error.message();
            assert!(!message.contains("pw"), "{message}");
            assert!(!message.contains("abc"), "{message}");
        }
    }

    /// Every redirect hop is judged by the credential rule: a loopback origin
    /// may not hand a request to a private plaintext host without the opt-in,
    /// whatever the request is for.
    #[test]
    fn redirects_keep_their_scheme_and_pass_the_credential_rule() {
        let https = parse("https://broker.example.com");
        let loopback_http = parse("http://localhost:8787");
        assert!(redirect_allowed(
            REFUSE,
            &https,
            &parse("https://canonical.example.com")
        ));
        assert!(!redirect_allowed(REFUSE, &https, &loopback_http));
        assert!(!redirect_allowed(ALLOW, &https, &loopback_http));
        assert!(!redirect_allowed(REFUSE, &loopback_http, &https));
        assert!(redirect_allowed(
            REFUSE,
            &loopback_http,
            &parse("http://127.0.0.1:9090")
        ));
        for target in [
            "http://broker.example.com",
            "http://10.0.0.5:9090",
            "http://broker.local:9090",
        ] {
            assert!(
                !redirect_allowed(REFUSE, &loopback_http, &parse(target)),
                "{target}"
            );
            assert!(
                redirect_allowed(ALLOW, &loopback_http, &parse(target)),
                "{target}"
            );
        }
    }

    /// A URL carrying userinfo sends it as Basic auth, so it is judged by the
    /// credential rule even on the discovery path.
    #[test]
    fn a_url_with_userinfo_is_a_credential_path_everywhere() {
        for url in [
            "http://alice:secret@10.0.0.5:8080",
            "http://alice@broker.local:8080",
            "grpc+tcp://alice:secret@192.168.1.10:50051",
        ] {
            let url = parse(url);
            assert!(!REFUSE.permits_discovery(&url), "{url}");
            let error = REFUSE
                .check(&url, Carries::Discovery, "broker address")
                .unwrap_err();
            assert!(error.message().contains("loopback"), "{error}");
            assert!(!error.message().contains("secret"), "{error}");
            assert!(ALLOW.permits_discovery(&url), "{url}");
        }
        assert!(REFUSE.permits_discovery(&parse("http://alice:secret@127.0.0.1:8080")));
    }
}
