// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The plugin's network endpoints: the SOWS and ConnLib websockets and the LFT
//! HTTP client.
//!
//! The workspace `clippy.toml` disallows the underlying constructors, so these
//! functions are the plugin's only dial sites.
//!
//! In the crate's unit-test build these dial sites are hermetic. A dial to
//! anything other than a loopback IP literal, and any LFT host-name lookup,
//! aborts the test binary with the target and a backtrace, and the LFT client
//! ignores the proxy environment variables. Clients other crates build, such
//! as `ovstorage-plugin-http`'s redirect follower, are outside this guard. Unit tests reach a server only through a
//! loopback fixture; a code path that would contact the configured Nucleus
//! server is driven through a test seam (`handshake_override`,
//! `refresh_override`, `warm_continue_override`, `session_refresh_override`)
//! instead, so a missing seam fails on every machine rather than as an
//! environment-dependent lookup failure.

use nucleus_client::LftClient;
use nucleus_transport::{ConnLibTransport, SowsTransport};

/// Open a SOWS websocket (discovery, `Tokens`, `Credentials`).
#[expect(
    clippy::disallowed_methods,
    reason = "the plugin's single SOWS dial site"
)]
pub(crate) async fn connect_sows(url: &str) -> anyhow::Result<SowsTransport> {
    #[cfg(test)]
    hermetic::require_loopback("SOWS connect to", url);
    SowsTransport::connect(url).await
}

/// Open the ConnLib websocket to the `Connection` interface.
#[expect(
    clippy::disallowed_methods,
    reason = "the plugin's single ConnLib dial site"
)]
pub(crate) async fn connect_connlib(url: &str) -> anyhow::Result<ConnLibTransport> {
    #[cfg(test)]
    hermetic::require_loopback("ConnLib connect to", url);
    ConnLibTransport::connect(url).await
}

/// Build an LFT client; the arguments are those of [`LftClient::new`].
#[expect(clippy::too_many_arguments, reason = "mirrors LftClient::new")]
#[expect(
    clippy::disallowed_methods,
    reason = "the plugin's single LFT construction site"
)]
pub(crate) fn lft_client(
    lft_address: String,
    threshold: u64,
    connection_id: String,
    connection_id_signature: Option<String>,
    connlib_token: Option<String>,
    access_token: Option<String>,
    username: Option<String>,
    multipart_chunk_size: u64,
) -> anyhow::Result<LftClient> {
    #[cfg(test)]
    {
        // A host name never reaches a resolver (the client's resolver aborts),
        // so only an IP-literal address needs checking here.
        if let Ok(url) = url::Url::parse(&lft_address)
            && matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)))
        {
            hermetic::require_loopback("LFT client for", &lft_address);
        }
        Ok(LftClient::with_client(
            lft_address,
            threshold,
            connection_id,
            connection_id_signature,
            connlib_token,
            access_token,
            username,
            multipart_chunk_size,
            hermetic::http_client()?,
        ))
    }
    #[cfg(not(test))]
    {
        LftClient::new(
            lft_address,
            threshold,
            connection_id,
            connection_id_signature,
            connlib_token,
            access_token,
            username,
            multipart_chunk_size,
        )
    }
}

#[cfg(test)]
mod hermetic {
    use std::io::Write as _;
    use std::sync::Arc;

    /// Abort unless `target` is a URL whose host is a loopback IP literal.
    /// A host name is refused even when it would resolve to loopback, because
    /// resolving it is itself an environment-dependent network operation.
    pub(super) fn require_loopback(what: &str, target: &str) {
        let loopback = url::Url::parse(target).is_ok_and(|url| match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(_)) | None => false,
        });
        if !loopback {
            refuse(what, target);
        }
    }

    /// An LFT HTTP client whose resolver refuses every host name and which
    /// ignores the proxy environment variables, so a request reaches only the
    /// address it names.
    pub(super) fn http_client() -> anyhow::Result<reqwest::Client> {
        Ok(reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(RefusingResolver))
            .build()?)
    }

    struct RefusingResolver;

    impl reqwest::dns::Resolve for RefusingResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            refuse("LFT host-name lookup of", name.as_str())
        }
    }

    /// Report the dial and abort the test binary.
    ///
    /// Aborting rather than panicking makes the failure unconditional: a dial
    /// can run on a spawned task, whose panic the test may never observe, or
    /// under an `extern "C"` host callback, where a panic aborts anyway. The
    /// report is written to the process's stderr handle because libtest's
    /// output capture, which `eprintln!` goes through, is lost on abort.
    fn refuse(what: &str, target: &str) -> ! {
        let backtrace = std::backtrace::Backtrace::force_capture();
        let _ = writeln!(
            std::io::stderr().lock(),
            "ovstorage-plugin-nucleus unit tests are hermetic: refused {what} {target}. \
             Drive this path through a test seam or a loopback fixture.\n{backtrace}"
        );
        std::process::abort()
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use ovstorage_plugin_test::scripted_http::{CannedHttpResponse, ScriptedHttpServer};

    /// Set in the child copy of the test binary to the origin it must reach.
    const CHILD_ORIGIN: &str = "OVSTORAGE_NUCLEUS_LFT_PROXY_CHILD_ORIGIN";
    const PROXY_ENV_KEYS: [&str; 6] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];

    /// With every proxy variable naming a loopback proxy fixture, the test LFT
    /// client still sends its request straight to the address it names. Proxy
    /// variables are process-wide, so the request runs in a child copy of this
    /// test binary.
    #[test]
    fn lft_client_ignores_the_proxy_environment() {
        if let Some(origin) = std::env::var_os(CHILD_ORIGIN) {
            let origin = origin.into_string().expect("origin is UTF-8");
            let client = super::lft_client(
                origin,
                0,
                "conn-id".into(),
                None,
                None,
                None,
                None,
                5 * 1024 * 1024,
            )
            .expect("test LFT client");
            let error = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(client.generate_upload("/Users/alice/big.bin"))
                .expect_err("the origin fixture refuses the mint");
            assert!(
                format!("{error:#}").contains("503"),
                "the origin, not the proxy, answered: {error:#}"
            );
            return;
        }

        let origin =
            ScriptedHttpServer::spawn(CannedHttpResponse::new("503 Service Unavailable", ""));
        let proxy = ScriptedHttpServer::spawn(CannedHttpResponse::new(
            "407 Proxy Authentication Required",
            "",
        ));
        let mut child = Command::new(std::env::current_exe().expect("current test binary"));
        child
            .args([
                "net::tests::lft_client_ignores_the_proxy_environment",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD_ORIGIN, origin.endpoint())
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for key in PROXY_ENV_KEYS {
            child.env(key, proxy.endpoint());
        }
        let output = child.output().expect("run the child test");
        assert!(
            output.status.success(),
            "proxy child failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(origin.hits(), 1, "the request reached the origin");
        assert_eq!(proxy.hits(), 0, "the request bypassed the proxy");
    }
}
