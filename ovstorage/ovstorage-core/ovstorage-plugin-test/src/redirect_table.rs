// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The redirect table: the chains every in-tree path that follows an HTTP
//! `3xx` is run against, the loopback origins that script them, and the
//! check of what each origin was sent.
//!
//! The rule under test is one sentence. Every hop is followed, and a request
//! carries what its sender added to authorize it only when it goes to the
//! origin the chain started on; any other origin (another scheme, host or
//! port) receives the credential-free headers on [`CROSS_ORIGIN_HEADERS`]
//! and the URL its `Location` named, nothing more.
//!
//! A path is run by a driver in its own crate. For each [`RedirectCase`] the
//! driver starts a [`RedirectRun`], points the path at [`RedirectRun::home`],
//! performs one read, and hands [`RedirectRun::assert_followed`] what the
//! path was configured to send ([`Carried`]). The table and the check are
//! shared, so every path answers to the same expectations.
//!
//! Half the origins serve TLS with the fixture certificate. A driver trusts
//! it the way the TLS trust tests do: [`crate::SSL_ENV_LOCK`], then
//! [`crate::SslCertFileGuard`] over [`crate::certificate_pem_file`], held
//! while its clients are built. That is process environment, so a driver
//! lives in an integration-test binary of its own.

use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::HANG_GUARD;
use crate::PollingListener;
use crate::forward_proxy::test_server_config;
use crate::scripted_http::{
    CannedHttpResponse, read_http_request_from, request_has_header, request_header_names,
    request_target,
};

/// The request headers a hop to another origin may carry, lower-cased. The
/// production list is `ovstorage_plugin::redirect_chain::CROSS_ORIGIN_HEADERS`;
/// this copy is the expectation it is held to.
pub const CROSS_ORIGIN_HEADERS: [&str; 7] = [
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "accept",
    "accept-encoding",
    "user-agent",
];

/// Path segment that marks every hop after the first. The first request is
/// whatever the path under test sends to its own origin.
const HOP_SEGMENT: &str = "/__redirect_hop/";

/// One loopback origin of a chain. Any two sites differ in scheme or port,
/// so any two are different origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Site {
    /// A cleartext `http://127.0.0.1:<port>` origin.
    HttpA,
    /// A second cleartext origin, on another port.
    HttpB,
    /// An `https://127.0.0.1:<port>` origin.
    HttpsA,
    /// A second `https` origin, on another port.
    HttpsB,
}

impl Site {
    fn is_tls(self) -> bool {
        matches!(self, Self::HttpsA | Self::HttpsB)
    }
}

/// One chain: the origin each request goes to, in order. The first entry is
/// the origin the path under test is configured for and sends its own
/// request to; each later entry is reached by a redirect from the one
/// before, and the last one answers.
#[derive(Debug)]
pub struct RedirectCase {
    /// What the chain exercises.
    pub name: &'static str,
    /// The origin of every request, first to last.
    pub chain: &'static [Site],
}

impl RedirectCase {
    /// Whether the origin the chain starts on serves TLS.
    pub fn home_is_tls(&self) -> bool {
        self.chain[0].is_tls()
    }
}

/// The table. Every hop of every chain is to be followed, including the ones
/// to cleartext.
pub const REDIRECT_CASES: &[RedirectCase] = &[
    RedirectCase {
        name: "same origin",
        chain: &[Site::HttpA, Site::HttpA],
    },
    RedirectCase {
        name: "same origin over https",
        chain: &[Site::HttpsA, Site::HttpsA],
    },
    RedirectCase {
        name: "port change",
        chain: &[Site::HttpA, Site::HttpB],
    },
    RedirectCase {
        name: "https to https on another origin",
        chain: &[Site::HttpsA, Site::HttpsB],
    },
    RedirectCase {
        name: "https to cleartext http",
        chain: &[Site::HttpsA, Site::HttpA],
    },
    RedirectCase {
        name: "http to https",
        chain: &[Site::HttpA, Site::HttpsA],
    },
    RedirectCase {
        name: "leaves the origin and returns",
        chain: &[Site::HttpA, Site::HttpB, Site::HttpA],
    },
    RedirectCase {
        name: "leaves https for cleartext and returns",
        chain: &[Site::HttpsA, Site::HttpA, Site::HttpsA],
    },
    RedirectCase {
        name: "stays away after leaving",
        chain: &[Site::HttpA, Site::HttpB, Site::HttpB],
    },
    RedirectCase {
        name: "stays on the origin, then leaves over https",
        chain: &[Site::HttpsA, Site::HttpsA, Site::HttpsB, Site::HttpB],
    },
];

/// What the path under test was configured to send.
#[derive(Clone, Copy, Debug, Default)]
pub struct Carried<'a> {
    /// Headers the path attaches for its own origin: a credential, a cookie,
    /// a header under a name only that origin knows. Each is `(name, value)`;
    /// a `None` value matches by name, for a signature computed per request.
    /// Every request to the origin the chain started on must carry them, and
    /// no request to another origin may carry the name at all.
    pub credentials: &'a [(&'a str, Option<&'a str>)],
    /// A query string the path appends for its own origin. Every request to
    /// that origin must end with it, and no other origin may receive it.
    pub query: Option<&'a str>,
    /// Headers from [`CROSS_ORIGIN_HEADERS`] the path sends, as
    /// `(name, value)`. Every request of the chain must carry them.
    pub everywhere: &'a [(&'a str, &'a str)],
}

/// The origins of one case, started and scripted. Dropping the run stops
/// every origin: its listener is closed and its accept thread joined, so a
/// table of many runs holds only the current one's sockets and threads.
pub struct RedirectRun {
    case: &'static RedirectCase,
    origins: HashMap<Site, Origin>,
    /// The path every hop after the first is redirected under.
    hop_prefix: String,
    /// What the origin the chain starts on answers instead of starting the
    /// chain, while bring-up lasts ([`Self::start_after_setup`]).
    setup: Arc<Mutex<Option<CannedHttpResponse>>>,
}

struct Origin {
    endpoint: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    accepting: Option<thread::JoinHandle<()>>,
}

impl Drop for RedirectRun {
    fn drop(&mut self) {
        for origin in self.origins.values() {
            origin.stop.store(true, Ordering::SeqCst);
        }
        for origin in self.origins.values_mut() {
            if let Some(accepting) = origin.accepting.take() {
                // The accept loop owns the listener and ends within one poll
                // of the stop flag; a panic in it is the fixture's own.
                let _ = accepting.join();
            }
        }
    }
}

impl RedirectRun {
    /// Start the origins `case` names. Each redirects to the next, and the
    /// last answers `answer`. A request this chain does not expect is
    /// answered `404`.
    pub fn start(case: &'static RedirectCase, answer: CannedHttpResponse) -> Self {
        Self::start_under(case, answer, "")
    }

    /// [`Self::start`], with every hop after the first redirected under
    /// `base`, a path such as `/container`. For a path under test whose
    /// credential is scoped to part of its origin, so that a hop on that
    /// origin stays inside what the credential covers.
    pub fn start_under(
        case: &'static RedirectCase,
        answer: CannedHttpResponse,
        base: &str,
    ) -> Self {
        Self::start_inner(case, answer, base, None)
    }

    /// [`Self::start`], with the chain held back until [`Self::begin`]:
    /// until then the origin the chain starts on answers `setup` to every
    /// request that would have started the chain. For a path under test
    /// whose bring-up sends requests of its own to that origin, so that
    /// bring-up succeeds whatever the chain is and the operation under test
    /// is the first request the chain answers.
    pub fn start_after_setup(
        case: &'static RedirectCase,
        answer: CannedHttpResponse,
        setup: CannedHttpResponse,
    ) -> Self {
        Self::start_inner(case, answer, "", Some(setup))
    }

    /// End bring-up: the next request to the origin the chain starts on
    /// starts the chain, and the requests received so far are forgotten.
    pub fn begin(&self) {
        *self.setup.lock().expect("setup poisoned") = None;
        self.forget_requests();
    }

    fn start_inner(
        case: &'static RedirectCase,
        answer: CannedHttpResponse,
        base: &str,
        setup: Option<CannedHttpResponse>,
    ) -> Self {
        let setup = Arc::new(Mutex::new(setup));
        let hop_prefix = format!("{}{HOP_SEGMENT}", base.trim_end_matches('/'));
        assert!(
            case.chain.len() >= 2,
            "{}: a chain has a redirect",
            case.name
        );
        let mut listeners = HashMap::new();
        for site in case.chain {
            listeners.entry(*site).or_insert_with(|| {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
                let scheme = if site.is_tls() { "https" } else { "http" };
                let endpoint = format!("{scheme}://{}", listener.local_addr().expect("local addr"));
                (listener, endpoint)
            });
        }
        let endpoints: HashMap<Site, String> = listeners
            .iter()
            .map(|(site, (_, endpoint))| (*site, endpoint.clone()))
            .collect();
        // What the origin serving hop `index` answers.
        let script: Arc<Vec<CannedHttpResponse>> = Arc::new(
            (0..case.chain.len())
                .map(|index| {
                    let Some(next) = case.chain.get(index + 1) else {
                        return answer.clone();
                    };
                    let target = hop_target(&hop_prefix, index + 1);
                    // A hop that stays on its origin is named by path alone,
                    // so a relative `Location` is resolved too.
                    let location = if *next == case.chain[index] {
                        target
                    } else {
                        format!("{}{target}", endpoints[next])
                    };
                    let status = if index % 2 == 0 {
                        "302 Found"
                    } else {
                        "307 Temporary Redirect"
                    };
                    CannedHttpResponse::new(status, "").with_header("Location", location)
                })
                .collect(),
        );
        let origins = listeners
            .into_iter()
            .map(|(site, (listener, endpoint))| {
                let requests = Arc::new(Mutex::new(Vec::new()));
                let chain = case.chain;
                let script = Arc::clone(&script);
                let prefix = hop_prefix.clone();
                let setup = Arc::clone(&setup);
                let respond = move |raw: &str| {
                    let hop =
                        request_target(raw).and_then(|target| hop_index(&prefix, target, chain));
                    match hop {
                        Some(0) if chain[0] == site => {
                            match setup.lock().expect("setup poisoned").as_ref() {
                                Some(setup) => setup.render(),
                                None => script[0].render(),
                            }
                        }
                        Some(index) if chain[index] == site => script[index].render(),
                        _ => CannedHttpResponse::new("404 Not Found", "").render(),
                    }
                };
                let stop = Arc::new(AtomicBool::new(false));
                let accepting = serve(
                    listener,
                    site.is_tls(),
                    Arc::clone(&requests),
                    Arc::clone(&stop),
                    respond,
                );
                (
                    site,
                    Origin {
                        endpoint,
                        requests,
                        stop,
                        accepting: Some(accepting),
                    },
                )
            })
            .collect();
        Self {
            case,
            origins,
            hop_prefix,
            setup,
        }
    }

    /// The endpoint of the origin the chain starts on, without a trailing
    /// slash: what the path under test is configured for.
    pub fn home(&self) -> &str {
        &self.origins[&self.case.chain[0]].endpoint
    }

    /// The request target the redirect to hop `index` of the chain names:
    /// what the origin serving that hop must receive, exactly, when the hop
    /// is followed.
    pub fn hop_target(&self, index: usize) -> String {
        hop_target(&self.hop_prefix, index)
    }

    /// Every raw request each origin received, in arrival order per origin.
    pub fn requests(&self) -> Vec<(Site, String)> {
        let mut all = Vec::new();
        for (site, origin) in &self.origins {
            for raw in origin.requests.lock().expect("requests poisoned").iter() {
                all.push((*site, raw.clone()));
            }
        }
        all
    }

    /// Forget every request received so far, so that
    /// [`Self::assert_followed`] judges only what follows: a driver calls
    /// this after bring-up traffic of the path's own, such as a credential
    /// probe, and before the read.
    pub fn forget_requests(&self) {
        for origin in self.origins.values() {
            origin.requests.lock().expect("requests poisoned").clear();
        }
    }

    /// Assert that every hop of the chain was followed and that each origin
    /// was sent what the rule allows it: `carried.credentials` and
    /// `carried.query` on every request to the origin the chain started on
    /// and on no other, nothing outside [`CROSS_ORIGIN_HEADERS`] and exactly
    /// the redirect's own URL on a request to any other origin, and
    /// `carried.everywhere` on all of them.
    ///
    /// # Panics
    ///
    /// On the first request that breaks the rule, naming the case, the
    /// origin and the request.
    pub fn assert_followed(&self, carried: &Carried<'_>) {
        let case = self.case.name;
        let home = self.case.chain[0];
        let mut reached = vec![false; self.case.chain.len()];
        for (site, raw) in self.requests() {
            let target = request_target(&raw).unwrap_or_default();
            let Some(index) = hop_index(&self.hop_prefix, target, self.case.chain) else {
                panic!("{case}: {site:?} received a request outside the chain: {raw}");
            };
            assert_eq!(
                self.case.chain[index], site,
                "{case}: hop {index} went to the wrong origin: {raw}"
            );
            reached[index] = true;
            for (name, value) in carried.everywhere {
                assert!(
                    request_has_header(&raw, name, value),
                    "{case}: hop {index} to {site:?} lost `{name}: {value}`: {raw}"
                );
            }
            if site == home {
                for (name, value) in carried.credentials {
                    let carries = match value {
                        Some(value) => request_has_header(&raw, name, value),
                        None => carries_header_name(&raw, name),
                    };
                    assert!(
                        carries,
                        "{case}: hop {index} to the origin the chain started on lacks its \
                         `{name}`: {raw}"
                    );
                }
                if let Some(query) = carried.query {
                    assert!(
                        target.ends_with(query),
                        "{case}: hop {index} to the origin the chain started on lacks its \
                         query: {raw}"
                    );
                }
                continue;
            }
            for name in request_header_names(&raw) {
                let name = name.to_ascii_lowercase();
                assert!(
                    name == "host" || CROSS_ORIGIN_HEADERS.contains(&name.as_str()),
                    "{case}: hop {index} to another origin ({site:?}) carried `{name}`: {raw}"
                );
            }
            assert_eq!(
                target,
                hop_target(&self.hop_prefix, index),
                "{case}: hop {index} to another origin ({site:?}) was not sent the \
                 redirect's own URL: {raw}"
            );
        }
        for (index, reached) in reached.into_iter().enumerate() {
            assert!(
                reached,
                "{case}: hop {index} ({:?}) was never requested: the chain was not followed",
                self.case.chain[index]
            );
        }
    }
}

/// The path and query hop `index` is redirected to. The query stands in for
/// a signature the redirecting server chose: it belongs to the URL and must
/// arrive with it.
fn hop_target(hop_prefix: &str, index: usize) -> String {
    format!("{hop_prefix}{index}?grant=server-{index}")
}

/// Which hop of `chain` a request target belongs to: the hop its path names,
/// or the first for any other path.
fn hop_index(hop_prefix: &str, target: &str, chain: &[Site]) -> Option<usize> {
    let Some(rest) = target.strip_prefix(hop_prefix) else {
        return Some(0);
    };
    let digits = rest.split(['?', '/']).next().unwrap_or_default();
    digits
        .parse::<usize>()
        .ok()
        .filter(|index| (1..chain.len()).contains(index))
}

fn carries_header_name(raw: &str, name: &str) -> bool {
    request_header_names(raw)
        .iter()
        .any(|sent| sent.eq_ignore_ascii_case(name))
}

/// Accept until `stop` is set, one thread per connection, and answer each
/// request with `respond`. The returned thread owns the listener, so joining
/// it closes the port. A connection thread outlives it by at most one
/// request: its reads and writes are bounded by the hang guard.
fn serve(
    listener: TcpListener,
    tls: bool,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    respond: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
) -> thread::JoinHandle<()> {
    let respond = Arc::new(respond);
    let config = tls.then(|| test_server_config(true));
    let listener = PollingListener::from_listener(listener).expect("polling listener");
    thread::Builder::new()
        .name("ovs-test-redirect-origin".into())
        .spawn(move || {
            while let Ok(Some((stream, _))) = listener.accept_while(|| !stop.load(Ordering::SeqCst))
            {
                let requests = Arc::clone(&requests);
                let respond = Arc::clone(&respond);
                let config = config.clone();
                let _ = thread::Builder::new()
                    .name("ovs-test-redirect-conn".into())
                    .spawn(move || {
                        let _ = answer_one(stream, config, &requests, respond.as_ref());
                    });
            }
        })
        .expect("spawn redirect origin")
}

fn answer_one(
    stream: TcpStream,
    config: Option<Arc<rustls::ServerConfig>>,
    requests: &Mutex<Vec<String>>,
    respond: &(dyn Fn(&str) -> Vec<u8> + Send + Sync),
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(HANG_GUARD))?;
    stream.set_write_timeout(Some(HANG_GUARD))?;
    let Some(config) = config else {
        let mut stream = stream;
        let Some(raw) = read_http_request_from(&mut stream) else {
            return Ok(());
        };
        let response = respond(&raw);
        requests.lock().expect("requests poisoned").push(raw);
        stream.write_all(&response)?;
        return stream.flush();
    };
    let connection = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let Some(raw) = read_http_request_from(&mut tls) else {
        return Ok(());
    };
    let response = respond(&raw);
    requests.lock().expect("requests poisoned").push(raw);
    tls.write_all(&response)?;
    tls.conn.send_close_notify();
    tls.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn get(endpoint: &str, target: &str, extra_headers: &str) -> String {
        let host = endpoint.strip_prefix("http://").unwrap();
        let mut stream = TcpStream::connect(host).unwrap();
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nhost: {host}\r\n{extra_headers}\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        String::from_utf8_lossy(&raw).to_string()
    }

    fn location(response: &str) -> String {
        response
            .lines()
            .find_map(|line| line.strip_prefix("Location: "))
            .unwrap_or_else(|| panic!("no Location in {response}"))
            .to_string()
    }

    fn case(name: &str) -> &'static RedirectCase {
        REDIRECT_CASES
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("no case {name}"))
    }

    /// Follow a cleartext chain by hand, sending `home_headers` to the origin
    /// it started on and `away_headers` anywhere else.
    fn walk(run: &RedirectRun, first: &str, home_headers: &str, away_headers: &str) -> String {
        let mut url = format!("{}{first}", run.home());
        loop {
            let (endpoint, target) = url.split_at(url[7..].find('/').unwrap() + 7);
            let headers = if endpoint == run.home() {
                home_headers
            } else {
                away_headers
            };
            let response = get(endpoint, target, headers);
            if !response.starts_with("HTTP/1.1 30") {
                return response;
            }
            let next = location(&response);
            url = if next.starts_with('/') {
                format!("{endpoint}{next}")
            } else {
                next
            };
        }
    }

    #[test]
    fn every_case_starts_on_a_redirect_and_names_distinct_origins() {
        for case in REDIRECT_CASES {
            assert!(case.chain.len() >= 2, "{}", case.name);
        }
        let names: std::collections::HashSet<_> =
            REDIRECT_CASES.iter().map(|case| case.name).collect();
        assert_eq!(names.len(), REDIRECT_CASES.len(), "case names are unique");
        // The table covers what it is for.
        for (what, covered) in [
            (
                "a same-origin hop",
                REDIRECT_CASES.iter().any(|c| c.chain[0] == c.chain[1]),
            ),
            (
                "https to https",
                REDIRECT_CASES
                    .iter()
                    .any(|c| c.chain.starts_with(&[Site::HttpsA, Site::HttpsB])),
            ),
            (
                "https to cleartext",
                REDIRECT_CASES
                    .iter()
                    .any(|c| c.chain.starts_with(&[Site::HttpsA, Site::HttpA])),
            ),
            (
                "a port change",
                REDIRECT_CASES
                    .iter()
                    .any(|c| c.chain.starts_with(&[Site::HttpA, Site::HttpB])),
            ),
            (
                "a return to the first origin",
                REDIRECT_CASES.iter().any(|c| {
                    c.chain.len() > 2 && c.chain[1] != c.chain[0] && c.chain[2] == c.chain[0]
                }),
            ),
        ] {
            assert!(covered, "the table lacks {what}");
        }
    }

    #[test]
    fn dropping_a_run_closes_its_origins() {
        let run = RedirectRun::start(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        let home = run.home().strip_prefix("http://").unwrap().to_string();
        assert!(TcpStream::connect(&home).is_ok(), "the origin is listening");
        drop(run);
        assert!(
            TcpStream::connect(&home).is_err(),
            "a dropped run leaves no listener behind"
        );
    }

    #[test]
    fn bring_up_is_answered_directly_until_the_chain_begins() {
        let run = RedirectRun::start_after_setup(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
            CannedHttpResponse::new("200 OK", "setup"),
        );
        let home = run.home().to_string();
        let probe = get(&home, "/probe", "authorization: Bearer tok\r\n");
        assert!(probe.ends_with("setup"), "{probe}");
        run.begin();
        assert!(run.requests().is_empty(), "bring-up is forgotten");
        let response = walk(&run, "/object", "authorization: Bearer tok\r\n", "");
        assert!(response.ends_with("answer"), "{response}");
        run.assert_followed(&Carried {
            credentials: &[("authorization", Some("Bearer tok"))],
            ..Carried::default()
        });
    }

    #[test]
    fn a_chain_followed_by_the_rule_passes() {
        let run = RedirectRun::start(
            case("leaves the origin and returns"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        let response = walk(
            &run,
            "/object?sig=held",
            "authorization: Bearer tok\r\nrange: bytes=0-3\r\n",
            "range: bytes=0-3\r\n",
        );
        assert!(response.ends_with("answer"), "{response}");
        // The return hop is on the first origin, so it carries the credential
        // again; the query the connection adds is checked on the first only
        // when the driver declares one.
        run.assert_followed(&Carried {
            credentials: &[("authorization", Some("Bearer tok"))],
            query: None,
            everywhere: &[("range", "bytes=0-3")],
        });
    }

    #[test]
    #[should_panic(expected = "carried `authorization`")]
    fn a_credential_sent_to_another_origin_fails_the_check() {
        let run = RedirectRun::start(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        walk(
            &run,
            "/object",
            "authorization: Bearer tok\r\n",
            "authorization: Bearer tok\r\n",
        );
        run.assert_followed(&Carried {
            credentials: &[("authorization", Some("Bearer tok"))],
            ..Carried::default()
        });
    }

    #[test]
    #[should_panic(expected = "carried `x-api-key`")]
    fn an_unlisted_header_sent_to_another_origin_fails_the_check() {
        let run = RedirectRun::start(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        walk(&run, "/object", "", "x-api-key: k\r\n");
        run.assert_followed(&Carried::default());
    }

    #[test]
    #[should_panic(expected = "lacks its `authorization`")]
    fn a_return_hop_without_the_credential_fails_the_check() {
        let run = RedirectRun::start(
            case("leaves the origin and returns"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        let first = get(run.home(), "/object", "authorization: Bearer tok\r\n");
        let away = location(&first);
        let (endpoint, target) = away.split_at(away[7..].find('/').unwrap() + 7);
        let back = location(&get(endpoint, target, ""));
        let (endpoint, target) = back.split_at(back[7..].find('/').unwrap() + 7);
        get(endpoint, target, "");
        run.assert_followed(&Carried {
            credentials: &[("authorization", Some("Bearer tok"))],
            ..Carried::default()
        });
    }

    #[test]
    #[should_panic(expected = "was never requested")]
    fn an_unfollowed_redirect_fails_the_check() {
        let run = RedirectRun::start(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        get(run.home(), "/object", "");
        run.assert_followed(&Carried::default());
    }

    #[test]
    #[should_panic(expected = "was not sent the redirect's own URL")]
    fn a_query_added_for_another_origin_fails_the_check() {
        let run = RedirectRun::start(
            case("port change"),
            CannedHttpResponse::new("200 OK", "answer"),
        );
        let away = location(&get(run.home(), "/object?sig=held", ""));
        let (endpoint, target) = away.split_at(away[7..].find('/').unwrap() + 7);
        get(endpoint, &format!("{target}&sig=held"), "");
        run.assert_followed(&Carried {
            query: Some("sig=held"),
            ..Carried::default()
        });
    }
}
