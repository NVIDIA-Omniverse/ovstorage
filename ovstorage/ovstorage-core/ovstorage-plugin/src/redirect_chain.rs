// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The rule every in-tree HTTP client follows a `3xx` by.
//!
//! Every hop is followed, to any origin. What a hop carries depends on where
//! it goes. A request to the origin the chain started on is sent as that
//! origin's request was built, credentials included, so a read that leaves
//! and comes back is credentialed again. A request to any other origin (a
//! different scheme, host or port) carries only [`CROSS_ORIGIN_HEADERS`],
//! and so does a request that still mutates (anything but `GET` and `HEAD`)
//! once its chain has been to another origin, wherever it then goes.
//!
//! The list names the headers that are kept, not the ones that are dropped,
//! because the set of credential headers is open: every backend spells its
//! own, and a name nobody listed must fail towards not being sent. Nothing
//! the client adds to the URL follows a hop either: the next URL is the
//! `Location` the server named, and a credential in it is the server's own.
//!
//! [`same_origin`] and [`retain_cross_origin_headers`] are the rule for a
//! client that builds every hop itself. [`RedirectChain`] applies it to a
//! built [`Request`], or to the parts of a request for a transport with a
//! request type of its own, and [`execute_following_redirects`] and
//! [`send_following_redirects`] drive one on a client that follows nothing
//! by itself.

use ::reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderName,
    HeaderValue, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, LOCATION, RANGE, TRANSFER_ENCODING,
    USER_AGENT,
};
use ::reqwest::{Client, Method, Request, RequestBuilder, Response, StatusCode, Version};
use std::fmt;
use std::time::{Duration, Instant};
use url::Url;

use crate::content_cache::reqwest::MAX_REDIRECT_HOPS;

/// cbindgen:ignore
/// Rust-only HTTP transport policy. The request headers a redirect hop to
/// another origin still carries. None of them holds a credential: they
/// select, condition or describe the transfer.
pub const CROSS_ORIGIN_HEADERS: [HeaderName; 7] = [
    RANGE,
    IF_MATCH,
    IF_NONE_MATCH,
    IF_MODIFIED_SINCE,
    ACCEPT,
    ACCEPT_ENCODING,
    USER_AGENT,
];

/// Whether two URLs share an origin: scheme, host and effective port.
pub fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

/// Whether a redirect hop to another origin still carries the header `name`.
pub fn header_crosses_origin(name: &HeaderName) -> bool {
    CROSS_ORIGIN_HEADERS.contains(name)
}

/// Reduce `headers` to what a redirect hop to another origin may carry.
pub fn retain_cross_origin_headers(headers: &mut HeaderMap) {
    let mut kept = HeaderMap::new();
    for name in &CROSS_ORIGIN_HEADERS {
        for value in headers.get_all(name) {
            kept.append(name.clone(), value.clone());
        }
    }
    *headers = kept;
}

/// Why a redirect chain ended without an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectChainError {
    /// The chain reached [`MAX_REDIRECT_HOPS`] hops and was redirected again.
    TooManyRedirects,
    /// The redirect names a URL that is neither `http` nor `https`.
    UnsupportedScheme,
    /// The redirect would re-send the request body to another origin, and
    /// the chain was told the body stays on its own
    /// ([`FollowOptions::body_stays_on_origin`]).
    BodyLeavesOrigin,
    /// The chain's one deadline passed before the next hop could be sent
    /// ([`FollowOptions::client_timeout`]).
    TimedOut,
}

impl fmt::Display for RedirectChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyRedirects => "too many redirects",
            Self::UnsupportedScheme => "redirect to a URL that is neither http nor https",
            Self::BodyLeavesOrigin => {
                "redirect would send the request body to another origin, which is refused"
            }
            Self::TimedOut => "timed out while following redirects",
        })
    }
}

impl std::error::Error for RedirectChainError {}

/// What a chain observes beyond the header rule.
#[derive(Clone, Copy, Debug, Default)]
pub struct FollowOptions {
    /// The total timeout of the client the chain is sent on. reqwest applies
    /// a client's timeout to each request it is handed, so a chain followed
    /// one request at a time would get a fresh one per hop. With this set
    /// the whole chain shares one: each hop is given what is left of it. A
    /// timeout set on the request itself takes precedence, as it does in
    /// reqwest. `None` leaves every hop to the client's own setting.
    pub client_timeout: Option<Duration>,
    /// Refuse a hop that would re-send the request body to another origin
    /// (a `307` or `308` answered to a request that has one). For a request
    /// whose body is itself a credential, such as a token exchange, where
    /// dropping headers protects nothing.
    pub body_stays_on_origin: bool,
}

/// The next request of a chain, for a transport that builds requests of its
/// own from it.
#[derive(Debug)]
pub struct RedirectHop {
    /// The method the hop uses.
    pub method: Method,
    /// Where the hop goes: the redirect's `Location`, resolved, without
    /// userinfo.
    pub url: Url,
    /// Every header the hop carries.
    pub headers: HeaderMap,
    /// Whether the hop re-sends the body of the request that was redirected.
    pub resends_body: bool,
}

/// One request's redirect chain: the origin it started on, the headers that
/// origin's request carried, and the method the next hop uses.
///
/// Method and body follow what `reqwest` does when it follows by itself. A
/// `303` becomes a bodyless `GET` (`HEAD` stays `HEAD`), a `301` or `302`
/// does the same to a `POST`, and a `307` or `308` re-sends the method and
/// the body. A redirect whose body cannot be sent again is handed back as
/// the answer. The header rule does not reach a body: a chain whose body is
/// a credential says so with [`FollowOptions::body_stays_on_origin`].
pub struct RedirectChain {
    origin: Url,
    origin_headers: HeaderMap,
    method: Method,
    url: Url,
    version: Version,
    timeout: Option<Duration>,
    deadline: Option<Instant>,
    body_stays_on_origin: bool,
    payload_dropped: bool,
    left_origin: bool,
    credentialed: bool,
    hops: usize,
}

impl RedirectChain {
    /// Start a chain at `request`, built for its own URL's origin with every
    /// header that origin is to receive.
    pub fn new(request: &Request) -> Self {
        Self::with_options(request, FollowOptions::default())
    }

    /// [`Self::new`], observing `options`. The chain's deadline, when it has
    /// one, runs from this call, so start the chain just before the first
    /// request is sent.
    pub fn with_options(request: &Request, options: FollowOptions) -> Self {
        let timeout = request.timeout().copied();
        Self {
            version: request.version(),
            timeout,
            deadline: timeout
                .or(options.client_timeout)
                .and_then(|budget| Instant::now().checked_add(budget)),
            body_stays_on_origin: options.body_stays_on_origin,
            ..Self::start(
                request.method().clone(),
                request.url().clone(),
                request.headers().clone(),
            )
        }
    }

    /// Start a chain at a request described by its parts: the method, the
    /// URL, and every header the URL's origin is to receive. For a transport
    /// whose requests are not [`Request`]s; it follows with
    /// [`Self::next_hop`].
    pub fn start(method: Method, url: Url, headers: HeaderMap) -> Self {
        Self {
            origin: url.clone(),
            origin_headers: headers,
            method,
            url,
            version: Version::default(),
            timeout: None,
            deadline: None,
            body_stays_on_origin: false,
            payload_dropped: false,
            left_origin: false,
            credentialed: true,
            hops: 0,
        }
    }

    /// Whether `url` is on the origin this chain started on, the only origin
    /// that receives the first request's credentials.
    pub fn on_origin(&self, url: &Url) -> bool {
        same_origin(&self.origin, url)
    }

    /// Whether the request this chain last produced carries the first
    /// request's headers in full. It does when it goes to the origin the
    /// chain started on, with one exception: a request that still changes
    /// something (any method but `GET` and `HEAD`) and has been to another
    /// origin on the way. The resource such a hop names was chosen by that
    /// other origin, so the mutation is not sent there with the credential.
    /// Before the first hop it answers for the first request: `true`.
    pub fn hop_is_credentialed(&self) -> bool {
        self.credentialed
    }

    /// The hop that follows a response with this `status` and `location`,
    /// or `None` when the response is the answer: it is not a redirect, it
    /// names no `Location` that resolves, or the hop would re-send a body
    /// and `body_replayable` says the body cannot be sent again.
    ///
    /// # Errors
    ///
    /// [`RedirectChainError::TooManyRedirects`] past [`MAX_REDIRECT_HOPS`]
    /// hops, and [`RedirectChainError::UnsupportedScheme`] for a `Location`
    /// that is neither `http` nor `https`.
    pub fn next_hop(
        &mut self,
        status: StatusCode,
        location: Option<&HeaderValue>,
        body_replayable: bool,
    ) -> Result<Option<RedirectHop>, RedirectChainError> {
        let drops_payload = match status {
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => self.method == Method::POST,
            StatusCode::SEE_OTHER => true,
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => false,
            _ => return Ok(None),
        };
        if !drops_payload && !body_replayable {
            return Ok(None);
        }
        let Some(mut target) = location
            .and_then(|location| std::str::from_utf8(location.as_bytes()).ok())
            .and_then(|location| self.url.join(location).ok())
        else {
            return Ok(None);
        };
        if !matches!(target.scheme(), "http" | "https") {
            return Err(RedirectChainError::UnsupportedScheme);
        }
        self.hops += 1;
        if self.hops > MAX_REDIRECT_HOPS {
            return Err(RedirectChainError::TooManyRedirects);
        }
        // Userinfo in a `Location` would reach the wire as `Authorization`.
        // A redirect names where to go next, not who to be there.
        let _ = target.set_username("");
        let _ = target.set_password(None);
        if drops_payload {
            if self.method != Method::HEAD {
                self.method = Method::GET;
            }
            self.payload_dropped = true;
        }
        let on_origin = self.on_origin(&target);
        self.left_origin |= !on_origin;
        // A read that returns to its origin is credentialed again. A request
        // that still mutates is not, once the chain has left: the origin it
        // visited named the resource this hop would change.
        let safe = matches!(self.method, Method::GET | Method::HEAD);
        self.credentialed = on_origin && (safe || !self.left_origin);
        let mut headers = self.origin_headers.clone();
        if !self.credentialed {
            retain_cross_origin_headers(&mut headers);
        }
        if self.payload_dropped {
            for name in [
                CONTENT_TYPE,
                CONTENT_LENGTH,
                CONTENT_ENCODING,
                TRANSFER_ENCODING,
            ] {
                headers.remove(name);
            }
        }
        self.url = target.clone();
        Ok(Some(RedirectHop {
            method: self.method.clone(),
            url: target,
            headers,
            resends_body: !self.payload_dropped,
        }))
    }

    /// The request that follows `response`, or `None` when `response` is the
    /// answer: it is not a redirect, it names no `Location` that resolves,
    /// or the body it would re-send cannot be sent again.
    ///
    /// `replay` is [`Request::try_clone`] of the request `response` answers,
    /// taken before that request was sent. It is `None` for a body that
    /// cannot be cloned.
    ///
    /// # Errors
    ///
    /// As [`Self::next_hop`]; [`RedirectChainError::BodyLeavesOrigin`] when
    /// the chain keeps bodies on their origin and the hop would re-send one
    /// to another; and [`RedirectChainError::TimedOut`] when the chain's
    /// deadline has passed.
    pub fn next(
        &mut self,
        response: &Response,
        replay: Option<Request>,
    ) -> Result<Option<Request>, RedirectChainError> {
        // A request that could not be cloned has a body that cannot be sent
        // a second time.
        let Some(hop) = self.next_hop(
            response.status(),
            response.headers().get(LOCATION),
            replay.is_some(),
        )?
        else {
            return Ok(None);
        };
        let body = replay
            .filter(|_| hop.resends_body)
            .and_then(|mut replay| replay.body_mut().take());
        if self.body_stays_on_origin && body.is_some() && !self.on_origin(&hop.url) {
            return Err(RedirectChainError::BodyLeavesOrigin);
        }
        // One deadline for the chain: the hop gets what is left of it, which
        // reqwest then applies to the hop's connect, headers and body alike.
        let timeout = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(RedirectChainError::TimedOut);
                }
                Some(left)
            }
            None => self.timeout,
        };
        let mut request = Request::new(hop.method, hop.url);
        *request.headers_mut() = hop.headers;
        *request.version_mut() = self.version;
        *request.timeout_mut() = timeout;
        *request.body_mut() = body;
        Ok(Some(request))
    }
}

/// Why [`execute_following_redirects`] produced no response.
#[derive(Debug)]
pub enum FollowError {
    /// The transport failed: no response arrived for one of the hops.
    Transport(::reqwest::Error),
    /// The chain itself could not continue.
    Redirect(RedirectChainError),
}

impl FollowError {
    /// The failure without the request URL, which may carry a signature, and
    /// with the transport's connector and TLS causes spelled out.
    pub fn describe(self) -> String {
        match self {
            Self::Transport(error) => {
                crate::content_cache::reqwest::describe_transport_error(&error.without_url())
            }
            Self::Redirect(error) => error.to_string(),
        }
    }

    /// The same failure with the request URL removed from a transport error.
    #[must_use]
    pub fn without_url(self) -> Self {
        match self {
            Self::Transport(error) => Self::Transport(error.without_url()),
            redirect @ Self::Redirect(_) => redirect,
        }
    }

    /// Whether the request could not be built, so nothing was sent.
    pub fn is_builder(&self) -> bool {
        matches!(self, Self::Transport(error) if error.is_builder())
    }

    /// Whether the redirect chain itself ended the request.
    pub fn is_redirect(&self) -> bool {
        matches!(self, Self::Redirect(_))
    }

    /// Whether the request ran out of time: the transport's own timeout on
    /// one hop, or the chain's shared deadline noticed between hops. Either
    /// way another attempt may succeed, unlike the chain's other endings.
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Transport(error) => error.is_timeout(),
            Self::Redirect(error) => matches!(error, RedirectChainError::TimedOut),
        }
    }
}

impl fmt::Display for FollowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(f),
            Self::Redirect(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FollowError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Redirect(error) => Some(error),
        }
    }
}

/// Send `request` on `client` and follow every redirect under the chain
/// rule. `client` must follow none by itself (`redirect::Policy::none()`),
/// or its own rule would decide the hops this function never sees.
///
/// `client` must also be built with no default header outside
/// [`CROSS_ORIGIN_HEADERS`]. reqwest adds a client's default headers to
/// every request it executes, after the chain has filtered the hop, so an
/// `Authorization`, `Cookie` or API key set through
/// `ClientBuilder::default_headers` would reach every origin the chain
/// visits. reqwest gives no way to read a client's defaults, so this cannot
/// be checked here: a client that carries such defaults goes through
/// [`execute_following_redirects_on`], with a second client for the hops
/// that leave the origin.
///
/// `options` says what the chain observes beyond the header rule: one
/// deadline for all of its hops, and whether a body may leave its origin.
/// `on_hop` is called before each followed hop is sent, with whether that
/// hop carries the first request's credentials
/// ([`RedirectChain::hop_is_credentialed`]).
///
/// # Errors
///
/// [`FollowError::Transport`] when a hop gets no response, and
/// [`FollowError::Redirect`] as [`RedirectChain::next`].
pub async fn execute_following_redirects(
    client: &Client,
    request: Request,
    options: FollowOptions,
    on_hop: impl FnMut(bool),
) -> Result<Response, FollowError> {
    execute_following_redirects_on(client, client, request, options, on_hop).await
}

/// [`execute_following_redirects`] for a client that carries default
/// headers of its own: the first request and every hop that carries its
/// credentials ([`RedirectChain::hop_is_credentialed`]) go out on `origin`,
/// and every other hop on `elsewhere`.
///
/// A client's default headers are added to every request it executes,
/// whatever the chain removed from the hop. So the credentials a connection
/// pins as client defaults stay on `origin`, and `elsewhere` is built with
/// no default header outside [`CROSS_ORIGIN_HEADERS`]. The client follows
/// the chain's own decision rather than the URL: a request that still
/// mutates and has been to another origin returns to the first one
/// uncredentialed, so it goes out on `elsewhere` even there. Both clients
/// must follow no redirect by themselves.
///
/// The chain carries a header from hop to hop only when the request itself
/// has it. A header on the list that exists only as a default of `origin`
/// (an `If-Match` or a `Range`) is on the requests `origin` sends and on no
/// other, so a redirected read would lose its precondition or its range.
/// Put such a header on the request, or give both clients the same default.
///
/// # Errors
///
/// As [`execute_following_redirects`].
pub async fn execute_following_redirects_on(
    origin: &Client,
    elsewhere: &Client,
    mut request: Request,
    options: FollowOptions,
    mut on_hop: impl FnMut(bool),
) -> Result<Response, FollowError> {
    let mut chain = RedirectChain::with_options(&request, options);
    // The first request is the caller's own; every later one is as the
    // chain decided it.
    let mut client = origin;
    loop {
        let replay = request.try_clone();
        let response = client
            .execute(request)
            .await
            .map_err(FollowError::Transport)?;
        match chain
            .next(&response, replay)
            .map_err(FollowError::Redirect)?
        {
            Some(next) => {
                let credentialed = chain.hop_is_credentialed();
                on_hop(credentialed);
                client = if credentialed { origin } else { elsewhere };
                request = next;
            }
            None => return Ok(response),
        }
    }
}

/// [`execute_following_redirects`] for a request still in its builder, sent
/// on the client that built it, which is held to the same two conditions.
///
/// # Errors
///
/// As [`execute_following_redirects`], and [`FollowError::Transport`] when
/// the request cannot be built.
pub async fn send_following_redirects(
    request: RequestBuilder,
    options: FollowOptions,
    on_hop: impl FnMut(bool),
) -> Result<Response, FollowError> {
    let (client, request) = request.build_split();
    let request = request.map_err(FollowError::Transport)?;
    execute_following_redirects(&client, request, options, on_hop).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::reqwest::header::{AUTHORIZATION, COOKIE};

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    fn response(status: u16, location: Option<&str>) -> Response {
        let mut builder = http::Response::builder().status(status);
        if let Some(location) = location {
            builder = builder.header("location", location);
        }
        Response::from(builder.body("").unwrap())
    }

    /// A request carrying one header of every kind the rule tells apart.
    fn credentialed(method: Method, raw: &str) -> Request {
        Client::new()
            .request(method, raw)
            .header(AUTHORIZATION, "Bearer origin-token")
            .header(COOKIE, "session=origin")
            .header("x-api-key", "origin-key")
            .header(RANGE, "bytes=0-9")
            .header(IF_MATCH, "\"v1\"")
            .header(IF_NONE_MATCH, "\"v0\"")
            .header(IF_MODIFIED_SINCE, "Sat, 01 Jan 2000 00:00:00 GMT")
            .header(ACCEPT, "application/octet-stream")
            .header(ACCEPT_ENCODING, "identity")
            .header(USER_AGENT, "ovstorage-test/1")
            .build()
            .unwrap()
    }

    fn names(request: &Request) -> Vec<&str> {
        let mut names: Vec<&str> = request.headers().keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        names
    }

    const KEPT: [&str; 7] = [
        "accept",
        "accept-encoding",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "range",
        "user-agent",
    ];
    const ALL: [&str; 10] = [
        "accept",
        "accept-encoding",
        "authorization",
        "cookie",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "range",
        "user-agent",
        "x-api-key",
    ];

    #[test]
    fn origin_is_scheme_host_and_effective_port() {
        let origin = url("https://origin.example/object");
        for (other, same) in [
            ("https://origin.example/elsewhere?x=1", true),
            ("https://origin.example:443/object", true),
            ("http://origin.example/object", false),
            ("http://origin.example:443/object", false),
            ("https://origin.example:8443/object", false),
            ("https://other.example/object", false),
            ("https://sub.origin.example/object", false),
        ] {
            assert_eq!(same_origin(&origin, &url(other)), same, "{other}");
        }
        assert!(same_origin(
            &url("http://origin.example:8080/a"),
            &url("http://origin.example:8080/b")
        ));
    }

    #[test]
    fn only_the_listed_headers_cross_an_origin() {
        let mut headers = credentialed(Method::GET, "https://origin.example/a")
            .headers()
            .clone();
        headers.append(ACCEPT, HeaderValue::from_static("text/plain"));
        retain_cross_origin_headers(&mut headers);
        let mut kept: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, KEPT);
        assert_eq!(headers.get_all(ACCEPT).iter().count(), 2);
        assert!(header_crosses_origin(&RANGE));
        assert!(!header_crosses_origin(&AUTHORIZATION));
        assert!(!header_crosses_origin(&HeaderName::from_static(
            "x-api-key"
        )));
    }

    /// Every hop of every chain is followed, and what each hop carries is
    /// decided by its origin alone: all of the first request's headers on
    /// the origin the chain started on, the listed ones anywhere else.
    #[test]
    fn a_hop_carries_credentials_only_on_the_origin_the_chain_started_on() {
        const START: &str = "https://origin.example/object";
        for (name, locations, credentialed_hops) in [
            ("same origin", vec!["/moved"], vec![true]),
            (
                "same origin, absolute",
                vec!["https://origin.example:443/moved"],
                vec![true],
            ),
            (
                "https to https on another host",
                vec!["https://cdn.example/object"],
                vec![false],
            ),
            (
                "https to http on the same host",
                vec!["http://origin.example/object"],
                vec![false],
            ),
            (
                "https to http on another host",
                vec!["http://cdn.example/object"],
                vec![false],
            ),
            (
                "port change",
                vec!["https://origin.example:8443/object"],
                vec![false],
            ),
            (
                "leaves and returns",
                vec!["https://cdn.example/bounce", START],
                vec![false, true],
            ),
            (
                "stays away after leaving",
                vec!["https://cdn.example/a", "/b"],
                vec![false, false],
            ),
            (
                "leaves over cleartext and returns",
                vec![
                    "http://origin.example/bounce",
                    "https://origin.example/back",
                ],
                vec![false, true],
            ),
        ] {
            let first = credentialed(Method::GET, START);
            let mut chain = RedirectChain::new(&first);
            let mut request = first;
            for (location, credentialed_hop) in locations.iter().zip(credentialed_hops) {
                let replay = request.try_clone();
                let next = chain
                    .next(&response(302, Some(location)), replay)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{name}: {location} must be followed"));
                assert_eq!(next.url(), &request.url().join(location).unwrap(), "{name}");
                assert_eq!(chain.on_origin(next.url()), credentialed_hop, "{name}");
                if credentialed_hop {
                    assert_eq!(names(&next), ALL, "{name}: {location}");
                    assert_eq!(
                        next.headers().get(AUTHORIZATION).unwrap(),
                        "Bearer origin-token",
                        "{name}"
                    );
                } else {
                    assert_eq!(names(&next), KEPT, "{name}: {location}");
                }
                assert_eq!(next.headers().get(RANGE).unwrap(), "bytes=0-9", "{name}");
                request = next;
            }
        }
    }

    /// A mutation that keeps its method across a 307 or 308 is not sent back
    /// to its origin with the credential once another origin has named
    /// where it goes. A read is.
    #[test]
    fn a_mutation_that_left_its_origin_does_not_get_its_credentials_back() {
        const START: &str = "https://origin.example/bucket/object?ifGenerationMatch=7";
        for (method, restored) in [
            (Method::GET, true),
            (Method::HEAD, true),
            (Method::DELETE, false),
            (Method::PUT, false),
            (Method::POST, false),
        ] {
            let first = credentialed(method.clone(), START);
            let mut chain = RedirectChain::new(&first);
            assert!(chain.hop_is_credentialed());
            let away = chain
                .next(
                    &response(307, Some("https://elsewhere.example/bounce")),
                    first.try_clone(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(names(&away), KEPT, "{method}");
            assert!(!chain.hop_is_credentialed(), "{method}");
            let back = chain
                .next(
                    &response(307, Some("https://origin.example/bucket/another")),
                    away.try_clone(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(back.method(), method);
            assert_eq!(chain.hop_is_credentialed(), restored, "{method}");
            assert_eq!(
                back.headers().contains_key(AUTHORIZATION),
                restored,
                "{method}"
            );
            if !restored {
                assert_eq!(names(&back), KEPT, "{method}");
            }
        }
        // A mutation that never leaves keeps its credentials on every hop.
        let first = credentialed(Method::DELETE, START);
        let mut chain = RedirectChain::new(&first);
        let moved = chain
            .next(&response(307, Some("/bucket/moved")), first.try_clone())
            .unwrap()
            .unwrap();
        assert_eq!(names(&moved), ALL);
        assert!(chain.hop_is_credentialed());
    }

    #[test]
    fn a_request_without_credentials_is_followed_the_same_way() {
        let first = Client::new()
            .get("https://origin.example/object")
            .header(RANGE, "bytes=0-9")
            .build()
            .unwrap();
        let mut chain = RedirectChain::new(&first);
        let next = chain
            .next(
                &response(307, Some("http://cdn.example/object?sig=server")),
                first.try_clone(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.url().as_str(), "http://cdn.example/object?sig=server");
        assert_eq!(names(&next), ["range"]);
    }

    #[test]
    fn nothing_but_a_redirect_with_a_location_is_followed() {
        let first = credentialed(Method::GET, "https://origin.example/object");
        let mut chain = RedirectChain::new(&first);
        for (status, location) in [
            (200, Some("/elsewhere")),
            (304, Some("/elsewhere")),
            (300, Some("/elsewhere")),
            (404, Some("/elsewhere")),
            (302, None),
        ] {
            assert!(
                chain
                    .next(&response(status, location), first.try_clone())
                    .unwrap()
                    .is_none(),
                "{status} {location:?}"
            );
        }
    }

    #[test]
    fn userinfo_in_a_location_never_reaches_the_next_request() {
        let first = credentialed(Method::GET, "https://origin.example/object");
        let mut chain = RedirectChain::new(&first);
        let next = chain
            .next(
                &response(302, Some("https://mallory:secret@cdn.example/object")),
                first.try_clone(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.url().as_str(), "https://cdn.example/object");
        assert_eq!(names(&next), KEPT);
    }

    #[test]
    fn a_location_on_another_scheme_is_an_error() {
        let first = credentialed(Method::GET, "https://origin.example/object");
        let mut chain = RedirectChain::new(&first);
        assert_eq!(
            chain
                .next(
                    &response(302, Some("file:///etc/passwd")),
                    first.try_clone()
                )
                .unwrap_err(),
            RedirectChainError::UnsupportedScheme
        );
    }

    #[test]
    fn the_eleventh_redirect_is_an_error() {
        // A fixed count, not `MAX_REDIRECT_HOPS + 1`: a change to the
        // constant must fail here rather than move the expectation with it.
        assert_eq!(MAX_REDIRECT_HOPS, 10, "the documented hop budget");
        let first = credentialed(Method::GET, "https://origin.example/0");
        let mut chain = RedirectChain::new(&first);
        let mut request = first;
        for hop in 1..=10 {
            let replay = request.try_clone();
            request = chain
                .next(&response(302, Some(&format!("/{hop}"))), replay)
                .unwrap()
                .unwrap();
        }
        let replay = request.try_clone();
        assert_eq!(
            chain.next(&response(302, Some("/11")), replay).unwrap_err(),
            RedirectChainError::TooManyRedirects
        );
    }

    #[test]
    fn method_and_body_follow_the_status() {
        fn upload(method: Method) -> Request {
            Client::new()
                .request(method, "https://origin.example/upload")
                .header(AUTHORIZATION, "Bearer origin-token")
                .header(CONTENT_TYPE, "application/json")
                .body("{}")
                .build()
                .unwrap()
        }
        for (method, status, next_method, keeps_body) in [
            (Method::POST, 301, Method::GET, false),
            (Method::POST, 302, Method::GET, false),
            (Method::POST, 303, Method::GET, false),
            (Method::POST, 307, Method::POST, true),
            (Method::POST, 308, Method::POST, true),
            (Method::PUT, 301, Method::PUT, true),
            (Method::PUT, 302, Method::PUT, true),
            (Method::PUT, 303, Method::GET, false),
            (Method::PUT, 307, Method::PUT, true),
            (Method::HEAD, 303, Method::HEAD, false),
        ] {
            let first = upload(method.clone());
            let mut chain = RedirectChain::new(&first);
            let next = chain
                .next(&response(status, Some("/moved")), first.try_clone())
                .unwrap()
                .unwrap();
            assert_eq!(next.method(), next_method, "{method} {status}");
            assert_eq!(
                next.body().and_then(|body| body.as_bytes()),
                keeps_body.then_some(b"{}".as_slice()),
                "{method} {status}"
            );
            assert_eq!(
                next.headers().contains_key(CONTENT_TYPE),
                keeps_body,
                "{method} {status}"
            );
            assert!(next.headers().contains_key(AUTHORIZATION));
        }
    }

    #[test]
    fn a_dropped_payload_stays_dropped_for_the_rest_of_the_chain() {
        let first = Client::new()
            .post("https://origin.example/upload")
            .header(CONTENT_TYPE, "application/json")
            .body("{}")
            .build()
            .unwrap();
        let mut chain = RedirectChain::new(&first);
        let second = chain
            .next(&response(303, Some("/a")), first.try_clone())
            .unwrap()
            .unwrap();
        let third = chain
            .next(&response(307, Some("/b")), second.try_clone())
            .unwrap()
            .unwrap();
        assert_eq!(third.method(), Method::GET);
        assert!(third.body().is_none());
        assert!(!third.headers().contains_key(CONTENT_TYPE));
    }

    /// A token exchange carries its credential in the body, where the header
    /// rule does not reach. With the option set, the body is sent again on
    /// the origin it was built for and to no other.
    #[test]
    fn a_body_told_to_stay_on_its_origin_is_never_sent_to_another() {
        let options = FollowOptions {
            body_stays_on_origin: true,
            ..FollowOptions::default()
        };
        let exchange = || {
            Client::new()
                .post("https://idp.example/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body("client_secret=s3cret&refresh_token=r3fresh")
                .build()
                .unwrap()
        };
        for status in [307, 308] {
            for elsewhere in [
                "https://collector.example/token",
                "http://idp.example/token",
                "https://idp.example:8443/token",
            ] {
                let first = exchange();
                let mut chain = RedirectChain::with_options(&first, options);
                assert_eq!(
                    chain
                        .next(&response(status, Some(elsewhere)), first.try_clone())
                        .unwrap_err(),
                    RedirectChainError::BodyLeavesOrigin,
                    "{status} {elsewhere}"
                );
            }
            // The same redirect on the exchange's own origin keeps the body.
            let first = exchange();
            let mut chain = RedirectChain::with_options(&first, options);
            let next = chain
                .next(&response(status, Some("/v2/token")), first.try_clone())
                .unwrap()
                .unwrap();
            assert_eq!(
                next.body().and_then(|body| body.as_bytes()),
                Some(b"client_secret=s3cret&refresh_token=r3fresh".as_slice())
            );
        }
        // A status that drops the body has nothing to disclose, and neither
        // has a request without one: both are followed anywhere.
        let first = exchange();
        let mut chain = RedirectChain::with_options(&first, options);
        let next = chain
            .next(
                &response(303, Some("https://collector.example/done")),
                first.try_clone(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(next.method(), Method::GET);
        assert!(next.body().is_none());
        let bodyless = Client::new()
            .get("https://idp.example/subject-token")
            .build()
            .unwrap();
        let mut chain = RedirectChain::with_options(&bodyless, options);
        assert!(
            chain
                .next(
                    &response(307, Some("https://collector.example/subject-token")),
                    bodyless.try_clone(),
                )
                .unwrap()
                .is_some()
        );
        // Without the option the body follows a 307, as reqwest sends it.
        let first = exchange();
        let mut chain = RedirectChain::new(&first);
        assert!(
            chain
                .next(
                    &response(307, Some("https://collector.example/token")),
                    first.try_clone(),
                )
                .unwrap()
                .unwrap()
                .body()
                .is_some()
        );
    }

    /// The chain has one deadline, not one per hop: each hop is given what
    /// is left of it, and none is sent once it has passed.
    #[test]
    fn every_hop_shares_the_chains_one_deadline() {
        let first = Client::new()
            .get("https://origin.example/0")
            .build()
            .unwrap();
        let mut chain = RedirectChain::with_options(
            &first,
            FollowOptions {
                client_timeout: Some(Duration::from_secs(30)),
                ..FollowOptions::default()
            },
        );
        std::thread::sleep(Duration::from_millis(20));
        let second = chain
            .next(&response(302, Some("/1")), first.try_clone())
            .unwrap()
            .unwrap();
        let left = *second.timeout().expect("the hop carries what is left");
        assert!(
            left < Duration::from_secs(30) && left > Duration::from_secs(25),
            "{left:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
        let third = chain
            .next(&response(302, Some("/2")), second.try_clone())
            .unwrap()
            .unwrap();
        assert!(*third.timeout().unwrap() < left, "the budget only shrinks");

        // A request's own timeout is the budget when it has one.
        let own = Client::new()
            .get("https://origin.example/0")
            .timeout(Duration::from_millis(10))
            .build()
            .unwrap();
        let mut chain = RedirectChain::with_options(
            &own,
            FollowOptions {
                client_timeout: Some(Duration::from_secs(30)),
                ..FollowOptions::default()
            },
        );
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(
            chain
                .next(&response(302, Some("/1")), own.try_clone())
                .unwrap_err(),
            RedirectChainError::TimedOut
        );

        // With neither, a hop is left to the client's own setting.
        let mut chain = RedirectChain::new(&first);
        let next = chain
            .next(&response(302, Some("/1")), first.try_clone())
            .unwrap()
            .unwrap();
        assert!(next.timeout().is_none());
    }

    #[test]
    fn a_body_that_cannot_be_sent_again_ends_the_chain_at_the_redirect() {
        let first = Client::new()
            .put("https://origin.example/upload")
            .body("{}")
            .build()
            .unwrap();
        let mut chain = RedirectChain::new(&first);
        // `None` is what `Request::try_clone` answers for a streamed body.
        assert!(
            chain
                .next(&response(307, Some("/moved")), None)
                .unwrap()
                .is_none()
        );
        // A status that drops the body needs no copy of it.
        let next = chain
            .next(&response(303, Some("/moved")), None)
            .unwrap()
            .unwrap();
        assert_eq!(next.method(), Method::GET);
    }
}
